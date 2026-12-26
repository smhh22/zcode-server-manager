"""SSH connection broker on asyncssh.

Connections are cached per server name. Credentials come exclusively from the
vault; they are fed through stdin or key objects and never appear in argv,
logs, or returned tool output. Host keys are validated by a per-server TOFU
policy backed by the vault (`host_keys` table): first connect pins, mismatch
hard-fails.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import secrets as _secrets
import shlex
import time
from pathlib import Path

import asyncssh

DEFAULT_AGENT_SOCK = "/run/user/1000/keyring/ssh"
EMPTY_KNOWN_HOSTS = "known_hosts.empty"  # placeholder so file-based trust is disabled


def fingerprint(blob: str) -> str:
    """SHA256 fingerprint from an OpenSSH base64 public-key blob."""
    raw = base64.b64decode(blob.split()[-1])
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"


class _VaultClient(asyncssh.SSHClient):
    """Per-connection client whose only job is vault-backed host key validation."""

    def __init__(self, vault, server_name: str, mismatch_out: list):
        self._vault = vault
        self._name = server_name
        self._mismatch_out = mismatch_out

    def validate_host_public_key(self, host: str, addr: str, port: int, key) -> bool:
        algo = key.get_algorithm()
        blob = key.export_public_key().decode()
        pinned = self._vault.get_host_key(self._name, algo)
        if pinned is None:  # trust on first use, recorded forever after
            self._vault.pin_host_key(self._name, algo, blob)
            self._vault.audit(self._name, "connect", decision="ran",
                              detail=f"host key pinned (TOFU) {algo} {fingerprint(blob)}")
            return True
        if pinned != blob:
            self._mismatch_out.append({"algo": algo,
                                       "pinned_fp": fingerprint(pinned),
                                       "presented_fp": fingerprint(blob)})
            return False
        return True


class SshBroker:
    def __init__(self, vault_set):
        self._vault_set = vault_set
        self._conns: dict[str, asyncssh.SSHClientConnection] = {}
        self._homes: dict[str, str] = {}

    async def close_all(self) -> None:
        for name, conn in list(self._conns.items()):
            try:
                conn.close()
                await conn.wait_closed()
            except Exception:
                pass
            self._conns.pop(name, None)

    # ---- connection ---------------------------------------------------
    def _empty_known_hosts_file(self) -> str:
        marker = Path(self._vault_set.global_vault.dir) / EMPTY_KNOWN_HOSTS
        if not marker.exists():
            marker.write_text("")
            os.chmod(marker, 0o600)
        return str(marker)

    def _auth_kwargs(self, vault, meta: dict) -> dict:
        """Build asyncssh auth arguments from vault data. Secrets stay local."""
        auth_type = meta["auth_type"]
        kwargs: dict = {}
        if auth_type in ("key_path", "key_pass"):
            key_path = Path(meta["key_path"] or "").expanduser()
            kwargs["client_keys"] = [str(key_path)]
            if auth_type == "key_pass":
                kwargs["passphrase"] = vault.get_secret(meta["name"], "key_passphrase")
        elif auth_type == "key_pem":
            pem = vault.get_secret(meta["name"], "private_key")
            if not pem:
                raise ValueError("auth_type is key_pem but no private_key secret is stored")
            kwargs["client_keys"] = [asyncssh.import_private_key(pem.encode())]
        elif auth_type == "password":
            password = vault.get_secret(meta["name"], "login_password")
            if not password:
                raise ValueError("auth_type is password but no login_password secret is stored")
            kwargs["password"] = password
        elif auth_type == "agent":
            kwargs["agent_path"] = os.environ.get("SSH_AUTH_SOCK") or DEFAULT_AGENT_SOCK
        else:  # pragma: no cover
            raise ValueError(f"unsupported auth_type {auth_type!r}")
        return kwargs

    async def _get_conn(self, vault, name: str) -> asyncssh.SSHClientConnection:
        conn = self._conns.get(name)
        if conn is not None:
            return conn
        meta = vault.get_server(name)
        if meta is None:
            raise KeyError(f"unknown server {name!r}")
        if not meta["enabled"]:
            raise ValueError(f"server {name!r} is disabled")
        mismatch: list = []
        factory = lambda: _VaultClient(vault, name, mismatch)  # noqa: E731
        try:
            conn = await asyncio.wait_for(
                asyncssh.connect(
                    meta["host"], port=meta["port"], username=meta["username"],
                    known_hosts=self._empty_known_hosts_file(),
                    client_factory=factory,
                    login_timeout=15,
                    **self._auth_kwargs(vault, meta),
                ), timeout=30)
        except asyncssh.Error as exc:
            if mismatch:
                m = mismatch[0]
                raise RuntimeError(
                    f"HOST KEY MISMATCH for {name!r}: server presented {m['algo']} "
                    f"{m['presented_fp']} but the vault has {m['algo']} {m['pinned_fp']}. "
                    f"If the server was legitimately rebuilt, update the key with "
                    f"`server-manager pin {name}` — never bypass validation.") from exc
            raise
        self._conns[name] = conn
        return conn

    async def _with_conn(self, vault, name: str, op):
        """Run an operation on a cached connection; reconnect once on drops."""
        for attempt in (1, 2):
            conn = await self._get_conn(vault, name)
            try:
                return await op(conn)
            except asyncssh.PermissionDenied:
                raise
            except (asyncssh.DisconnectError, ConnectionError, OSError):
                await self._drop(name)
                if attempt == 2:
                    raise

    async def _drop(self, name: str) -> None:
        conn = self._conns.pop(name, None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    # ---- exec ---------------------------------------------------------
    async def exec(self, vault, name: str, command: str,
                   sudo: bool = False, timeout_s: float = 30) -> dict:
        started = time.monotonic()

        async def op(conn):
            return await self._exec_on(conn, vault, name, command, sudo, timeout_s)

        return await self._with_conn(vault, name, op)

    async def _exec_on(self, conn, vault, name: str, command: str,
                       sudo: bool, timeout_s: float) -> dict:
        started = time.monotonic()
        if sudo:
            password = vault.get_secret(name, "sudo_password")
            if not password:
                raise ValueError(
                    f"no sudo_password stored for {name!r} — add one with "
                    f"`server-manager set-secret {name} sudo_password`")
            # -k discards any cached sudo timestamp so the password line is
            # always consumed by sudo (otherwise a cached session would pass
            # the whole stdin payload — password line included — to bash).
            cmdline = "sudo -k -S -p '' bash -s"
            payload = password + "\n" + command + "\n"
        else:
            cmdline = command
            payload = None

        async with conn.create_process(cmdline) as proc:
            if payload is not None:
                proc.stdin.write(payload)
                await proc.stdin.drain()
            # Close stdin: sudo consumes the password line, `bash -s` executes
            # the remaining script and then sees EOF instead of hanging.
            proc.stdin.write_eof()
            try:
                result = await proc.wait(timeout=timeout_s)
                timed_out = False
            except TimeoutError:
                proc.kill()  # asyncssh kill() takes no signal argument
                try:
                    await proc.wait()
                except Exception:
                    pass
                return {"stdout": "", "stderr": "", "exit_code": None,
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "decision": "error", "timed_out": True}
        return {
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "exit_code": result.exit_status if result.exit_status is not None
                         else (result.returncode if result.returncode is not None else None),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "decision": "ran",
            "timed_out": False,
        }

    # ---- files --------------------------------------------------------
    async def read_file(self, vault, name: str, path: str, max_bytes: int = 200_000) -> dict:
        async def op(conn):
            async with conn.start_sftp_client() as sftp:
                st = await sftp.stat(path)
                size = st.size
                async with sftp.open(path, "rb") as fh:
                    data = await fh.read(max_bytes + 1)
            truncated = len(data) > max_bytes
            if truncated:
                data = data[:max_bytes]
            return {"content": data.decode("utf-8", errors="replace"),
                    "size": size, "truncated": truncated}

        return await self._with_conn(vault, name, op)

    async def write_file(self, vault, name: str, path: str, content: str,
                         mode: str | None = None) -> dict:
        async def op(conn):
            tmp = path + ".sm-tmp"
            async with conn.start_sftp_client() as sftp:
                async with sftp.open(tmp, "wb") as fh:
                    await fh.write(content.encode())
                if mode:
                    await sftp.chmod(tmp, int(mode, 8))
                try:
                    await sftp.posix_rename(tmp, path)  # atomic overwrite
                except asyncssh.SFTPError:
                    try:
                        await sftp.remove(path)
                    except asyncssh.SFTPError:
                        pass
                    await sftp.rename(tmp, path)
            return {"path": path, "bytes": len(content.encode())}

        return await self._with_conn(vault, name, op)

    async def upload(self, vault, name: str, local_path: str, remote_path: str) -> dict:
        async def op(conn):
            async with conn.start_sftp_client() as sftp:
                await sftp.put(local_path, remote_path)
            return {"remote_path": remote_path}

        return await self._with_conn(vault, name, op)

    async def download(self, vault, name: str, remote_path: str, local_path: str) -> dict:
        async def op(conn):
            async with conn.start_sftp_client() as sftp:
                await sftp.get(remote_path, local_path)
            return {"local_path": local_path}

        return await self._with_conn(vault, name, op)

    # ---- background tasks ---------------------------------------------
    #
    # Task state lives ON THE REMOTE HOST (~/.server-manager/tasks/<id>/), not
    # in the MCP process: plugin MCP servers are spawned per session, so any
    # in-process registry would die with the session. Files:
    #   run.sh     the runner script
    #   status     running | exited
    #   pid        session-leader pid (== process-group id thanks to setsid)
    #   exit_code  written after the command finishes
    #   log        combined stdout+stderr
    #
    # The runner is detached with setsid + nohup, so it survives the SSH
    # channel closing and the MCP server exiting.

    async def _remote_home(self, conn, name: str) -> str:
        cached = self._homes.get(name)
        if cached:
            return cached
        result = await conn.run('printf %s "$HOME"', timeout=10)
        home = (result.stdout or "").strip()
        if not home.startswith("/"):
            raise RuntimeError("could not determine remote $HOME")
        self._homes[name] = home
        return home

    async def start_task(self, vault, name: str, command: str, sudo: bool = False) -> dict:
        task_id = _secrets.token_hex(6)

        async def op(conn):
            home = await self._remote_home(conn, name)
            tdir = f"{home}/.server-manager/tasks/{task_id}"
            q_dir = shlex.quote(tdir)
            result = await conn.run(f"mkdir -m 700 -p {q_dir}", timeout=20)
            if result.exit_status != 0:
                raise RuntimeError(f"mkdir failed: {(result.stderr or '').strip()[:200]}")
            runner = (
                "#!/bin/bash\n"
                f"D={q_dir}\n"
                'echo running > "$D/status"\n'
                'echo $$ > "$D/pid"\n'
                "(\n"
                + command + "\n"
                ') > "$D/log" 2>&1\n'
                'rc=$?\n'
                'echo "$rc" > "$D/exit_code"\n'
                'echo exited > "$D/status"\n'
            )
            async with conn.start_sftp_client() as sftp:
                async with sftp.open(f"{tdir}/run.sh", "wb") as fh:
                    await fh.write(runner.encode())
                await sftp.chmod(f"{tdir}/run.sh", 0o700)
            # Detached launch: the child gets its own session (setsid), no
            # controlling tty, stdin/stdout/stderr detached from the channel.
            launch = (f"setsid nohup bash {q_dir}/run.sh "
                      f">/dev/null 2>&1 </dev/null & echo LAUNCHED")
            if sudo:
                launched = await self._exec_on(conn, vault, name, launch, sudo=True, timeout_s=30)
            else:
                launched = await self._exec_on(conn, vault, name, launch, sudo=False, timeout_s=30)
            if launched["exit_code"] != 0 or "LAUNCHED" not in (launched["stdout"] or ""):
                raise RuntimeError(
                    f"launch failed (exit {launched['exit_code']}): "
                    f"{(launched['stderr'] or launched['stdout'] or '').strip()[:300]}")
            return {"task_id": task_id, "dir": tdir}

        info = await self._with_conn(vault, name, op)
        vault.add_task(info["task_id"], name, command, sudo, info["dir"])
        return {"task_id": info["task_id"], "dir": info["dir"]}

    async def task_probe(self, vault, name: str, tdir: str) -> dict:
        """Read the remote status files in one round trip and classify."""
        q_dir = shlex.quote(tdir)
        cmd = (
            f'D={q_dir}; S=$(cat "$D/status" 2>/dev/null); '
            'E=$(cat "$D/exit_code" 2>/dev/null); P=$(cat "$D/pid" 2>/dev/null); '
            'A=gone; if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then A=alive; fi; '
            'printf "S=%s\\nE=%s\\nP=%s\\nA=%s\\n" "${S:-none}" "${E:-}" "${P:-}" "$A"'
        )
        result = await self.exec(vault, name, cmd, timeout_s=20)
        fields = {}
        for line in (result["stdout"] or "").splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                fields[k] = v
        status_file = fields.get("S", "none")
        alive = fields.get("A") == "alive"
        exit_str = fields.get("E", "")
        pid = fields.get("P", "")
        if exit_str != "":
            try:
                code = int(exit_str)
            except ValueError:
                code = None
            state, final = "exited", True
        elif alive:
            state, final, code = "running", False, None
        elif status_file == "running":
            state, final, code = "dead", True, None  # killed/crashed with no exit code
        else:
            state, final, code = status_file if status_file != "none" else "unknown", False, None
        return {"state": state, "final": final, "exit_code": code, "pid": pid, "alive": alive}

    async def task_logs(self, vault, name: str, tdir: str, lines: int = 100) -> str:
        q_log = shlex.quote(f"{tdir}/log")
        result = await self.exec(vault, name, f"tail -n {int(lines)} {q_log} 2>&1",
                                 timeout_s=20)
        return result["stdout"] or ""

    async def task_kill(self, vault, name: str, tdir: str, sudo: bool) -> dict:
        probe = await self.task_probe(vault, name, tdir)
        pid = (probe.get("pid") or "").strip()
        if not pid:
            return {"killed": False, "reason": "no pid recorded"}
        act = (f'kill -TERM -- -{pid} 2>/dev/null || kill -TERM {pid} 2>/dev/null; '
               'sleep 1; if kill -0 ' + pid + ' 2>/dev/null; then echo STILL_ALIVE; else echo KILLED; fi')
        result = await self.exec(vault, name, act, sudo=sudo, timeout_s=20)
        return {"killed": "KILLED" in (result["stdout"] or ""),
                "detail": (result["stdout"] or "").strip()}

    # ---- probe --------------------------------------------------------
    async def test_connection(self, vault, name: str) -> dict:
        started = time.monotonic()
        result = await self.exec(vault, name, "true", timeout_s=20)
        return {"ok": result["decision"] == "ran" and result["exit_code"] == 0,
                "latency_ms": int((time.monotonic() - started) * 1000)}
