"""Encrypted credential vault for server-manager.

One vault per scope: a directory holding `vault.db` (SQLite) and `vault.key`
(32 random bytes, 0600). Secret values are AES-256-GCM encrypted; the AAD
binds (server_id, kind, label) so a ciphertext cannot be swapped between rows
or fields. No code path in this module ever logs or returns a secret except
`get_secret`, which exists solely for the SSH broker and the CLI verification
flow — never for tool output.
"""

from __future__ import annotations

import json
import os
import secrets as _secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    host       TEXT NOT NULL,
    port       INTEGER NOT NULL DEFAULT 22,
    username   TEXT NOT NULL,
    auth_type  TEXT NOT NULL,          -- key_path|key_pem|password|key_pass|agent
    key_path   TEXT,
    tags       TEXT NOT NULL DEFAULT '[]',
    notes      TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,          -- login_password|sudo_password|key_passphrase|private_key|generic
    label      TEXT NOT NULL DEFAULT '',
    nonce      BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    set_at     TEXT NOT NULL,
    PRIMARY KEY (server_id, kind, label)
);
CREATE TABLE IF NOT EXISTS host_keys (
    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    algo      TEXT NOT NULL,
    pubkey    TEXT NOT NULL,
    pinned_at TEXT NOT NULL,
    PRIMARY KEY (server_id, algo)
);
CREATE TABLE IF NOT EXISTS tasks (
    id         TEXT PRIMARY KEY,
    server     TEXT NOT NULL,
    command    TEXT NOT NULL,
    sudo       INTEGER NOT NULL DEFAULT 0,
    dir        TEXT NOT NULL,
    pid        INTEGER,
    status     TEXT NOT NULL DEFAULT 'starting',
    exit_code  INTEGER,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    server      TEXT NOT NULL DEFAULT '',
    tool        TEXT NOT NULL,
    command     TEXT NOT NULL DEFAULT '',
    exit_code   INTEGER,
    duration_ms INTEGER,
    decision    TEXT NOT NULL,         -- ran|confirmed|denied|error|changed
    detail      TEXT NOT NULL DEFAULT ''
);
"""

AUTH_TYPES = {"key_path", "key_pem", "password", "key_pass", "agent"}
SECRET_KINDS = {"login_password", "sudo_password", "key_passphrase", "private_key", "generic"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _lock_down(path: Path) -> None:
    """Force 0600 on a file (best effort for the transient -wal/-shm siblings)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    for suffix in ("-wal", "-shm"):
        side = path.with_name(path.name + suffix)
        if side.exists():
            try:
                os.chmod(side, 0o600)
            except OSError:
                pass


class Vault:
    """A single scope's vault. All secret crypto lives here."""

    def __init__(self, dir_path: str | Path):
        self.dir = Path(dir_path).expanduser().resolve()
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.key = self._load_or_create_key()
        self.db_path = self.dir / "vault.db"
        self._db = sqlite3.connect(self.db_path, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        self._db.commit()
        _lock_down(self.db_path)

    # ---- key handling -------------------------------------------------
    def _load_or_create_key(self) -> bytes:
        key_path = self.dir / "vault.key"
        if key_path.exists():
            key = key_path.read_bytes()
            if len(key) != 32:
                raise SystemExit(f"vault key at {key_path} is corrupt (expected 32 bytes)")
            return key
        key = _secrets.token_bytes(32)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return key

    # ---- crypto -------------------------------------------------------
    def _encrypt(self, server_id: str, kind: str, label: str, value: str) -> tuple[bytes, bytes]:
        nonce = _secrets.token_bytes(12)
        aad = f"{server_id}|{kind}|{label}".encode()
        ct = AESGCM(self.key).encrypt(nonce, value.encode(), aad)
        return nonce, ct

    def _decrypt(self, server_id: str, kind: str, label: str, nonce: bytes, ct: bytes) -> str:
        aad = f"{server_id}|{kind}|{label}".encode()
        return AESGCM(self.key).decrypt(nonce, ct, aad).decode()

    # ---- servers ------------------------------------------------------
    def add_server(self, name: str, host: str, port: int, username: str,
                   auth_type: str, key_path: str | None = None,
                   tags: list[str] | None = None, notes: str = "") -> str:
        if auth_type not in AUTH_TYPES:
            raise ValueError(f"auth_type must be one of {sorted(AUTH_TYPES)}")
        sid = _secrets.token_hex(8)
        now = _now()
        self._db.execute(
            "INSERT INTO servers (id, name, host, port, username, auth_type, key_path,"
            " tags, notes, enabled, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, name, host, int(port), username, auth_type, key_path,
             json.dumps(tags or []), notes, 1, now, now))
        self._db.commit()
        return sid

    def _server_row(self, name: str) -> sqlite3.Row | None:
        return self._db.execute("SELECT * FROM servers WHERE name = ?", (name,)).fetchone()

    def get_server(self, name: str) -> dict | None:
        row = self._server_row(name)
        return self._row_to_meta(row) if row else None

    def update_server(self, name: str, fields: dict) -> bool:
        row = self._server_row(name)
        if row is None:
            return False
        allowed = {"host", "port", "username", "auth_type", "key_path", "tags", "notes", "enabled"}
        sets, vals = [], []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k == "auth_type" and v not in AUTH_TYPES:
                raise ValueError(f"auth_type must be one of {sorted(AUTH_TYPES)}")
            if k == "tags":
                v = json.dumps(v)
            sets.append(f"{k} = ?")
            vals.append(v)
        if not sets:
            return True
        sets.append("updated_at = ?")
        vals.append(_now())
        vals.append(row["id"])
        self._db.execute(f"UPDATE servers SET {', '.join(sets)} WHERE id = ?", vals)
        self._db.commit()
        return True

    def remove_server(self, name: str) -> bool:
        row = self._server_row(name)
        if row is None:
            return False
        self._db.execute("DELETE FROM servers WHERE id = ?", (row["id"],))
        self._db.commit()
        return True

    @staticmethod
    def _row_to_meta(row: sqlite3.Row) -> dict:
        return {
            "name": row["name"], "host": row["host"], "port": row["port"],
            "username": row["username"], "auth_type": row["auth_type"],
            "key_path": row["key_path"], "tags": json.loads(row["tags"]),
            "notes": row["notes"], "enabled": bool(row["enabled"]),
        }

    def list_servers(self) -> list[dict]:
        rows = self._db.execute("SELECT * FROM servers ORDER BY name").fetchall()
        return [self._row_to_meta(r) for r in rows]

    # ---- secrets ------------------------------------------------------
    def set_secret(self, server_name: str, kind: str, value: str,
                   label: str = "") -> None:
        if kind not in SECRET_KINDS:
            raise ValueError(f"kind must be one of {sorted(SECRET_KINDS)}")
        if "\n" in value or "\r" in value:
            raise ValueError("secret must not contain line breaks (breaks sudo/stdin plumbing)")
        row = self._server_row(server_name)
        if row is None:
            raise KeyError(f"unknown server {server_name!r}")
        nonce, ct = self._encrypt(row["id"], kind, label, value)
        self._db.execute(
            "INSERT INTO secrets (server_id, kind, label, nonce, ciphertext, set_at)"
            " VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(server_id, kind, label) DO UPDATE SET nonce=excluded.nonce,"
            " ciphertext=excluded.ciphertext, set_at=excluded.set_at",
            (row["id"], kind, label, nonce, ct, _now()))
        self._db.commit()

    def get_secret(self, server_name: str, kind: str, label: str = "") -> str | None:
        row = self._server_row(server_name)
        if row is None:
            return None
        rec = self._db.execute(
            "SELECT nonce, ciphertext FROM secrets WHERE server_id=? AND kind=? AND label=?",
            (row["id"], kind, label)).fetchone()
        if rec is None:
            return None
        return self._decrypt(row["id"], kind, label, rec["nonce"], rec["ciphertext"])

    def list_secrets(self, server_name: str) -> list[dict]:
        """Metadata only — kinds, labels, timestamps. Never values."""
        row = self._server_row(server_name)
        if row is None:
            return []
        recs = self._db.execute(
            "SELECT kind, label, set_at FROM secrets WHERE server_id=? ORDER BY kind, label",
            (row["id"],)).fetchall()
        return [{"kind": r["kind"], "label": r["label"], "set_at": r["set_at"]} for r in recs]

    def delete_secret(self, server_name: str, kind: str, label: str = "") -> bool:
        row = self._server_row(server_name)
        if row is None:
            return False
        cur = self._db.execute(
            "DELETE FROM secrets WHERE server_id=? AND kind=? AND label=?",
            (row["id"], kind, label))
        self._db.commit()
        return cur.rowcount > 0

    # ---- host keys ----------------------------------------------------
    def get_host_key(self, server_name: str, algo: str) -> str | None:
        row = self._server_row(server_name)
        if row is None:
            return None
        rec = self._db.execute(
            "SELECT pubkey FROM host_keys WHERE server_id=? AND algo=?",
            (row["id"], algo)).fetchone()
        return rec["pubkey"] if rec else None

    def pin_host_key(self, server_name: str, algo: str, pubkey: str) -> None:
        row = self._server_row(server_name)
        if row is None:
            raise KeyError(f"unknown server {server_name!r}")
        self._db.execute(
            "INSERT INTO host_keys (server_id, algo, pubkey, pinned_at) VALUES (?,?,?,?)"
            " ON CONFLICT(server_id, algo) DO UPDATE SET pubkey=excluded.pubkey,"
            " pinned_at=excluded.pinned_at",
            (row["id"], algo, pubkey, _now()))
        self._db.commit()

    # ---- background tasks ---------------------------------------------
    def add_task(self, task_id: str, server: str, command: str, sudo: bool, dir_path: str) -> None:
        now = _now()
        self._db.execute(
            "INSERT INTO tasks (id, server, command, sudo, dir, status, started_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (task_id, server, command, 1 if sudo else 0, dir_path, "starting", now, now))
        self._db.commit()

    def get_task(self, task_id: str) -> dict | None:
        row = self._db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return dict(row) if row else None

    def list_tasks(self, server: str | None = None, limit: int = 50) -> list[dict]:
        if server:
            rows = self._db.execute(
                "SELECT * FROM tasks WHERE server=? ORDER BY started_at DESC LIMIT ?",
                (server, int(limit))).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM tasks ORDER BY started_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def update_task(self, task_id: str, status: str | None = None,
                    exit_code: int | None = None, pid: int | None = None) -> None:
        sets, vals = [], []
        if status is not None:
            sets.append("status=?"), vals.append(status)
        if exit_code is not None:
            sets.append("exit_code=?"), vals.append(exit_code)
        if pid is not None:
            sets.append("pid=?"), vals.append(pid)
        if not sets:
            return
        sets.append("updated_at=?")
        vals.append(_now())
        vals.append(task_id)
        self._db.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id=?", vals)
        self._db.commit()

    # ---- audit --------------------------------------------------------
    def audit(self, server: str, tool: str, command: str = "", exit_code: int | None = None,
              duration_ms: int | None = None, decision: str = "ran", detail: str = "") -> None:
        self._db.execute(
            "INSERT INTO audit (ts, server, tool, command, exit_code, duration_ms, decision, detail)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (_now(), server, tool, command, exit_code, duration_ms, decision, detail))
        self._db.commit()

    def audit_tail(self, n: int = 20) -> list[dict]:
        rows = self._db.execute(
            "SELECT ts, server, tool, command, exit_code, duration_ms, decision, detail"
            " FROM audit ORDER BY id DESC LIMIT ?", (int(n),)).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        try:
            self._db.close()
        except Exception:
            pass
        self.key = b"\x00" * 32  # best-effort scrub; Python cannot guarantee memory zeroing


# ---- scope resolution -------------------------------------------------

def global_vault_dir() -> Path:
    """Resolve the global vault directory.

    Order: explicit env override, the host-provided plugin data dir (MCP
    launches), the ZCode plugin-data dir (CLI launches, resolved by glob so
    CLI and MCP always converge on the same vault), then a plain fallback.
    When several plugin-id data dirs exist (re-installs under a renamed
    marketplace), prefer ones that already contain a vault, newest first.
    """
    env = os.environ.get("SERVER_MANAGER_GLOBAL_DIR") or os.environ.get("SM_PLUGIN_DATA")
    if env:
        return Path(env).expanduser()
    zcode_data = Path.home() / ".zcode" / "cli" / "plugins" / "data"
    if zcode_data.is_dir():
        candidates = list(zcode_data.glob("server-manager@*"))
        with_vault = [d for d in candidates if (d / "vault.db").exists()]
        pool = with_vault or candidates
        if pool:
            pool.sort(key=lambda d: d.stat().st_mtime, reverse=True)
            return pool[0]
    return Path.home() / ".local" / "share" / "server-manager"


def project_vault_dir(project_dir: str | Path) -> Path:
    return Path(project_dir).expanduser() / ".zcode" / "server-manager"


class VaultSet:
    """Ordered vaults: project scope first, then global. Name shadowing resolves
    to the first vault holding the name; add_server targets one scope explicitly."""

    def __init__(self, project_dir: str | Path | None, global_dir: str | Path | None = None):
        self.vaults: list[Vault] = []
        if global_dir is None:
            global_dir = global_vault_dir()
        self.global_vault = Vault(global_dir)
        self.vaults.append(self.global_vault)
        self.project_vault: Vault | None = None
        if project_dir:
            self.project_vault = Vault(project_vault_dir(project_dir))
            self.vaults.insert(0, self.project_vault)
            self._ensure_gitignore(project_dir)

    @staticmethod
    def _ensure_gitignore(project_dir: str | Path) -> None:
        gi = Path(project_dir) / ".gitignore"
        entry = ".zcode/server-manager/"
        try:
            existing = gi.read_text() if gi.exists() else ""
            if entry not in existing.splitlines():
                with open(gi, "a") as fh:
                    if existing and not existing.endswith("\n"):
                        fh.write("\n")
                    fh.write(f"# server-manager vault (encrypted credentials)\n{entry}\n")
                os.chmod(gi, 0o644)
        except OSError:
            pass  # non-writable project dir; vault still works, ignore protection

    def find(self, name: str) -> tuple[Vault, dict] | tuple[None, None]:
        for vault in self.vaults:
            meta = vault.get_server(name)
            if meta is not None:
                return vault, meta
        return None, None

    def vault_for_scope(self, scope: str) -> Vault:
        if scope == "project":
            if self.project_vault is None:
                raise ValueError("no project vault: the MCP server was not started inside a project")
            return self.project_vault
        if scope == "global":
            return self.global_vault
        raise ValueError("scope must be 'project' or 'global'")

    def available(self) -> list[tuple[str, Vault]]:
        """Existing scopes in lookup order (project first)."""
        out = []
        if self.project_vault is not None:
            out.append(("project", self.project_vault))
        out.append(("global", self.global_vault))
        return out

    def find_task(self, task_id: str) -> tuple[Vault, dict] | tuple[None, None]:
        for vault in self.vaults:
            task = vault.get_task(task_id)
            if task is not None:
                return vault, task
        return None, None

    def close(self) -> None:
        for vault in self.vaults:
            vault.close()
