"""server-manager MCP server: credential vault + SSH broker over stdio.

Launched by the ZCode plugin host with:
  - cwd = the calling project (per-project vault resolution)
  - SM_PLUGIN_DATA = host-managed data dir (global vault, gate patterns)

No tool ever returns a secret. Registry mutations and gated exec commands are
confirmed with the user via MCP elicitation; when the client cannot elicit,
the server fails closed.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import asyncssh  # noqa: E402  (surfaced for error handling below)
import mcp.types as types  # noqa: E402
from mcp.server import Server  # noqa: E402
from mcp.server.stdio import stdio_server  # noqa: E402

import gating  # noqa: E402
import vault as vault_mod  # noqa: E402
from ssh_pool import SshBroker, fingerprint  # noqa: E402

CONFIRM_TIMEOUT_S = 45
MAX_OUTPUT_CHARS = 100_000

# ---------------------------------------------------------------------------
# context
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self) -> None:
        project_dir = (os.environ.get("SM_PROJECT_DIR")
                       or os.environ.get("SERVER_MANAGER_PROJECT_DIR") or "").strip()
        if project_dir and not Path(project_dir).is_dir():
            project_dir = ""
        self.vaults = vault_mod.VaultSet(
            project_dir=project_dir or None,
            global_dir=vault_mod.global_vault_dir())
        self.broker = SshBroker(self.vaults)
        data_dir = self.vaults.global_vault.dir
        self.patterns_path = data_dir / "gate_patterns.json"
        gating.write_default_patterns(self.patterns_path)
        self.rules = gating.load_rules(self.patterns_path)

    def resolve(self, name: str) -> tuple[vault_mod.Vault, dict]:
        vault, meta = self.vaults.find(name)
        if vault is None:
            raise KeyError(f"no server named {name!r} in the project or global vault")
        return vault, meta

    def audit(self, server: str, tool: str, command: str = "", exit_code: int | None = None,
              duration_ms: int | None = None, decision: str = "ran", detail: str = "") -> None:
        vault, _ = self.resolve(server) if server else (self.vaults.global_vault, None)
        vault.audit(server, tool, command, exit_code, duration_ms, decision, detail)

    async def confirm(self, title: str, detail: str) -> dict | None:
        """Ask the user via elicitation. `title` is the one-line question (the
        visible header), `detail` the full explanation shown with it — the
        host renders the field title/description, so both must be
        self-contained. Returns content dict on accept, None on
        decline/cancel/timeout/unsupported (fail closed)."""
        schema = {
            "type": "object",
            "properties": {
                "approve": {"type": "boolean", "title": title, "description": detail}
            },
            "required": ["approve"],
        }
        return await self._elicit(f"{title}\n\n{detail}", schema)

    async def confirm_secret(self, title: str, detail: str) -> dict | None:
        """Prompt the user to type a secret directly into the vault."""
        schema = {
            "type": "object",
            "properties": {
                "secret": {"type": "string", "title": title, "description": detail}
            },
            "required": ["secret"],
        }
        return await self._elicit(f"{title}\n\n{detail}", schema)

    async def _elicit(self, message: str, schema: dict) -> dict | None:
        try:
            session = server.request_context.session
            result = await asyncio.wait_for(
                session.elicit_form(message=message, requestedSchema=schema),
                timeout=CONFIRM_TIMEOUT_S)
        except (asyncio.TimeoutError, Exception) as exc:  # noqa: BLE001 — fail closed on any client error
            print(f"[server-manager] elicitation failed: {exc!r}", file=sys.stderr)
            return None
        if result.action == "accept" and isinstance(result.content, dict):
            return result.content
        return None


ctx: Ctx | None = None
server = Server("server-manager")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if text is None or len(text) <= limit:
        return (text or ""), False
    return text[:limit] + f"\n[... truncated at {limit} chars]", True


def _bool_arg(args: dict, key: str) -> bool:
    return bool(args.get(key, False))


def _meta_block(meta: dict, scope: str) -> str:
    lines = [
        f"name:     {meta['name']}  ({scope} scope)",
        f"host:     {meta['host']}:{meta['port']}",
        f"user:     {meta['username']}",
        f"auth:     {meta['auth_type']}" + (f" via {meta['key_path']}" if meta["key_path"] else ""),
        f"tags:     {', '.join(meta['tags']) or '(none)'}",
        f"enabled:  {meta['enabled']}",
    ]
    if meta["notes"]:
        lines.append(f"notes:    {meta['notes']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# read-only tools
# ---------------------------------------------------------------------------


async def list_servers(args: dict, c: Ctx) -> str:
    scope = args.get("scope", "all")
    out = []
    for scope_name, vault in c.vaults.available():
        if scope in ("project", "global") and scope_name != scope:
            continue
        for meta in vault.list_servers():
            secs = vault.list_secrets(meta["name"])
            kinds = ", ".join(s["kind"] + (f"[{s['label']}]" if s["label"] else "") for s in secs) or "(none)"
            out.append(f"{_meta_block(meta, scope_name)}\nsecrets:  {kinds}")
    if not out:
        if scope == "project" and c.vaults.project_vault is None:
            return ("No project vault: this MCP instance was not started inside a project "
                    "(global vault only). Use scope=global or omit scope.")
        return "No servers registered yet. Use add_server (or `server-manager add`) to register one."
    return f"{len(out)} server(s):\n\n" + "\n\n".join(out)


async def server_info(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    body = _meta_block(meta, "project" if vault is c.vaults.project_vault else "global")
    secs = vault.list_secrets(meta["name"])
    body += "\nsecrets:  " + (", ".join(
        f"{s['kind']}" + (f"[{s['label']}]" if s["label"] else "") for s in secs) or "(none)")
    rows = vault._db.execute(
        "SELECT algo, pubkey, pinned_at FROM host_keys WHERE server_id=?",
        (vault._server_row(meta["name"])["id"],)).fetchall()
    if rows:
        body += "\nhost keys:"
        for r in rows:
            body += f"\n  {r['algo']}  {fingerprint(r['pubkey'])}  pinned {r['pinned_at']}"
    else:
        body += "\nhost keys: none yet (pinned on first connect)"
    return body


async def test_connection(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    result = await c.broker.test_connection(vault, meta["name"])
    c.audit(meta["name"], "test_connection", decision="ran",
            detail=f"ok={result['ok']} latency={result['latency_ms']}ms")
    if result["ok"]:
        return f"OK: {meta['name']} reachable, connect+exec in {result['latency_ms']} ms"
    return f"FAILED: connect or exec failed after {result['latency_ms']} ms"


async def do_exec(args: dict, c: Ctx) -> str:
    name = args["name"]
    command = args["command"]
    sudo = _bool_arg(args, "sudo")
    background = _bool_arg(args, "background")
    timeout_s = min(float(args.get("timeout_s", 30)), 300)
    vault, meta = c.resolve(name)

    hits = gating.match(command, c.rules)
    decision = "ran"
    if hits:
        rule_txt = "\n".join(f"  • {h['id']} — {h['description']}" for h in hits)
        title = (f"Approve {'background ' if background else ''}command on {meta['name']}"
                 + (" as ROOT?" if sudo else "?"))
        detail = (
            f"Server:  {meta['name']} ({meta['host']})\n"
            f"Command: {command}\n"
            + ("Runs as ROOT via the stored sudo password.\n" if sudo else "")
            + ("Starts as a detached background task (survives this session).\n" if background else "")
            + f"Why it asks: the command matches destructive rule(s):\n{rule_txt}\n"
            "Approve = run this command now.   Cancel = nothing runs."
        )
        content = await c.confirm(title, detail)
        if not content or not content.get("approve"):
            c.audit(name, "exec", command=command, decision="denied",
                    detail="gated: " + ", ".join(h["id"] for h in hits))
            return (f"[DENIED] The command was not approved"
                    f"{' (user declined or prompt timed out)' if hits else ''} and nothing was run.\n"
                    f"Matched: {', '.join(h['id'] for h in hits)}")
        decision = "confirmed"

    if background:
        try:
            info = await c.broker.start_task(vault, name, command, sudo=sudo)
        except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
            c.audit(name, "exec", command=command, decision="error",
                    detail=f"background: {str(exc)[:180]}")
            return f"[ERROR] background start on {name}: {exc}"
        c.audit(name, "exec", command=command, decision=decision,
                detail=f"background task {info['task_id']}" + (" sudo" if sudo else ""))
        return (f"Started background task {info['task_id']} on {meta['name']}.\n"
                f"command: {command}\n"
                f"sudo:    {'yes' if sudo else 'no'}\n"
                f"poll:    task_status(task_id=\"{info['task_id']}\")\n"
                f"logs:    task_logs(task_id=\"{info['task_id']}\", lines=100)\n"
                f"The task runs detached in its own session on the server and survives "
                f"this session ending. Poll task_status until it reports state=exited.")

    try:
        result = await c.broker.exec(vault, name, command, sudo=sudo, timeout_s=timeout_s)
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        c.audit(name, "exec", command=command, decision="error", detail=str(exc)[:200])
        return f"[ERROR] exec on {name}: {exc}"

    c.audit(name, "exec", command=command, exit_code=result["exit_code"],
            duration_ms=result["duration_ms"], decision=decision,
            detail="sudo" if sudo else "")
    out_s, cut_s = _clip(result["stdout"])
    err_s, cut_e = _clip(result["stderr"])
    parts = [f"exit: {result['exit_code']}" + (" (timed out, SIGKILLed)" if result["timed_out"] else ""),
             f"duration: {result['duration_ms']} ms",
             f"sudo: {'yes (vault-supplied password)' if sudo else 'no'}"]
    if decision == "confirmed":
        parts.append("approval: user-confirmed via prompt")
    parts.append(f"stdout:\n{out_s or '(empty)'}")
    parts.append(f"stderr:\n{err_s or '(empty)'}")
    if cut_s or cut_e:
        parts.append("[output truncated]")
    return "\n".join(parts)


async def task_status(args: dict, c: Ctx) -> str:
    tid = args["task_id"]
    vault, task = c.vaults.find_task(tid)
    if vault is None:
        return f"[ERROR] no task {tid!r} in the project or global vault"
    meta = vault.get_server(task["server"])
    if meta is None:
        return f"[ERROR] task {tid!r} refers to unknown server {task['server']!r}"
    try:
        probe = await c.broker.task_probe(vault, task["server"], task["dir"])
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        return f"[ERROR] task_status: {exc}"
    vault.update_task(tid, status=probe["state"], exit_code=probe["exit_code"],
                      pid=int(probe["pid"]) if probe["pid"].isdigit() else None)
    state = probe["state"]
    lines = [f"task:     {tid}",
             f"server:   {task['server']}",
             f"state:    {state}" + (f"  exit={probe['exit_code']}" if probe["exit_code"] is not None else ""),
             f"sudo:     {'yes' if task['sudo'] else 'no'}",
             f"pid:      {probe['pid'] or '(none)'}",
             f"started:  {task['started_at']}",
             f"command:  {task['command']}"]
    if probe["final"]:
        lines.append("done:     yes — final state; logs via task_logs")
    return "\n".join(lines)


async def task_logs(args: dict, c: Ctx) -> str:
    tid = args["task_id"]
    lines_n = min(int(args.get("lines", 100)), 2000)
    vault, task = c.vaults.find_task(tid)
    if vault is None:
        return f"[ERROR] no task {tid!r} in the project or global vault"
    try:
        out = await c.broker.task_logs(vault, task["server"], task["dir"], lines_n)
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        return f"[ERROR] task_logs: {exc}"
    body, cut = _clip(out)
    return f"task {tid} log (last {lines_n} lines):\n{body or '(empty)'}" + ("\n[truncated]" if cut else "")


async def task_kill(args: dict, c: Ctx) -> str:
    tid = args["task_id"]
    vault, task = c.vaults.find_task(tid)
    if vault is None:
        return f"[ERROR] no task {tid!r} in the project or global vault"
    content = await c.confirm(
        f"Terminate background task {tid} on {task['server']}?",
        f"Task command: {task['command']}\n"
        "Sends SIGTERM to the task's whole process group on the server; the task ends "
        "immediately and cannot be resumed.\n"
        "Approve = terminate it now.   Cancel = leave it running.")
    if not content or not content.get("approve"):
        c.audit(task["server"], "task_kill", command=task["command"], decision="denied",
                detail=tid)
        return "[DENIED] The task was not terminated."
    try:
        result = await c.broker.task_kill(vault, task["server"], task["dir"], bool(task["sudo"]))
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        c.audit(task["server"], "task_kill", command=task["command"], decision="error",
                detail=f"{tid}: {str(exc)[:150]}")
        return f"[ERROR] task_kill: {exc}"
    c.audit(task["server"], "task_kill", command=task["command"], decision="changed",
            detail=f"{tid} {result['detail']}")
    if result["killed"]:
        vault.update_task(tid, status="killed")
        return f"Task {tid} terminated (SIGTERM to process group)."
    return f"Task {tid} did not terminate: {result.get('detail') or result.get('reason') or 'unknown'}"


async def task_list(args: dict, c: Ctx) -> str:
    server = args.get("server")
    rows = []
    for v in c.vaults.vaults:
        rows.extend(v.list_tasks(server))
    rows.sort(key=lambda t: t["started_at"], reverse=True)
    limit = min(int(args.get("limit", 20)), 100)
    rows = rows[:limit]
    if not rows:
        return "No background tasks recorded." + (f" (server filter: {server})" if server else "")
    out = ["Background tasks (newest first; state is last-known — use task_status for live):"]
    for t in rows:
        out.append(f"{t['id']}  {t['server']:18s} {t['status']:9s}"
                   + (f" exit={t['exit_code']}" if t["exit_code"] is not None else "")
                   + f"  started {t['started_at']}  # {t['command'][:80]}")
    return "\n".join(out)


async def read_file(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    max_bytes = min(int(args.get("max_bytes", 200_000)), 2_000_000)
    try:
        result = await c.broker.read_file(vault, meta["name"], args["path"], max_bytes)
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        c.audit(meta["name"], "read_file", command=args["path"], decision="error", detail=str(exc)[:200])
        return f"[ERROR] read_file on {meta['name']}: {exc}"
    c.audit(meta["name"], "read_file", command=args["path"], decision="ran")
    note = (f"\n[truncated: file is {result['size']} bytes, showing first {max_bytes}]"
            if result["truncated"] else "")
    return f"path: {args['path']} ({result['size']} bytes){note}\n\n{result['content']}"


async def write_file(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    try:
        result = await c.broker.write_file(vault, meta["name"], args["path"],
                                           args["content"], args.get("mode"))
    except (asyncssh.Error, RuntimeError, ValueError, KeyError) as exc:
        c.audit(meta["name"], "write_file", command=args["path"], decision="error", detail=str(exc)[:200])
        return f"[ERROR] write_file on {meta['name']}: {exc}"
    c.audit(meta["name"], "write_file", command=args["path"], decision="changed",
            detail=f"{result['bytes']} bytes, atomic")
    return (f"Wrote {result['bytes']} bytes to {meta['name']}:{args['path']} "
            f"(atomic tmp+rename{', mode ' + args['mode'] if args.get('mode') else ''}).")


async def upload(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    try:
        result = await c.broker.upload(vault, meta["name"], args["local_path"], args["remote_path"])
    except (asyncssh.Error, RuntimeError, ValueError, KeyError, OSError) as exc:
        c.audit(meta["name"], "upload", command=args["remote_path"], decision="error", detail=str(exc)[:200])
        return f"[ERROR] upload to {meta['name']}: {exc}"
    c.audit(meta["name"], "upload", command=args["remote_path"], decision="changed",
            detail=f"from {args['local_path']}")
    return f"Uploaded {args['local_path']} -> {meta['name']}:{result['remote_path']}"


async def download(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    try:
        result = await c.broker.download(vault, meta["name"], args["remote_path"], args["local_path"])
    except (asyncssh.Error, RuntimeError, ValueError, KeyError, OSError) as exc:
        c.audit(meta["name"], "download", command=args["remote_path"], decision="error", detail=str(exc)[:200])
        return f"[ERROR] download from {meta['name']}: {exc}"
    c.audit(meta["name"], "download", command=args["remote_path"], decision="ran",
            detail=f"to {args['local_path']}")
    return f"Downloaded {meta['name']}:{args['remote_path']} -> {result['local_path']}"


async def list_secrets(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    secs = vault.list_secrets(meta["name"])
    if not secs:
        return f"No secrets stored for {meta['name']}."
    lines = [f"{s['kind']}" + (f"  [{s['label']}]" if s["label"] else "") + f"  set {s['set_at']}"
             for s in secs]
    return f"Secrets on {meta['name']} (metadata only — values are never returned):\n" + "\n".join(lines)


async def audit_tail(args: dict, c: Ctx) -> str:
    n = min(int(args.get("n", 20)), 200)
    entries: list[dict] = []
    for vault in c.vaults.vaults:
        entries.extend(vault.audit_tail(n))
    entries.sort(key=lambda e: e["ts"], reverse=True)
    entries = entries[:n]
    if not entries:
        return "Audit log is empty."
    lines = []
    for e in entries:
        dec = "" if e["decision"] == "ran" else f" ({e['decision']})"
        extra = f"  [{e['detail']}]" if e["detail"] else ""
        exit_part = f" exit={e['exit_code']}" if e["exit_code"] is not None else ""
        cmd = f"  # {e['command']}" if e["command"] else ""
        lines.append(f"{e['ts']}  {e['server'] or '-'}  {e['tool']}{dec}{exit_part}{cmd}{extra}")
    return "Latest audit entries (newest first):\n" + "\n".join(lines)


# ---------------------------------------------------------------------------
# registry CRUD (each confirmed via elicitation)
# ---------------------------------------------------------------------------


async def add_server(args: dict, c: Ctx) -> str:
    name = args["name"]
    scope = args.get("scope", "project")
    target = c.vaults.vault_for_scope(scope)
    existing, _existing_meta = c.vaults.find(name)
    if existing is target:
        return f"[ERROR] a server named {name!r} already exists in the {scope} vault — use update_server."
    shadow_note = ""
    if existing is not None:
        other = "project" if existing is c.vaults.project_vault else "global"
        shadow_note = (f"\n[note] an entry named {name!r} also exists in the {other} vault; "
                       f"the {scope} one now shadows it for lookups.")
    content = await c.confirm(
        f"Register new {scope} server {name} ({args['host']}:{args.get('port', 22)})?",
        f"Adds this server entry to the {scope} vault:\n"
        f"  name:  {name}\n"
        f"  host:  {args['host']}  port: {args.get('port', 22)}\n"
        f"  user:  {args['username']}\n"
        f"  auth:  {args['auth_type']}" + (f" via {args['key_path']}" if args.get("key_path") else "") + "\n"
        f"  tags:  {', '.join(args.get('tags') or []) or '(none)'}\n"
        f"  notes: {args.get('notes') or '(none)'}\n"
        "Approve = register it.   Cancel = nothing changes.")
    if not content or not content.get("approve"):
        c.audit("", "add_server", decision="denied", detail=name)
        return "[DENIED] Server was not registered."
    target.add_server(name, args["host"], int(args.get("port", 22)), args["username"],
                      args["auth_type"], key_path=args.get("key_path"),
                      tags=args.get("tags") or [], notes=args.get("notes") or "")
    c.audit(name, "add_server", decision="changed", detail=f"registered in {scope} vault")
    hints = ""
    if args["auth_type"] in ("password", "key_pass", "key_pem"):
        needed = {"password": "login_password", "key_pass": "key_passphrase",
                  "key_pem": "private_key"}[args["auth_type"]]
        hints = (f"\nNext step: set the required secret — call set_secret(name={name!r}, kind={needed!r}) "
                 f"WITHOUT a value so it is prompted privately, or use the CLI.")
    if scope == "project":
        hints += "\nThis entry is stored in the current project's vault only."
    return f"Registered {name!r} ({args['host']}:{args.get('port', 22)}) in the {scope} vault.{shadow_note}{hints}"


async def update_server(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    changes = args.get("changes") or {}
    allowed = {"host", "port", "username", "auth_type", "key_path", "tags", "notes", "enabled"}
    diff = [f"  {k}: {meta.get(k)} -> {v}" for k, v in changes.items() if k in allowed and v is not None]
    if not diff:
        return "[ERROR] no valid fields to change (allowed: " + ", ".join(sorted(allowed)) + ")"
    content = await c.confirm(
        f"Change settings of server {args['name']}?",
        "Applies these changes to the vault entry:\n" + "\n".join(diff) +
        "\nApprove = apply them.   Cancel = keep the current values.")
    if not content or not content.get("approve"):
        c.audit(meta["name"], "update_server", decision="denied", detail="; ".join(diff))
        return "[DENIED] Nothing was changed."
    vault.update_server(meta["name"], changes)
    c.audit(meta["name"], "update_server", decision="changed", detail="; ".join(diff))
    return "Updated:\n" + "\n".join(diff)


async def remove_server(args: dict, c: Ctx) -> str:
    vault, meta = c.resolve(args["name"])
    nsec = len(vault.list_secrets(meta["name"]))
    content = await c.confirm(
        f"Delete server {meta['name']} ({meta['host']}) and its data?",
        f"Removes the vault entry for {meta['username']}@{meta['host']}:{meta['port']}, "
        f"its {nsec} stored secret(s), and pinned host keys. This cannot be undone.\n"
        "Approve = delete permanently.   Cancel = keep it.")
    if not content or not content.get("approve"):
        c.audit(meta["name"], "remove_server", decision="denied")
        return "[DENIED] Server was not removed."
    vault.remove_server(meta["name"])
    c.audit("", "remove_server", decision="changed", detail=f"removed {meta['name']}")
    return f"Removed {meta['name']!r} and its secrets from the vault."


async def set_secret(args: dict, c: Ctx) -> str:
    name = args["name"]
    kind = args["kind"]
    label = args.get("label", "")
    vault, meta = c.resolve(name)
    if kind not in vault_mod.SECRET_KINDS:
        return f"[ERROR] kind must be one of: {', '.join(sorted(vault_mod.SECRET_KINDS))}"

    value = args.get("value")
    inline = bool(value)
    if not inline:
        lab = f" [{label}]" if label else ""
        content = await c.confirm_secret(
            f"Enter {kind}{lab} for {meta['name']}",
            f"Type the {kind}{lab} for server {meta['name']} "
            f"({meta['username']}@{meta['host']}).\n"
            "The value goes straight to the encrypted vault — it is never shown to the agent "
            "or written to logs. Cancel or leave empty to abort.")
        if not content or not content.get("secret"):
            c.audit(name, "set_secret", decision="denied", detail=kind)
            return "[DENIED] No secret was entered; nothing stored."
        value = content["secret"]

    try:
        vault.set_secret(meta["name"], kind, value, label)
    except ValueError as exc:
        return f"[ERROR] {exc}"
    except Exception as exc:  # noqa: BLE001 — never leak the value in errors
        return f"[ERROR] could not store secret: {type(exc).__name__}"
    note = ("[warn] value was supplied inline by the agent, so it is now part of this "
            "conversation's context. Prefer omitting 'value' next time so the UI "
            "prompt collects it privately.\n") if inline else ""
    c.audit(name, "set_secret", decision="changed",
            detail=kind + (f" [{label}]" if label else ""))
    return f"{note}Stored {kind}" + (f" [{label}]" if label else "") + f" for {meta['name']}."


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required}


S_NAME = {"type": "string", "description": "server name in the vault"}
_NAME_REQ = ["name"]

TOOL_SCHEMAS: dict[str, dict] = {
    "list_servers": {
        "description": ("List registered servers from the project and global vaults with "
                        "connection metadata and which secret kinds are stored. Never returns secrets."),
        "inputSchema": _schema({"scope": {"type": "string", "enum": ["all", "project", "global"],
                                          "description": "restrict to one scope (default all)"}}, []),
    },
    "server_info": {
        "description": "Full non-secret details for one server, including pinned host key fingerprints.",
        "inputSchema": _schema({"name": S_NAME}, _NAME_REQ),
    },
    "test_connection": {
        "description": "Connect to a server and run `true`; reports reachability and latency.",
        "inputSchema": _schema({"name": S_NAME}, _NAME_REQ),
    },
    "exec": {
        "description": ("Run a shell command on a server. sudo=true runs it as root using the vault-stored "
                        "sudo password (never exposed). background=true detaches the command into its own "
                        "session on the server and returns a task_id immediately (poll with task_status, "
                        "read task_logs, terminate with task_kill); background tasks survive this session. "
                        "Destructive-pattern commands trigger a user confirmation prompt and are aborted "
                        "if declined, not answered, or unsupported."),
        "inputSchema": _schema({
            "name": S_NAME,
            "command": {"type": "string", "description": "shell command to run"},
            "sudo": {"type": "boolean", "description": "run as root (default false)"},
            "background": {"type": "boolean",
                           "description": "detach into a background task, return task_id (default false)"},
            "timeout_s": {"type": "number", "description": "kill after N seconds (default 30, max 300; foreground only)"},
        }, ["name", "command"]),
    },
    "task_status": {
        "description": ("Live status of a background task: running/exited/dead, exit code, pid, whether it is "
                        "final. Keep polling until state=exited."),
        "inputSchema": _schema({"task_id": {"type": "string"}}, ["task_id"]),
    },
    "task_logs": {
        "description": "Tail the combined stdout/stderr log of a background task.",
        "inputSchema": _schema({
            "task_id": {"type": "string"},
            "lines": {"type": "number", "description": "default 100, max 2000"},
        }, ["task_id"]),
    },
    "task_kill": {
        "description": "Terminate a background task (SIGTERM to its process group). Requires user confirmation.",
        "inputSchema": _schema({"task_id": {"type": "string"}}, ["task_id"]),
    },
    "task_list": {
        "description": ("Background tasks recorded in the vaults (last-known state; newest first). "
                        "Use task_status for live state."),
        "inputSchema": _schema({
            "server": {"type": "string", "description": "only tasks on this server"},
            "limit": {"type": "number", "description": "default 20, max 100"},
        }, []),
    },
    "read_file": {
        "description": "Read a remote file via SFTP (size-capped).",
        "inputSchema": _schema({
            "name": S_NAME,
            "path": {"type": "string"},
            "max_bytes": {"type": "number", "description": "cap, default 200000"},
        }, ["name", "path"]),
    },
    "write_file": {
        "description": "Write a remote file atomically (tmp + rename). Audited as a change.",
        "inputSchema": _schema({
            "name": S_NAME,
            "path": {"type": "string"},
            "content": {"type": "string"},
            "mode": {"type": "string", "description": "octal mode, e.g. 600"},
        }, ["name", "path", "content"]),
    },
    "upload": {
        "description": "Upload a local file to the server via SFTP.",
        "inputSchema": _schema({"name": S_NAME,
                                "local_path": {"type": "string"},
                                "remote_path": {"type": "string"}}, ["name", "local_path", "remote_path"]),
    },
    "download": {
        "description": "Download a remote file to this machine via SFTP.",
        "inputSchema": _schema({"name": S_NAME,
                                "remote_path": {"type": "string"},
                                "local_path": {"type": "string"}}, ["name", "remote_path", "local_path"]),
    },
    "list_secrets": {
        "description": "Which secrets are stored for a server (kinds/labels/timestamps only — never values).",
        "inputSchema": _schema({"name": S_NAME}, _NAME_REQ),
    },
    "audit_tail": {
        "description": "Last N audited operations across vaults (exec, files, registry changes, denials).",
        "inputSchema": _schema({"n": {"type": "number", "description": "default 20, max 200"}}, []),
    },
    "add_server": {
        "description": ("Register a new server (scope: project or global). Requires user confirmation via "
                        "prompt. Secrets are added afterwards with set_secret."),
        "inputSchema": _schema({
            "name": S_NAME,
            "host": {"type": "string"},
            "port": {"type": "number"},
            "username": {"type": "string"},
            "auth_type": {"type": "string", "enum": sorted(vault_mod.AUTH_TYPES),
                          "description": "key_path | key_pem | password | key_pass | agent"},
            "key_path": {"type": "string", "description": "local private key file, for key auth"},
            "scope": {"type": "string", "enum": ["project", "global"], "description": "default project"},
            "tags": {"type": "array", "items": {"type": "string"}},
            "notes": {"type": "string"},
        }, ["name", "host", "username", "auth_type"]),
    },
    "update_server": {
        "description": "Change non-secret fields of a server entry. Requires user confirmation.",
        "inputSchema": _schema({
            "name": S_NAME,
            "changes": {"type": "object", "description": "fields to change, e.g. {\"port\": 2222}",
                        "properties": {"host": {"type": "string"}, "port": {"type": "number"},
                                       "username": {"type": "string"},
                                       "auth_type": {"type": "string"},
                                       "key_path": {"type": "string"},
                                       "tags": {"type": "array", "items": {"type": "string"}},
                                       "notes": {"type": "string"},
                                       "enabled": {"type": "boolean"}}},
        }, ["name", "changes"]),
    },
    "remove_server": {
        "description": "Remove a server entry together with its secrets and pinned host keys. Requires confirmation.",
        "inputSchema": _schema({"name": S_NAME}, _NAME_REQ),
    },
    "set_secret": {
        "description": ("Store or rotate a secret (kinds: login_password, sudo_password, key_passphrase, "
                        "private_key, generic[label]). Omit `value` so the user is prompted privately; "
                        "inline values land in the conversation context and are discouraged."),
        "inputSchema": _schema({
            "name": S_NAME,
            "kind": {"type": "string", "enum": sorted(vault_mod.SECRET_KINDS)},
            "label": {"type": "string", "description": "for generic secrets, e.g. an email address"},
            "value": {"type": "string", "description": "omit to prompt the user privately"},
        }, ["name", "kind"]),
    },
}

READ_ONLY_TOOLS = {"list_servers", "server_info", "test_connection", "list_secrets",
                   "audit_tail", "task_status", "task_logs", "task_list"}

IMPLS = {
    "list_servers": list_servers, "server_info": server_info, "test_connection": test_connection,
    "exec": do_exec, "read_file": read_file, "write_file": write_file,
    "upload": upload, "download": download, "list_secrets": list_secrets,
    "audit_tail": audit_tail, "add_server": add_server, "update_server": update_server,
    "remove_server": remove_server, "set_secret": set_secret,
    "task_status": task_status, "task_logs": task_logs, "task_kill": task_kill,
    "task_list": task_list,
}


# ---------------------------------------------------------------------------
# server wiring
# ---------------------------------------------------------------------------


@server.list_tools()
async def _list_tools() -> list[types.Tool]:
    return [types.Tool(name=n, description=s["description"], inputSchema=s["inputSchema"],
                       annotations=types.ToolAnnotations(readOnlyHint=True, openWorldHint=False))
            if n in READ_ONLY_TOOLS else
            types.Tool(name=n, description=s["description"], inputSchema=s["inputSchema"],
                       annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=True,
                                                         openWorldHint=False))
            for n, s in TOOL_SCHEMAS.items()]


@server.call_tool()
async def _call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    impl = IMPLS.get(name)
    if impl is None:
        return [types.TextContent(type="text", text=f"[ERROR] unknown tool {name!r}")]
    try:
        text = await impl(arguments or {}, ctx)
    except KeyError as exc:
        text = f"[ERROR] {exc.args[0] if exc.args else exc}"
    except Exception as exc:  # noqa: BLE001 — the server must never crash on one call
        print(f"[server-manager] {name} failed: {exc!r}", file=sys.stderr)
        text = f"[ERROR] {name} failed: {type(exc).__name__}: {exc}"
    return [types.TextContent(type="text", text=text)]


async def main() -> None:
    global ctx
    import logging
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="[server-manager] %(levelname)s %(message)s")
    ctx = Ctx()
    try:
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
    finally:
        await ctx.broker.close_all()
        ctx.vaults.close()


if __name__ == "__main__":
    asyncio.run(main())
