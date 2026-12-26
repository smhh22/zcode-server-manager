#!/usr/bin/env python3
"""server-manager CLI — user-owned administration of the credential vault.

Run this from a terminal, never through an agent: secret values are collected
with getpass or --from-file, never from command-line arguments. The MCP tools
in server.py are the agent-facing read/exec surface; anything that mutates the
registry is fine to do here with full visibility.

Examples:
  server-manager list
  server-manager add mybox --host mybox.example.com --user ops --auth key_path \
      --key-path ~/.ssh/id_ed25519 --scope global --tag web
  server-manager set-secret mybox sudo_password          # prompts
  server-manager set-secret mybox generic --label a@x    # prompts
  server-manager audit -n 50
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "mcp_server"))

import asyncssh  # noqa: E402

import vault as vault_mod  # noqa: E402
from ssh_pool import SshBroker, fingerprint  # noqa: E402


def open_vaults(args) -> vault_mod.VaultSet:
    return vault_mod.VaultSet(project_dir=args.project, global_dir=vault_mod.global_vault_dir())


def read_secret_from_file(path: str) -> str:
    p = Path(path).expanduser()
    value = p.read_text().strip()
    if not value:
        raise SystemExit(f"[ERROR] {p} is empty")
    if "\n" in value:
        raise SystemExit(f"[ERROR] {p} must contain exactly one line (the bare secret)")
    import os
    mode = os.stat(p).st_mode & 0o777
    if mode != 0o600:
        print(f"[warn] {p} is mode {oct(mode)} — tighten it to 600.", file=sys.stderr)
    return value


def prompt_secret(prompt: str) -> str:
    value = getpass.getpass(prompt).strip()
    if not value:
        raise SystemExit("[ERROR] empty value, aborting")
    return value


# ---- commands -------------------------------------------------------------


def cmd_list(args) -> int:
    vs = open_vaults(args)
    try:
        scopes = []
        if args.scope in ("all", "project") and vs.project_vault:
            scopes.append(("project", vs.project_vault))
        if args.scope in ("all", "global"):
            scopes.append(("global", vs.global_vault))
        total = 0
        for scope_name, v in scopes:
            servers = v.list_servers()
            if not servers:
                continue
            print(f"== {scope_name} vault ({v.dir}) ==")
            for m in servers:
                secs = ", ".join(s["kind"] + (f"[{s['label']}]" if s["label"] else "")
                                 for s in v.list_secrets(m["name"])) or "(no secrets)"
                print(f"  {m['name']:20s} {m['username']}@{m['host']}:{m['port']:<5} "
                      f"{m['auth_type']:9s} {'disabled' if not m['enabled'] else '':9s} {secs}")
                total += 1
        print(f"{total} server(s)" if total else "No servers registered.")
    finally:
        vs.close()
    return 0


def cmd_info(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        scope = "project" if vault is vs.project_vault else "global"
        print(f"name:     {meta['name']}  ({scope} vault: {vault.dir})")
        print(f"host:     {meta['host']}:{meta['port']}")
        print(f"user:     {meta['username']}")
        print(f"auth:     {meta['auth_type']}" + (f" via {meta['key_path']}" if meta["key_path"] else ""))
        print(f"tags:     {', '.join(meta['tags']) or '(none)'}")
        print(f"enabled:  {meta['enabled']}")
        if meta["notes"]:
            print(f"notes:    {meta['notes']}")
        for s in vault.list_secrets(meta["name"]):
            print(f"secret:   {s['kind']}" + (f" [{s['label']}]" if s["label"] else "") + f" set {s['set_at']}")
        row = vault._server_row(meta["name"])
        for r in vault._db.execute(
                "SELECT algo, pubkey, pinned_at FROM host_keys WHERE server_id=?", (row["id"],)):
            print(f"host key: {r['algo']} {fingerprint(r['pubkey'])} pinned {r['pinned_at']}")
    finally:
        vs.close()
    return 0


def cmd_add(args) -> int:
    if args.auth in ("password", "key_pass", "key_pem") and not args.set:
        print(f"[note] auth_type {args.auth} needs a secret; add it afterwards with set-secret.")
    vs = open_vaults(args)
    try:
        vault = vs.vault_for_scope(args.scope)
        if vault.get_server(args.name):
            raise SystemExit(f"[ERROR] {args.name!r} already exists in the {args.scope} vault")
        vault.add_server(args.name, args.host, args.port, args.user, args.auth,
                         key_path=args.key_path, tags=args.tag or [], notes=args.notes or "")
        vault.audit(args.name, "add", decision="changed", detail=f"cli add ({args.scope})")
        print(f"Added {args.name!r} to the {args.scope} vault.")
        if args.set:
            vault.set_secret(args.name, args.set, prompt_secret(f"value for {args.set}: "))
            print(f"Stored {args.set}.")
        vault_, meta = vs.find(args.name)
        print(f"Next: `server-manager test {args.name}` (first connect pins the host key).")
    finally:
        vs.close()
    return 0


def cmd_edit(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        changes = {k: v for k, v in {
            "host": args.host, "port": args.port, "username": args.user,
            "auth_type": args.auth, "key_path": args.key_path,
            "tags": args.tag, "notes": args.notes,
            "enabled": None if args.enable is args.disable else args.enable,
        }.items() if v is not None}
        if not changes:
            raise SystemExit("[ERROR] nothing to change")
        vault.update_server(args.name, changes)
        vault.audit(args.name, "edit", decision="changed", detail=str(changes))
        print(f"Updated {args.name!r}: {changes}")
    finally:
        vs.close()
    return 0


def cmd_remove(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        if not args.yes:
            reply = input(f"Remove {meta['name']!r} ({meta['host']}) and all its secrets? [y/N] ")
            if reply.strip().lower() not in ("y", "yes"):
                print("Aborted.")
                return 1
        vault.remove_server(args.name)
        vault.audit("", "remove", decision="changed", detail=f"removed {meta['name']} (cli)")
        print(f"Removed {meta['name']!r}.")
    finally:
        vs.close()
    return 0


def cmd_set_secret(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        if args.from_file:
            value = read_secret_from_file(args.from_file)
        else:
            value = prompt_secret(f"value for {args.kind}" + (f" [{args.label}]" if args.label else "") + ": ")
        vault.set_secret(meta["name"], args.kind, value, args.label)
        vault.audit(meta["name"], "set_secret", decision="changed",
                    detail=args.kind + (f" [{args.label}]" if args.label else "") + " (cli)")
        print(f"Stored {args.kind}" + (f" [{args.label}]" if args.label else "") + f" for {meta['name']!r}.")
    finally:
        vs.close()
    return 0


def cmd_del_secret(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        if vault.delete_secret(meta["name"], args.kind, args.label):
            vault.audit(meta["name"], "del_secret", decision="changed", detail=args.kind)
            print("Deleted.")
            return 0
        print("No matching secret found.")
        return 1
    finally:
        vs.close()
    return 0


def cmd_pin(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        if args.fingerprint:
            raise SystemExit("[ERROR] --fingerprint expects a full public key blob; "
                             "connect once instead — the first connect pins automatically.")
        broker = SshBroker(vs)
        try:
            result = asyncio.run(broker.test_connection(vault, meta["name"]))
        finally:
            asyncio.run(broker.close_all())
        if not result["ok"]:
            raise SystemExit("[ERROR] connection failed — nothing pinned")
        row = vault._server_row(meta["name"])
        print(f"Connected. Pinned keys for {meta['name']!r}:")
        for r in vault._db.execute(
                "SELECT algo, pubkey, pinned_at FROM host_keys WHERE server_id=?", (row["id"],)):
            print(f"  {r['algo']}  {fingerprint(r['pubkey'])}  (pinned {r['pinned_at']})")
    finally:
        vs.close()
    return 0


def cmd_test(args) -> int:
    vs = open_vaults(args)
    try:
        vault, meta = vs.find(args.name)
        if vault is None:
            raise SystemExit(f"[ERROR] no server named {args.name!r}")
        broker = SshBroker(vs)
        try:
            result = asyncio.run(broker.test_connection(vault, meta["name"]))
        finally:
            asyncio.run(broker.close_all())
        print(f"{meta['name']}: {'OK' if result['ok'] else 'FAILED'} ({result['latency_ms']} ms)")
        return 0 if result["ok"] else 1
    finally:
        vs.close()
    return 0


def cmd_audit(args) -> int:
    vs = open_vaults(args)
    try:
        entries = []
        for v in vs.vaults:
            entries.extend(v.audit_tail(args.n))
        entries.sort(key=lambda e: e["ts"], reverse=True)
        for e in entries[: args.n]:
            cmd = f"  # {e['command']}" if e["command"] else ""
            extra = f"  [{e['detail']}]" if e["detail"] else ""
            exit_part = f" exit={e['exit_code']}" if e["exit_code"] is not None else ""
            print(f"{e['ts']}  {e['server'] or '-':18s} {e['tool']:14s} {e['decision']:8s}{exit_part}{cmd}{extra}")
        if not entries:
            print("Audit log is empty.")
    finally:
        vs.close()
    return 0


def cmd_patterns(args) -> int:
    vs = vault_mod.VaultSet(project_dir=args.project, global_dir=vault_mod.global_vault_dir())
    try:
        from gating import write_default_patterns, load_rules
        path = vs.global_vault.dir / "gate_patterns.json"
        write_default_patterns(path)
        rules = load_rules(path)
        print(f"Gate patterns: {path} ({len(rules)} rules) — edit to customize, no release needed:")
        for r in rules:
            print(f"  {r['id']:20s} {r['description']}")
    finally:
        vs.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="server-manager",
                                 description="Credential vault + SSH broker administration")
    ap.add_argument("--project", help="also use the project vault at <dir>/.zcode/server-manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list")
    p.add_argument("--scope", choices=["all", "project", "global"], default="all")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("info")
    p.add_argument("name")
    p.set_defaults(fn=cmd_info)

    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("--host", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--auth", required=True,
                   choices=sorted(vault_mod.AUTH_TYPES))
    p.add_argument("--key-path")
    p.add_argument("--scope", choices=["global", "project"], default="global")
    p.add_argument("--tag", action="append")
    p.add_argument("--notes")
    p.add_argument("--set", choices=sorted(vault_mod.SECRET_KINDS),
                   help="prompt for this secret right after adding")
    p.set_defaults(fn=cmd_add)

    p = sub.add_parser("edit")
    p.add_argument("name")
    p.add_argument("--host"), p.add_argument("--port", type=int), p.add_argument("--user")
    p.add_argument("--auth", choices=sorted(vault_mod.AUTH_TYPES))
    p.add_argument("--key-path"), p.add_argument("--tag", action="append"), p.add_argument("--notes")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--enable", dest="enable", action="store_true")
    g.add_argument("--disable", dest="enable", action="store_false")
    p.set_defaults(enable=None, fn=cmd_edit)

    p = sub.add_parser("remove")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_remove)

    p = sub.add_parser("set-secret")
    p.add_argument("name")
    p.add_argument("kind", choices=sorted(vault_mod.SECRET_KINDS))
    p.add_argument("--label", default="")
    p.add_argument("--from-file", help="read the secret from a 0600 file instead of prompting")
    p.set_defaults(fn=cmd_set_secret)

    p = sub.add_parser("del-secret")
    p.add_argument("name")
    p.add_argument("kind", choices=sorted(vault_mod.SECRET_KINDS))
    p.add_argument("--label", default="")
    p.set_defaults(fn=cmd_del_secret)

    p = sub.add_parser("pin")
    p.add_argument("name")
    p.add_argument("--fingerprint", help="pre-pin an out-of-band verified key blob")
    p.set_defaults(fn=cmd_pin)

    p = sub.add_parser("test")
    p.add_argument("name")
    p.set_defaults(fn=cmd_test)

    p = sub.add_parser("audit")
    p.add_argument("-n", type=int, default=50)
    p.set_defaults(fn=cmd_audit)

    p = sub.add_parser("patterns")
    p.set_defaults(fn=cmd_patterns)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
