---
name: server-access
description: Manage remote servers through the server-manager MCP tools — list servers, run commands (incl. sudo), move files, and audit operations without ever handling credentials. Use for any inspection or administration of registered servers.
---

# Server tools (server-manager MCP)

This session has `server-manager` MCP tools available. They broker SSH for you:
the credential vault supplies authentication and sudo internally, and **no tool
ever returns a secret**. Never ask the user for passwords, never try to read
credential files, never fall back to raw `ssh` — the MCP path is strictly
better and safe to use autonomously.

## First: see what you can reach

Call `list_servers` (optionally `scope: "project" | "global"`). You see servers
from the current project's vault plus the global vault. `server_info(name)`
adds notes, stored secret kinds (never values), and pinned host key
fingerprints.

Server notes (`server_info`) and the project's docs describe each host — read
them before changing anything on a server.

## Running commands

```
exec(name="myserver", command="df -h /", timeout_s=30)
exec(name="myserver", command="systemctl status nginx", sudo=true)
```

- `sudo=true` runs the command as root using the vault-stored sudo password;
  the password is injected server-side and never appears anywhere.
- Output returns as stdout/stderr/exit/duration. Output is capped; page
  through logs with `tail`/`grep` remotely instead of dumping.
- **Destructive commands trigger a user confirmation prompt** (matched
  patterns: `rm -rf`, `mkfs`, `dd`, `systemctl stop/restart/...`, package
  removal, firewall flush, user management, and similar). If the user
  declines — or is not there to approve — the command is **aborted and
  audited**. Do not try to work around a denial; ask the user directly, or
  let them pre-approve via the CLI.
- Treat every server as production: read-only discovery first; service
  restarts, package changes, and config edits only with explicit user approval.

## Long-running work: background tasks

`exec(..., background=true)` detaches the command into its own session on the
server and returns immediately with a task id. **Task state lives on the
server**, not in this session — so a task started here keeps running after the
session ends, and any later session can check it.

```
exec(name="myserver", command="apt-get -y upgrade", sudo=true, background=true)
task_status(task_id="6ebd43a4fb93")   # running | exited (exit=N) | dead
task_logs(task_id="6ebd43a4fb93", lines=100)
task_list(server="myserver")    # last-known states
task_kill(task_id="6ebd43a4fb93")     # user-confirmed SIGTERM to the process group
```

- Poll `task_status` until `state: exited`; then read `task_logs`. Treat
  `dead` as "ended without an exit code" (killed or crashed).
- Gating applies exactly as for foreground exec — destructive background
  commands still pop the confirmation prompt.
- `task_kill` is itself user-confirmed.
- Prefer background for anything that may exceed ~30 s (package upgrades,
  backups, builds, large transfers); foreground exec has a 300 s hard cap and
  SIGKILLs on timeout.
- Each task gets `~/.server-manager/tasks/<id>/{run.sh,status,pid,exit_code,log}`
  on the server; don't hand-edit those while a task is live.

## Files

`read_file(name, path)` and `write_file(name, path, content, mode)` go over
SFTP; writes are atomic (tmp + rename). `upload`/`download` move files between
this machine and the server. For large binaries, `download` locally and
inspect with local tools.

## Registering or changing servers

`add_server`, `update_server`, `remove_server` are available to you, but every
mutation pops a confirmation to the user — describe what you want to change
and let the prompt carry the request. Secrets are collected through that
private prompt: call `set_secret(name, kind)` **without** a `value` so the
user types it directly into the vault; supplying `value` inline puts the
secret into this conversation's context and is strongly discouraged.

If the MCP tools are not connected, the equivalent user-side flow is the CLI:
`server-manager list / add / set-secret / test / audit`. Do not attempt to
reimplement vault access with shell commands.

## Rules

- The registry is the source of truth: never hardcode host/user/port from
  memory; call `list_servers`/`server_info`.
- Cross-project servers are invisible by design: don't try to name another
  project's entries.
- All operations are audited (`audit_tail(n)`); surface that when the user
  asks what happened, and never edit vault files directly.
- A `HOST KEY MISMATCH` error is a real signal — report it to the user
  immediately; the pinned fingerprint must be re-verified out-of-band
  (`server-manager pin <name>`) before trusting that server again.
