# server-manager

A **ZCode plugin**: an encrypted credential vault + SSH broker MCP server.

Agents administer remote servers through 18 MCP tools — run commands (including
sudo), move files, start/query background jobs — and **never see a secret**. The
vault owns the credentials; the broker authenticates; every operation is audited.

- **Encrypted vault** — SQLite + AES-256-GCM secrets (per-vault 0600 key file, AAD
  bound to row + field). No tool ever returns a secret; `list_secrets` exposes only
  kinds, labels and timestamps.
- **SSH broker** — password, private key (path or stored PEM), key+passphrase, or
  ssh-agent auth; host keys are pinned on first connect (TOFU) and hard-fail on
  mismatch with fingerprints shown.
- **Gated by confirmation** — commands matching destructive patterns (rm -rf, mkfs,
  dd, systemctl stop/restart, package removal, firewall flush, user management, …)
  and every registry mutation (`add/update/remove_server`, `set_secret`) ask the user
  through MCP elicitation. Decline, timeout, or a client that cannot prompt → the
  action is aborted and audited (fail closed). Rules live in an editable
  `gate_patterns.json` — no release needed to tune them.
- **Background tasks** — `exec(background=true)` detaches the command in its own
  session on the server and returns a task id. Task state lives on the remote host
  (`~/.server-manager/tasks/<id>/`), so tasks survive the session ending and can be
  polled from any later session (`task_status`, `task_logs`, `task_kill`, `task_list`).
- **Global + per-project vaults** — project entries shadow global ones by name;
  cross-project entries are invisible to a session.
- **Audit trail** — every exec, file op, registry change and denial is recorded.
- **User CLI** — `cli.py` for registry administration from a terminal (secrets via
  `getpass`, never argv).

## Requirements

- ZCode Desktop
- Python **3.10+** with the server's dependencies:

```bash
python3 -m pip install -r plugins/server-manager/requirements.txt
# mcp>=1.26, asyncssh>=2.24, cryptography
```

The plugin's launcher (`plugins/server-manager/bin/run.sh`) picks the first
Python interpreter it finds that can import `mcp`, `asyncssh` and `cryptography`
(set `SM_PYTHON=/path/to/python` to force one).

## Install

1. In ZCode, open **Plugin Marketplace → Add → Add Plugin Marketplace** and give
   this repository's URL (`https://github.com/smhh22/zcode-server-manager`).
2. Open **Personal → `zcode-server-manager` → Server Manager → Install**.
3. Start a new task — the `server-manager` tools appear as MCP tools, and the
   bundled `server-access` skill teaches how to use them.

## Quick start

Either let an agent register a server (it will prompt you via the app to confirm):
`add_server(name="mybox", host="mybox.example.com", username="ops", auth_type="key_path", key_path="~/.ssh/id_ed25519")`
then `set_secret(name="mybox", kind="sudo_password")` — leave `value` out so the
prompt collects the secret privately.

Or use the CLI in a terminal:

```bash
python3 plugins/server-manager/cli.py add mybox --host mybox.example.com \
    --user ops --auth key_path --key-path ~/.ssh/id_ed25519
python3 plugins/server-manager/cli.py set-secret mybox sudo_password   # prompts
python3 plugins/server-manager/cli.py test mybox
python3 plugins/server-manager/cli.py list
```

## MCP tools (18)

| Tools | What they do |
|---|---|
| `list_servers`, `server_info`, `test_connection` | Discovery — metadata only, never secrets |
| `exec(name, command, sudo=false, background=false, timeout_s=30)` | Run a command; `sudo=true` uses the vault-stored sudo password; `background=true` returns a task id |
| `task_status`, `task_logs`, `task_kill`, `task_list` | Background task lifecycle |
| `read_file`, `write_file`, `upload`, `download` | SFTP; writes are atomic (tmp + rename) |
| `list_secrets` | Which secrets are stored (kinds/labels only) |
| `audit_tail` | Recent audited operations |
| `add_server`, `update_server`, `remove_server`, `set_secret` | Registry CRUD — each confirmed by the user via elicitation |

`auth_type` is one of `key_path`, `key_pem`, `password`, `key_pass`, `agent`.
Stored secret kinds: `login_password`, `sudo_password`, `key_passphrase`,
`private_key`, `generic` (with a `label`).

## How credentials are handled

- Secrets live only in the vault. The broker feeds them directly to SSH/sudo
  (`sudo -k -S` reads the password from stdin) — never argv, transcripts, or logs.
- A tool response never contains a secret value.
- Honest boundary: the MCP runs as the same OS user as agent sessions, so this
  eliminates accidental leakage (context, transcripts, argv, logs) and centralizes
  rotation/audit — it is not an OS sandbox against a fully malicious same-user
  process.

## Vault locations and configuration

- **Global vault**: the plugin data directory the host provides
  (`~/.zcode/cli/plugins/data/server-manager@<marketplace>/`), containing
  `vault.db`, `vault.key` (0600), and `gate_patterns.json`. Override with
  `SERVER_MANAGER_GLOBAL_DIR` (or `SM_PLUGIN_DATA`).
- **Per-project vault**: `<project>/.zcode/server-manager/` — created on first use
  and added to the project's `.gitignore`. A project entry shadows a global entry
  with the same name.
- **`gate_patterns.json`**: JSON rules `{"rules": [{"id", "description", "pattern"}]}`
  (regex, case-insensitive) that trigger the exec confirmation prompt.

## Development / tests

```bash
cd plugins/server-manager
python3 -m unittest discover tests     # vault crypto, scope shadowing, gating rules
python3 tests/mcp_probe.py approve     # end-to-end stdio MCP probe (needs a Python with deps)
```

## License

MIT — see [LICENSE](LICENSE).
