"""Destructive-command detection for exec gating.

Patterns live in a JSON file the user can edit without a plugin release:
[{"id": "...", "description": "...", "pattern": "<regex>"}]. Matching is
case-insensitive over the whole command string and reports every hit, so the
elicitation prompt can explain exactly why a confirmation is being asked.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

DEFAULT_RULES: list[dict] = [
    {"id": "rm_recursive_force", "description": "rm with -r/-f (recursive/forced deletion)",
     "pattern": r"\brm\s+(-{1,2}[\w-]+\s+)*-{1,2}(r|f|rf|fr|recursive|force)\b|\brm\s+-[a-z]*r[a-z]*f[a-z]*\b|\brm\s+-[a-z]*f[a-z]*r[a-z]*\b"},
    {"id": "mkfs", "description": "filesystem creation (mkfs/mkswap)",
     "pattern": r"\bmkfs(\.\w+)?\b|\bmkswap\b"},
    {"id": "dd_write", "description": "dd writing to a target (of=)",
     "pattern": r"\bdd\b[^|;&]*\bof="},
    {"id": "shred", "description": "shred (irreversible overwrite)",
     "pattern": r"\bshred\b"},
    {"id": "raw_device", "description": "raw block-device write redirect",
     "pattern": r">\s*/dev/(sd[a-z]|nvme\d+|vd[a-z]|mmcblk\d+)"},
    {"id": "disk_tools", "description": "partitioning tool",
     "pattern": r"\b(fdisk|parted|sgdisk|gdisk|wipefs)\b"},
    {"id": "systemctl_mutate", "description": "systemctl stop/restart/disable/mask/kill",
     "pattern": r"\bsystemctl\s+(stop|restart|disable|mask|kill|reset-failed)\b"},
    {"id": "power", "description": "shutdown/reboot/halt/poweroff",
     "pattern": r"\b(shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b"},
    {"id": "user_mgmt", "description": "user/group or password management",
     "pattern": r"\b(useradd|userdel|usermod|groupadd|groupdel|groupmod|adduser|deluser|passwd|chpasswd)\b"},
    {"id": "apt_remove", "description": "package removal/hold",
     "pattern": r"\bapt(-get)?\s+(remove|purge|autoremove|hold|unhold)\b"},
    {"id": "firewall", "description": "firewall disable/reset/flush",
     "pattern": r"\bufw\s+(disable|reset|delete)\b|\biptables(-legacy)?\b[^|;&]*-F\b|\bnft\s+(flush|delete)\b"},
    {"id": "kill", "description": "killall or kill -9 1",
     "pattern": r"\bkillall\b|\bpkill\s+-9\b|\bkill\s+(-9|-KILL)\s+1\b"},
    {"id": "cron_wipe", "description": "crontab -r (remove all cron entries)",
     "pattern": r"\bcrontab\s+-r\b"},
    {"id": "perm_system_paths", "description": "chmod/chown under system paths",
     "pattern": r"\b(chmod|chown)\b[^|;&]*\s/(etc|var|boot|usr|bin|sbin|lib)(/|\s|$)"},
    {"id": "docker_destroy", "description": "docker prune/rm/rmi/volume rm",
     "pattern": r"\bdocker\s+(system\s+prune|rm|rmi|volume\s+rm)\b"},
]


def load_rules(path: str | Path | None) -> list[dict]:
    """Load user rules if the file exists, else fall back to the defaults."""
    if path and Path(path).exists():
        with open(path) as fh:
            data = json.load(fh)
        rules = data.get("rules", data) if isinstance(data, dict) else data
        out = []
        for r in rules:
            out.append({"id": r["id"], "description": r.get("description", r["id"]),
                        "pattern": re.compile(r["pattern"], re.IGNORECASE)})
        return out
    return [{"id": r["id"], "description": r["description"],
             "pattern": re.compile(r["pattern"], re.IGNORECASE)} for r in DEFAULT_RULES]


def match(command: str, rules: list[dict]) -> list[dict]:
    """Return every rule the command matches (empty list = ungated).

    Accepts either precompiled patterns (from load_rules) or raw strings;
    a broken pattern is skipped, never fatal."""
    hits = []
    for rule in rules:
        try:
            pattern = rule["pattern"]
            if isinstance(pattern, str):
                pattern = re.compile(pattern, re.IGNORECASE)
            if pattern.search(command):
                hits.append({"id": rule["id"], "description": rule["description"]})
        except re.error:
            continue  # a broken user pattern must never crash exec
    return hits


def write_default_patterns(path: str | Path) -> None:
    """Seed the user-editable gate patterns file if it does not exist yet."""
    target = Path(path)
    if target.exists():
        return
    with open(target, "w") as fh:
        json.dump({"rules": DEFAULT_RULES}, fh, indent=2)
        fh.write("\n")
