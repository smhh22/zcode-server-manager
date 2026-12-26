"""Unit tests for vault.py and gating.py (stdlib unittest, no network)."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mcp_server"))

import gating  # noqa: E402
import vault as vault_mod  # noqa: E402


class VaultCryptoTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="sm-vault-"))
        self.v = vault_mod.Vault(self.dir)
        self.v.add_server("box", "box.example.com", 22, "ops", "key_path",
                          key_path="~/.ssh/id_ed25519", tags=["t1"])

    def tearDown(self):
        self.v.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_roundtrip(self):
        self.v.set_secret("box", "sudo_password", "s3cr3t-value")
        self.assertEqual(self.v.get_secret("box", "sudo_password"), "s3cr3t-value")

    def test_label_roundtrip(self):
        self.v.set_secret("box", "generic", "pw-one", label="a@x")
        self.v.set_secret("box", "generic", "pw-two", label="b@x")
        self.assertEqual(self.v.get_secret("box", "generic", label="a@x"), "pw-one")
        self.assertEqual(self.v.get_secret("box", "generic", label="b@x"), "pw-two")

    def test_aad_swap_rejected(self):
        """A ciphertext copied to another row/field must not decrypt."""
        self.v.set_secret("box", "sudo_password", "value-A")
        self.v.set_secret("box", "generic", "value-B", label="x")
        row = self.v._db.execute(
            "SELECT server_id, kind, label, nonce, ciphertext FROM secrets"
            " WHERE kind='sudo_password'").fetchone()
        # Overwrite the generic/label='x' record with the sudo_password ciphertext.
        self.v._db.execute(
            "UPDATE secrets SET nonce=?, ciphertext=? WHERE kind='generic' AND label='x'",
            (row["nonce"], row["ciphertext"]))
        with self.assertRaises(Exception):
            self.v.get_secret("box", "generic", label="x")

    def test_no_newline_secret(self):
        with self.assertRaises(ValueError):
            self.v.set_secret("box", "sudo_password", "two\nlines")

    def test_list_secrets_never_returns_values(self):
        self.v.set_secret("box", "sudo_password", "topsecret")
        for item in self.v.list_secrets("box"):
            self.assertNotIn("topsecret", str(item))
            self.assertIn("kind", item)

    def test_host_key_pin(self):
        self.assertIsNone(self.v.get_host_key("box", "ssh-ed25519"))
        self.v.pin_host_key("box", "ssh-ed25519", "AAAAC3Nz...")
        self.assertEqual(self.v.get_host_key("box", "ssh-ed25519"), "AAAAC3Nz...")
        self.v.pin_host_key("box", "ssh-ed25519", "rotated-key")
        self.assertEqual(self.v.get_host_key("box", "ssh-ed25519"), "rotated-key")

    def test_audit_tail(self):
        self.v.audit("box", "exec", command="id", exit_code=0, decision="ran")
        self.v.audit("box", "exec", command="rm -rf /", decision="denied")
        tail = self.v.audit_tail(2)
        self.assertEqual(tail[0]["decision"], "denied")
        self.assertEqual(tail[1]["decision"], "ran")

    def test_metadata_has_no_secrets(self):
        self.v.set_secret("box", "login_password", "hushhush")
        blob = str(self.v.list_servers()) + str(self.v.get_server("box")) + str(self.v.list_secrets("box"))
        self.assertNotIn("hushhush", blob)

    def test_update_and_remove(self):
        self.assertTrue(self.v.update_server("box", {"port": 2222, "tags": ["a", "b"]}))
        self.assertEqual(self.v.get_server("box")["port"], 2222)
        self.v.set_secret("box", "sudo_password", "v")
        self.assertTrue(self.v.remove_server("box"))
        self.assertIsNone(self.v.get_server("box"))
        self.assertEqual(self.v.list_secrets("box"), [])  # cascade

    def test_file_permissions(self):
        import os
        self.assertEqual(oct(os.stat(self.dir / "vault.key").st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(self.dir / "vault.db").st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(self.dir).st_mode & 0o777), "0o700")


class VaultSetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sm-scopes-"))
        self.global_dir = self.tmp / "global"
        self.project = self.tmp / "proj"
        self.project.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_shadowing_and_visibility(self):
        vs = vault_mod.VaultSet(project_dir=self.project, global_dir=self.global_dir)
        vs.global_vault.add_server("shared", "g.example.com", 22, "u", "agent")
        vs.global_vault.add_server("only-global", "og.example.com", 22, "u", "agent")
        vs.vault_for_scope("project").add_server("shared", "p.example.com", 2222, "pu", "agent")

        vault, meta = vs.find("shared")
        self.assertIs(vault, vs.project_vault)           # project shadows global
        self.assertEqual(meta["host"], "p.example.com")
        vault, meta = vs.find("only-global")
        self.assertIs(vault, vs.global_vault)
        self.assertIsNone(vs.find("missing")[0])

    def test_gitignore_written(self):
        vault_mod.VaultSet(project_dir=self.project, global_dir=self.global_dir)
        gi = (self.project / ".gitignore").read_text()
        self.assertIn(".zcode/server-manager/", gi)

    def test_project_scope_requires_project(self):
        vs = vault_mod.VaultSet(project_dir=None, global_dir=self.global_dir)
        with self.assertRaises(ValueError):
            vs.vault_for_scope("project")


class TasksTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="sm-tasks-"))
        self.v = vault_mod.Vault(self.dir)

    def tearDown(self):
        self.v.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_task_lifecycle(self):
        self.v.add_task("abc123", "box", "sleep 5", False, "/home/u/.server-manager/tasks/abc123")
        t = self.v.get_task("abc123")
        self.assertEqual(t["status"], "starting")
        self.assertEqual(t["sudo"], 0)
        self.v.update_task("abc123", status="running", pid=4242)
        t = self.v.get_task("abc123")
        self.assertEqual((t["status"], t["pid"]), ("running", 4242))
        self.v.update_task("abc123", status="exited", exit_code=0)
        self.assertEqual(self.v.get_task("abc123")["exit_code"], 0)
        self.assertEqual(len(self.v.list_tasks("box")), 1)
        self.assertEqual(len(self.v.list_tasks("other")), 0)

    def test_find_task_across_vaults(self):
        gdir = Path(tempfile.mkdtemp(prefix="sm-tasks-g-"))
        proj = Path(tempfile.mkdtemp(prefix="sm-tasks-p-"))
        try:
            vs = vault_mod.VaultSet(project_dir=proj, global_dir=gdir)
            vs.global_vault.add_task("g1", "box", "true", False, "/d/g1")
            vault, t = vs.find_task("g1")
            self.assertIs(vault, vs.global_vault)
            self.assertIsNone(vs.find_task("nope")[0])
        finally:
            shutil.rmtree(gdir, ignore_errors=True)
            shutil.rmtree(proj, ignore_errors=True)


class GatingTest(unittest.TestCase):
    def setUp(self):
        self.rules = gating.load_rules(None)

    def test_hits(self):
        cases = [
            "rm -rf /var/www", "rm -fr /tmp/x", "sudo rm -rf /home/u",
            "mkfs.ext4 /dev/sda1", "dd if=/dev/zero of=/dev/sda",
            "systemctl restart nginx", "systemctl stop nginx", "shutdown -h now",
            "usermod -aG sudo ops", "apt-get remove nginx", "ufw disable",
            "iptables -F", "killall nginx", "crontab -r",
            "chmod -R 777 /etc", "docker system prune -af",
            "echo x; rm -r /important", "bash -c 'reboot'",
        ]
        for cmd in cases:
            self.assertTrue(gating.match(cmd, self.rules), f"should gate: {cmd}")

    def test_clean(self):
        cases = [
            "uptime", "df -h /", "systemctl status nginx", "systemctl reload nginx",
            "apt list --installed", "tail -50 /var/log/mail.log", "cat /etc/hostname",
            "grep -r pattern /var/log", "kill -9 12345", "ls -la /var/vmail",
            "echo 'rm -rf' | grep rm",  # substring in quotes still matches (acceptable over-gating)
        ]
        for cmd in cases[:-1]:
            self.assertFalse(gating.match(cmd, self.rules), f"should not gate: {cmd}")

    def test_user_file_overrides(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            import json
            json.dump({"rules": [{"id": "only_this", "description": "x", "pattern": "banana"}]}, fh)
            path = fh.name
        rules = gating.load_rules(path)
        self.assertTrue(gating.match("eat a banana", rules))
        self.assertFalse(gating.match("rm -rf /", rules))
        Path(path).unlink()

    def test_broken_pattern_never_crashes(self):
        rules = [{"id": "broken", "description": "x", "pattern": "("}]
        self.assertEqual(gating.match("anything (", rules), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
