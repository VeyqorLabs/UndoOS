import contextlib
import io
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from undoos import Vault, MAX_FILE, main

PASS = "a long test passphrase"


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "work"
        self.root.mkdir()
        self.v = Vault(self.root, PASS, self.base / "vault")
        self.addCleanup(self.v.close)

    def write(self, name, data=b"example"):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_version_delete_restore(self):
        p = self.write("a.txt", b"first")
        self.assertEqual(self.v.scan()["saved"], 1)
        version = self.v.history()[0]["id"]
        self.assertEqual(self.v.scan()["saved"], 0)
        p.write_bytes(b"second")
        self.assertEqual(self.v.scan()["saved"], 1)
        p.unlink()
        self.assertEqual(self.v.scan()["deleted"], 1)
        self.assertTrue(self.v.history()[0]["deleted"])
        self.v.recover(version, self.base / "out")
        self.assertEqual((self.base / "out").read_bytes(), b"first")
        self.assertFalse(p.exists())

    def test_binary_and_empty(self):
        self.write("a", bytes(range(256)))
        self.write("b", b"")
        self.v.scan()
        for item in self.v.history():
            output = self.base / item["path"]
            self.v.recover(item["id"], output)
            self.assertEqual(output.read_bytes(), (self.root / item["path"]).read_bytes())

    def test_dedup(self):
        self.write("a")
        self.write("b")
        self.v.scan()
        self.assertEqual(self.v.db.execute("SELECT count(*) FROM blobs").fetchone()[0], 1)

    def test_plaintext_absent(self):
        name = "distinctive-secret-name-314159.txt"
        data = b"unique confidential payload 271828"
        self.write(name, data)
        self.v.scan()
        for p in self.v.store.iterdir():
            raw = p.read_bytes()
            for secret in (name.encode(), data, PASS.encode(), str(self.root).encode()):
                self.assertNotIn(secret, raw)

    def test_wrong_passphrase(self):
        with self.assertRaises(InvalidTag):
            Vault(self.root, "wrong password here", self.base / "vault")

    def test_short_passphrase(self):
        with self.assertRaises(ValueError):
            Vault(self.root, "short", self.base / "other")

    def test_ciphertext_tamper(self):
        self.write("a")
        self.v.scan()
        version = self.v.history()[0]["id"]
        self.v.db.execute("UPDATE blobs SET data=zeroblob(length(data))")
        with self.assertRaises(InvalidTag):
            self.v.recover(version, self.base / "out")
        self.assertFalse((self.base / "out").exists())

    def test_version_metadata_tamper(self):
        self.write("a")
        self.v.scan()
        self.v.db.execute("UPDATE versions SET payload=zeroblob(length(payload))")
        with self.assertRaises(InvalidTag):
            self.v.history()

    def test_version_swap(self):
        self.write("a")
        self.write("b")
        self.v.scan()
        self.v.db.execute("UPDATE versions SET payload=(SELECT payload FROM versions WHERE id=1) WHERE id=2")
        with self.assertRaises(InvalidTag):
            self.v.history()

    def test_no_overwrite(self):
        self.write("a")
        self.v.scan()
        dest = self.base / "out"
        dest.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.v.recover(1, dest)
        self.assertEqual(dest.read_bytes(), b"keep")

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_symlink_destination(self):
        self.write("a")
        self.v.scan()
        target = self.base / "target"
        dest = self.base / "out"
        dest.symlink_to(target)
        with self.assertRaises(FileExistsError):
            self.v.recover(1, dest)
        self.assertFalse(target.exists())

    def test_vault_destination(self):
        self.write("a")
        self.v.scan()
        with self.assertRaises(ValueError):
            self.v.recover(1, self.v.store / "out")

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_links_skipped(self):
        secret = self.base / "external"
        secret.write_bytes(b"external confidential")
        (self.root / "linked").symlink_to(secret)
        (self.root / "dirlink").symlink_to(self.base, target_is_directory=True)
        os.link(secret, self.root / "hardlink")
        self.assertEqual(self.v.scan()["skipped"], 3)
        self.assertEqual(self.v.history(), [])

    def test_secret_defaults(self):
        for name in [".env", ".env.dev", ".ssh/id", ".git/config", ".aws/key"]:
            self.write(name)
        self.assertEqual(self.v.scan()["skipped"], 5)
        self.assertEqual(self.v.history(), [])

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_oversize_fifo(self):
        with (self.root / "large").open("wb") as f:
            f.truncate(MAX_FILE + 1)
        os.mkfifo(self.root / "pipe")
        self.assertEqual(self.v.scan()["skipped"], 2)
        self.assertEqual(self.v.history(), [])

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_transaction_on_read_failure(self):
        self.write("a")
        self.write("b")
        real_open = os.open
        def fail(name, *a, **kw):
            if name == "b":
                raise PermissionError("simulated")
            return real_open(name, *a, **kw)
        with patch("undoos.os.open", side_effect=fail):
            with self.assertRaises(PermissionError):
                self.v.scan()
        self.assertEqual(self.v.history(), [])
        self.assertEqual(self.v.db.execute("SELECT count(*) FROM blobs").fetchone()[0], 0)

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_race_symlink(self):
        p = self.write("a")
        target = self.base / "secret"
        target.write_bytes(b"outside")
        real_open = os.open
        def swap(name, *a, **kw):
            if name == "a":
                p.unlink()
                p.symlink_to(target)
            return real_open(name, *a, **kw)
        with patch("undoos.os.open", side_effect=swap):
            with self.assertRaises(OSError):
                self.v.scan()
        self.assertEqual(self.v.history(), [])

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_vault_permissions(self):
        self.assertEqual(self.v.store.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.v.store / "vault.sqlite").stat().st_mode & 0o777, 0o600)
        self.v.store.chmod(0o755)
        with self.assertRaises(ValueError):
            Vault(self.root, PASS, self.base / "vault")

    @unittest.skipIf(os.name == "nt", "POSIX-specific filesystem test")
    def test_private_output(self):
        self.write("a")
        self.v.scan()
        dest = self.base / "out"
        self.v.recover(1, dest)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)

    def test_reopen(self):
        self.write("folder/文.txt")
        self.v.scan()
        with contextlib.closing(Vault(self.root, PASS, self.base / "vault")) as reopened:
            self.assertEqual(reopened.history()[0]["path"], "folder/文.txt")

    def test_workspace_vault_overlap(self):
        with self.assertRaises(ValueError):
            Vault(self.root, PASS, self.root / "vault")

    def test_missing_content(self):
        self.write("a")
        self.v.scan()
        self.v.db.execute("DELETE FROM blobs")
        with self.assertRaises(ValueError):
            self.v.recover(1, self.base / "out")

    def test_no_deletion_after_failed_scan(self):
        old = self.write("old")
        self.v.scan()
        old.unlink()
        self.write("new")
        with patch("undoos.os.listdir", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                self.v.scan()
        self.assertFalse(self.v.history()[0]["deleted"])

    def test_no_network_during_operations(self):
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            self.write("a")
            self.v.scan()
            self.v.history()
            self.v.recover(1, self.base / "out")

    def test_cli_roundtrip(self):
        self.write("a")
        with patch("undoos.Path.home", return_value=self.base), patch("undoos.getpass.getpass", return_value=PASS):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(self.root), "scan"]), 0)
                self.assertEqual(main([str(self.root), "history"]), 0)
                self.assertEqual(main([str(self.root), "recover", "--version", "1", "--output", str(self.base / "cli")]), 0)
        self.assertEqual((self.base / "cli").read_bytes(), b"example")

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_junction(self):
        import subprocess
        outside = self.base / "external"
        outside.mkdir()
        (outside / "secret").write_bytes(b"private")
        link = self.root / "junction"
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(outside)], check=True)
        self.assertEqual(self.v.scan()["skipped"], 1)
        self.assertEqual(self.v.history(), [])
        with self.assertRaises(ValueError):
            Vault(link, PASS, self.base / "vault")

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_exclusions(self):
        self.write(".ENV.Dev")
        self.write(".GIT/config")
        f = self.write("linked")
        os.link(f, self.base / "other")
        with self.write("huge").open("wb") as stream:
            stream.truncate(MAX_FILE + 1)
        self.assertEqual(self.v.scan()["skipped"], 4)
        self.assertEqual(self.v.history(), [])

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_output_and_rollback(self):
        self.write("a")
        self.v.scan()
        with self.assertRaises(ValueError):
            self.v.recover(1, self.base / "out:stream")
        self.write("b")
        with patch("windows_fs.read_fd", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                self.v.scan()
        self.assertEqual(len(self.v.history()), 1)

if __name__ == "__main__":
    unittest.main()
