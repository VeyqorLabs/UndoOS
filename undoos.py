"""UndoOS v0.1.2: local encrypted file recovery."""
import argparse
import contextlib
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

__version__ = "0.1.2"
WINDOWS = os.name == "nt"
if WINDOWS:
    if sys.version_info < (3, 13):
        raise RuntimeError("Windows requires Python 3.13 or newer")
    import windows_fs as win

MAX_FILE = 20 * 1024 * 1024
EXCLUDED = {".git", "node_modules", ".venv", "__pycache__", ".ssh", ".gnupg",
            ".aws", ".azure", ".env", ".env.local", ".env.production"}
DIR_FLAGS = getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_RDONLY
FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if WINDOWS:
        win.local(path)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Expected a vault directory")
        return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Vault directory must be owned by you and private (0700)")


def signature(info):
    if WINDOWS:
        return (info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Vault:
    def __init__(self, root, password, base=None):
        if not WINDOWS and (os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd):
            raise RuntimeError("This release requires POSIX directory-relative filesystem operations")
        if len(password) < 12:
            raise ValueError("Use a passphrase of at least 12 characters")
        if WINDOWS:
            root = win.local(root)
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Choose a directory")
        base = Path(base) if base else Path.home() / ".undoos-v01"
        if base.resolve().is_relative_to(self.root) or self.root.is_relative_to(base.resolve()):
            raise ValueError("Workspace and vault must be separate")
        private_dir(base)
        self.store = base / hashlib.sha256(os.fsencode(self.root)).hexdigest()
        private_dir(self.store)
        dbfile = self.store / "vault.sqlite"
        # Reject linked or publicly accessible database/journal files. The vault
        # is private and assumes no malicious process running as the same user.
        for name in ("vault.sqlite", "vault.sqlite-journal", "vault.sqlite-wal", "vault.sqlite-shm"):
            p = self.store / name
            try:
                info = p.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (win.reparse(info) if WINDOWS else info.st_uid != os.getuid() or info.st_mode & 0o077):
                raise ValueError("Unsafe vault database file")
        fd = os.open(dbfile, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        self.db = sqlite3.connect(dbfile, timeout=15, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.transaction():
                self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)")
                self.db.execute("CREATE TABLE IF NOT EXISTS blobs(tag TEXT PRIMARY KEY, data BLOB NOT NULL)")
                self.db.execute("CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY, path_tag TEXT, payload BLOB NOT NULL)")
                self.db.execute("CREATE INDEX IF NOT EXISTS versions_path ON versions(path_tag,id)")
                self.db.execute("INSERT OR IGNORE INTO meta VALUES ('salt',?)", (os.urandom(16),))
                salt = self.db.execute("SELECT v FROM meta WHERE k='salt'").fetchone()[0]
                if len(salt) != 16:
                    raise ValueError("Invalid vault metadata")
                key = Scrypt(salt=salt, length=64, n=2**16, r=8, p=1).derive(password.encode())
                self.aes = AESGCM(key[:32])
                self.mac = key[32:]
                self.db.execute("INSERT OR IGNORE INTO meta VALUES ('check',?)",
                                (self.seal(os.fsencode(self.root), b"root-v1"),))
                check = self.db.execute("SELECT v FROM meta WHERE k='check'").fetchone()[0]
                if self.unseal(check, b"root-v1") != os.fsencode(self.root):
                    raise ValueError("Wrong workspace")
        except BaseException:
            self.db.close()
            raise

    @contextlib.contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def tag(self, kind, data):
        return hmac.new(self.mac, kind + data, hashlib.sha256).hexdigest()

    def seal(self, data, aad):
        nonce = os.urandom(12)
        return nonce + self.aes.encrypt(nonce, data, aad)

    def unseal(self, data, aad):
        return self.aes.decrypt(data[:12], data[12:], aad)

    def decode(self, row):
        i, path_tag, payload = row
        item = json.loads(self.unseal(payload, f"version:{i}:{path_tag}".encode()))
        if self.tag(b"path:", os.fsencode(item["path"])) != path_tag:
            raise ValueError("Path integrity failure")
        return item

    def record(self, path, blob):
        tag = self.tag(b"path:", os.fsencode(path))
        i = self.db.execute("INSERT INTO versions(path_tag,payload) VALUES (?,?)", (tag, b"")).lastrowid
        data = json.dumps({"path": path, "blob": blob, "time": time.time()}, ensure_ascii=True).encode()
        self.db.execute("UPDATE versions SET payload=? WHERE id=?",
                        (self.seal(data, f"version:{i}:{tag}".encode()), i))

    def scan(self):
        """Capture stable regular files. Any unexpected read error aborts the scan."""
        seen = set()
        count = {"saved": 0, "deleted": 0, "skipped": 0}
        rootfd = win.directory(self.root) if WINDOWS else os.open(self.root, DIR_FLAGS)
        root_device = self.root.stat().st_dev if WINDOWS else os.fstat(rootfd).st_dev
        try:
            with self.transaction():
                previous = {}
                for row in self.db.execute("SELECT id,path_tag,payload FROM versions WHERE id IN (SELECT MAX(id) FROM versions GROUP BY path_tag)"):
                    item = self.decode(row)
                    previous[item["path"]] = item["blob"]

                def walk(fd, prefix="", depth=0):
                    if depth > 100:
                        raise ValueError("Directory depth exceeds limit")
                    for name in sorted(os.listdir(fd[0] if WINDOWS else fd)):
                        rel = prefix + name
                        path = fd[0] / name if WINDOWS else None
                        initial = path.lstat() if WINDOWS else os.stat(name, dir_fd=fd, follow_symlinks=False)
                        key = name.casefold() if WINDOWS else name
                        if (key in EXCLUDED or key.startswith(".env.") or initial.st_dev != root_device
                                or (WINDOWS and win.reparse(initial))):
                            count["skipped"] += 1
                            seen.update(p for p in previous if p == rel or p.startswith(rel + "/"))
                            continue
                        if stat.S_ISDIR(initial.st_mode):
                            child = win.directory(path) if WINDOWS else os.open(name, DIR_FLAGS, dir_fd=fd)
                            try:
                                current = path.lstat() if WINDOWS else os.fstat(child)
                                if (current.st_dev, current.st_ino) != (initial.st_dev, initial.st_ino):
                                    raise ValueError("Directory changed during scan")
                                walk(child, rel + "/", depth + 1)
                            finally:
                                win.close(child[1]) if WINDOWS else os.close(child)
                            continue
                        seen.add(rel)
                        if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size > MAX_FILE:
                            seen.update(p for p in previous if p.startswith(rel + "/"))
                            count["skipped"] += 1
                            continue
                        filefd = win.read_fd(path) if WINDOWS else os.open(name, FILE_FLAGS, dir_fd=fd)
                        with os.fdopen(filefd, "rb") as f:
                            opened = os.fstat(f.fileno())
                            if not stat.S_ISREG(opened.st_mode) or signature(opened) != signature(initial):
                                raise ValueError("File changed during scan")
                            data = f.read(MAX_FILE + 1)
                            if (len(data) != initial.st_size or signature(os.fstat(f.fileno())) != signature(initial)
                                    or signature(path.lstat() if WINDOWS else os.stat(name, dir_fd=fd, follow_symlinks=False)) != signature(initial)):
                                raise ValueError("File changed during scan")
                        blob = self.tag(b"blob:", data)
                        if previous.get(rel) != blob:
                            self.db.execute("INSERT OR IGNORE INTO blobs VALUES (?,?)",
                                            (blob, self.seal(data, b"blob:" + blob.encode())))
                            self.record(rel, blob)
                            count["saved"] += 1

                walk(rootfd)
                for rel, blob in previous.items():
                    if blob is not None and rel not in seen:
                        self.record(rel, None)
                        count["deleted"] += 1
        finally:
            win.close(rootfd[1]) if WINDOWS else os.close(rootfd)
        return count

    def history(self):
        result = []
        for row in self.db.execute("SELECT id,path_tag,payload FROM versions ORDER BY id DESC"):
            item = self.decode(row)
            result.append({"id": row[0], "path": item["path"], "deleted": item["blob"] is None,
                           "time": item["time"]})
        return result

    def recover(self, version, destination):
        row = self.db.execute("SELECT id,path_tag,payload FROM versions WHERE id=?", (version,)).fetchone()
        if not row:
            raise ValueError("Unknown version")
        blob = self.decode(row)["blob"]
        if blob is None:
            raise ValueError("Choose a saved version, not a deletion")
        record = self.db.execute("SELECT data FROM blobs WHERE tag=?", (blob,)).fetchone()
        if not record:
            raise ValueError("Missing encrypted content")
        data = self.unseal(record[0], b"blob:" + blob.encode())
        if not hmac.compare_digest(self.tag(b"blob:", data), blob):
            raise ValueError("Content integrity failure")
        dest = Path(destination)
        if dest.resolve().is_relative_to(self.store.resolve()):
            raise ValueError("Cannot export to the vault")
        fd = win.output(dest) if WINDOWS else os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def close(self):
        self.db.close()


def main(argv=None):
    p = argparse.ArgumentParser(description="UndoOS encrypted workspace recovery")
    p.add_argument("--version-info", action="version", version=__version__)
    p.add_argument("workspace")
    p.add_argument("command", choices=["scan", "watch", "history", "recover"])
    p.add_argument("--version", type=int)
    p.add_argument("--output")
    a = p.parse_args(argv)
    if a.command == "recover" and (a.version is None or not a.output):
        p.error("recover requires --version and --output")
    try:
        password = getpass.getpass("Vault passphrase: ")
        with contextlib.closing(Vault(a.workspace, password)) as vault:
            if a.command == "scan":
                print(json.dumps(vault.scan()))
            elif a.command == "history":
                print(json.dumps(vault.history(), indent=2, ensure_ascii=True))
            elif a.command == "recover":
                vault.recover(a.version, a.output)
                print("Recovery copy exported")
            else:
                print("Watching selected directory; Ctrl+C to stop")
                while True:
                    try:
                        print(json.dumps(vault.scan()), flush=True)
                    except (OSError, ValueError):
                        print("Scan aborted; retrying", file=sys.stderr)
                    time.sleep(2)
    except KeyboardInterrupt:
        return 0
    except (InvalidTag, OSError, ValueError, RuntimeError, sqlite3.Error):
        print("Operation failed: check passphrase, vault integrity, permissions and destination.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
