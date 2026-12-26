"""Local UndoOS desktop application."""
import secrets
import sys
import tempfile
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, ttk

from undoos import Vault


class Desktop:
    def __init__(self, root):
        self.root = root
        self.vault = self.timer = None
        root.title("UndoOS  •  VEYQOR")
        root.minsize(720, 460)
        root.protocol("WM_DELETE_WINDOW", self.close)
        body = ttk.Frame(root, padding=20)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="File history", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        ttk.Label(body, text="Choose a private local folder. Only saved versions can be recovered.").pack(anchor="w")
        line = ttk.Frame(body)
        line.pack(fill="x", pady=10)
        self.path = tk.StringVar()
        ttk.Entry(line, textvariable=self.path, state="readonly").pack(side="left", fill="x", expand=True)
        self.choose = ttk.Button(line, text="Choose folder", command=self.browse)
        self.choose.pack(side="left")
        self.unlock = ttk.Button(line, text="Open vault", command=self.open)
        self.unlock.pack(side="left")
        ttk.Button(line, text="Lock", command=self.lock).pack(side="left")
        self.tree = ttk.Treeview(body, columns=("time", "event", "path"), show="headings", selectmode="browse")
        for key, title, width in [("time", "Local time", 165), ("event", "Event", 90), ("path", "File", 400)]:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width)
        scroll = ttk.Scrollbar(body, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        bar = ttk.Frame(body)
        bar.pack(fill="x", pady=10)
        self.scan_button = ttk.Button(bar, text="Save changes", command=self.scan)
        self.watch_button = ttk.Button(bar, text="Start watching", command=self.watch)
        self.export_button = ttk.Button(bar, text="Recover selected copy", command=self.export)
        for button in (self.scan_button, self.watch_button, self.export_button):
            button.pack(side="left", padx=3)
        self.status = tk.StringVar()
        ttk.Label(body, textvariable=self.status, wraplength=640).pack(anchor="w")
        self.lock()

    def browse(self):
        path = filedialog.askdirectory(mustexist=True)
        if path:
            self.path.set(path)

    def lock(self):
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None
        self.watch_button.configure(text="Start watching")
        if self.vault:
            self.vault.close()
            self.vault = None
        self.tree.delete(*self.tree.get_children())
        self.path.set("")
        self.choose.configure(state="normal")
        self.unlock.configure(state="normal")
        for button in (self.scan_button, self.watch_button, self.export_button):
            button.configure(state="disabled")
        self.status.set("Locked. Keep an independent backup and save your passphrase securely.")

    def open(self):
        from tkinter.simpledialog import askstring
        if not self.path.get():
            self.status.set("Choose a folder first.")
            return
        password = askstring("Open or create vault", "Passphrase (12+ characters). Lost passphrases cannot be reset.", show="*")
        if password is None:
            return
        try:
            self.connect(self.path.get(), password)
        except Exception:
            self.lock()
            self.status.set("Could not open vault. Check the passphrase, folder and permissions.")

    def connect(self, path, password, base=None):
        self.vault = Vault(path, password, base)
        self.choose.configure(state="disabled")
        self.unlock.configure(state="disabled")
        for button in (self.scan_button, self.watch_button, self.export_button):
            button.configure(state="normal")
        self.refresh()
        self.status.set("Vault open. Save changes or start watching to capture files.")

    def refresh(self):
        selected = self.tree.selection()
        items = self.vault.history()
        self.tree.delete(*self.tree.get_children())
        for row in items:
            stamp = datetime.fromtimestamp(row["time"]).strftime("%Y-%m-%d %H:%M:%S")
            self.tree.insert("", "end", iid=str(row["id"]), values=(stamp, "Deleted" if row["deleted"] else "Saved", row["path"]))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])

    def scan(self):
        try:
            result = self.vault.scan()
            if result["saved"] or result["deleted"]:
                self.refresh()
            self.status.set("Saved {saved}   •   Deleted {deleted}   •   Skipped {skipped}".format(**result))
        except Exception:
            self.status.set("Scan failed. Check vault integrity, free space and access to files.")

    def tick(self):
        self.scan()
        self.timer = self.root.after(2000, self.tick)

    def watch(self):
        if self.timer is None:
            self.watch_button.configure(text="Stop watching")
            self.tick()
        else:
            self.root.after_cancel(self.timer)
            self.timer = None
            self.watch_button.configure(text="Start watching")
            self.status.set("Monitoring stopped.")

    def export(self):
        selected = self.tree.selection()
        if not selected or self.tree.item(selected[0], "values")[1] != "Saved":
            self.status.set("Select a saved version.")
            return
        dest = filedialog.asksaveasfilename(title="Recover to a new file in a private folder")
        if dest:
            try:
                self.vault.recover(int(selected[0]), dest)
                self.status.set("Recovered a plaintext copy. Keep it private.")
            except Exception:
                self.status.set("Recovery failed. Choose an unused filename and check the vault.")

    def close(self):
        self.lock()
        self.root.destroy()


def smoke(app):
    from unittest.mock import patch
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        work = base / "work"
        work.mkdir()
        src = work / "example.txt"
        src.write_bytes(b"first")
        app.connect(work, secrets.token_hex(24), base / "vault")
        app.watch_button.invoke()
        app.root.update()
        app.watch_button.invoke()
        src.write_bytes(b"second")
        app.scan_button.invoke()
        src.unlink()
        app.scan_button.invoke()
        assert len(app.tree.get_children()) == 3
        app.tree.selection_set("1")
        out = base / "copy.txt"
        with patch.object(filedialog, "asksaveasfilename", return_value=str(out)):
            app.export_button.invoke()
        assert out.read_bytes() == b"first"
        app.lock()
        assert not app.tree.get_children() and app.timer is None


if __name__ == "__main__":
    root = tk.Tk()
    app = Desktop(root)
    if sys.argv[1:] == ["--smoke-test"]:
        try:
            smoke(app)
        except Exception:
            app.close()
            sys.exit(1)
        app.close()
    else:
        root.mainloop()
