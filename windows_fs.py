"""Windows local filesystem operations for Python 3.13+."""
import ctypes
from ctypes import wintypes
import msvcrt
import os
from pathlib import Path
import stat

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
create = kernel.CreateFileW
create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
create.restype = wintypes.HANDLE
close = kernel.CloseHandle
close.argtypes = [wintypes.HANDLE]
close.restype = wintypes.BOOL
OPEN_REPARSE_POINT = 0x00200000
BACKUP_SEMANTICS = 0x02000000
GENERIC_READ = 0x80000000
SHARE_READ_WRITE = 3
OPEN_EXISTING = 3


def reparse(info):
    return bool(info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def local(path):
    p = Path(os.path.abspath(path))
    if not p.drive or len(p.drive) != 2 or ":" in str(p)[2:] or os.path.isreserved(p):
        raise ValueError("Choose a regular local path")
    for parent in reversed([p, *p.parents]):
        if reparse(parent.lstat()):
            raise ValueError("Reparse points are unsupported")
    return p


def handle(path, directory=False):
    flags = OPEN_REPARSE_POINT | (BACKUP_SEMANTICS if directory else 0)
    h = create(str(path), GENERIC_READ, SHARE_READ_WRITE, None, OPEN_EXISTING, flags, None)
    if h == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return h


def directory(path):
    h = handle(path, True)
    try:
        info = path.lstat()
        if reparse(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Directory changed during scan")
        return path, h
    except BaseException:
        close(h)
        raise


def read_fd(path):
    h = handle(path)
    try:
        return msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(h)
        raise


def output(path):
    local(path.parent)
    if not path.name or ":" in path.name or os.path.isreserved(path.name):
        raise ValueError("Invalid recovery filename")
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY)
