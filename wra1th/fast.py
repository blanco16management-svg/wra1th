"""The heavy work of a scan, done in Rust. The source is in the folder rust/.

Every function here gives None when the Rust part isn't there or doesn't want to, and whoever called it then does the same work in Python. That happens on computers
with another kind of processor, or where Windows refuses to load it. Set WRA1TH_RUST=0 to always use Python."""
from __future__ import annotations

import ctypes
import json
import os
import struct
import sys
import threading
from functools import lru_cache
from pathlib import Path

VERSION = 1  # the same number as in lib.rs, so a left-over file of another version is never used
WINDOWS = os.name == "nt"
FILE = Path(__file__).with_name("wra1th_fast.dll" if WINDOWS else "wra1th_fast.dylib")
BYTES, SIZE, OUT = ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)


class Progress(ctypes.Structure):
    _fields_ = [("done", ctypes.c_uint64), ("total", ctypes.c_uint64), ("halt", ctypes.c_uint32)]


@lru_cache(maxsize=1)
def lib():
    if os.environ.get("WRA1TH_RUST") == "0" or not WINDOWS and sys.platform != "darwin":
        return None
    try:
        dll = ctypes.CDLL(str(FILE))
        how, some, number, place = ctypes.POINTER(Progress), ctypes.c_void_p, ctypes.c_uint32, [BYTES, SIZE]
        for name, gives, takes in (
                ("version", number, []), ("free", None, [some, SIZE]), ("walk", some, [*place, *place, ctypes.c_uint64, number, how, OUT]), ("are_pictures", some, [*place, how, OUT]), ("pictures", some, [*place, how, OUT]),
                ("unpack", some, [*place, SIZE, OUT]), ("events", some, [some, SIZE, *place, ctypes.c_int64, OUT]), ("rows", some, [*place, *place, *place, ctypes.c_uint64, how, OUT]),
                ("disk", some, [*place, *place]), ("disk_run", number, [some]), ("disk_stop", None, [some]), ("disk_get", number, [some, *place, ctypes.POINTER(ctypes.c_uint64)]),
                ("disk_list", some, [some, number, OUT]), ("disk_end", None, [some])):
            fn = getattr(dll, "w_" + name)
            fn.restype, fn.argtypes = gives, takes
        return dll if dll.w_version() == VERSION else None
    except (OSError, AttributeError):
        return None


def take(name, *args):
    """Calls a function that gives back a block of bytes."""
    dll = lib()
    if dll is None:
        return None
    n = SIZE()
    at = getattr(dll, "w_" + name)(*args, ctypes.byref(n))
    if not at:
        return None
    try:
        return ctypes.string_at(at, n.value)
    finally:
        dll.w_free(at, n)


def watched(tick, name, *args):
    """The same, for work that takes long. tick(how far from 0 to 1) is called a few times a second, and when that raises something the work stops."""
    state, out = args[-1], []
    work = threading.Thread(target=lambda: out.append(take(name, *args)), daemon=True)
    work.start()
    try:
        while work.is_alive():
            work.join(0.1)
            tick(state.done / state.total if state.total else 0)
    except BaseException:
        state.halt = 1
        work.join()
        raise
    return out[0] if out else None


def raw(path):
    """A path the way the system itself writes it, and its length."""
    b = str(path).encode("utf-16-le", "surrogatepass") if WINDOWS else os.fsencode(str(path))
    return b, len(b)


def name(b):
    return b.decode("utf-8", "surrogatepass") if WINDOWS else os.fsdecode(b)


def read(b):
    """JSON with names of files in it."""
    return json.loads(name(b))


# ═══════════════════════════════════════ what it can do ═══════════════════════════════════════

def walk(root, skip, limit, depth):
    """Every file under a folder, as text."""
    words = "/".join(skip).encode()
    got = take("walk", *raw(root), words, len(words), limit, depth, Progress())
    return None if got is None else [name(x) for x in got.split(b"\0")[:-1]]


def are_pictures(paths, tick=None):
    """1 or 0 for every path, judged by the first bytes of the file."""
    args = ("are_pictures", *raw("\0".join(map(str, paths))), Progress(total=len(paths)))
    return watched(tick, *args) if tick else take(*args)


def pictures(paths):
    """(0 for no picture, 1, or 2 for one that Python has to read; how big it is; the part that holds its details) for every path."""
    got = take("pictures", *raw("\0".join(map(str, paths))), Progress(total=len(paths)))
    if got is None:
        return None
    out, p = [], 0
    while p < len(got):
        kind, size, n = struct.unpack_from("<BQI", got, p)
        out.append((kind, size, got[p + 13:p + 13 + n]))
        p += 13 + n
    return out


def unpack(data, size):
    """Xpress Huffman, used for Prefetch files."""
    return take("unpack", data, len(data), size)


def events(data, start, end, want="", since=0):
    """The blocks of an event log from start to end: [damaged, total, [[number, time, record, provider, channel, computer, level, user, [[name, value]]]]]."""
    words = want.encode()
    got = take("events", ctypes.cast(BYTES(data), ctypes.c_void_p).value + start, end - start, words, len(words), since or 0)
    return None if got is None else json.loads(got)


def rows(data, wal, tables, most, tick=None):
    """Deleted rows in a database: [scanned, free, wiped, [[table, row, where, position, cut off, [values]]]]."""
    words = tables.encode()
    args = ("rows", data, len(data), wal, len(wal), words, len(words), most, Progress())
    got = watched(tick, *args) if tick else take(*args)
    return None if got is None else json.loads(got)


class Disk:
    """Counts what's in a folder and everything below it. run() comes back when it's done; the rest can be asked meanwhile."""

    def __init__(self, root, shared):
        dll = lib()
        self.at = dll and dll.w_disk(*raw(root), *raw(shared))

    def run(self):
        return bool(lib().w_disk_run(self.at))

    def stop(self):
        lib().w_disk_stop(self.at)

    def get(self, folder):
        """((size, files) or None, how many places couldn't be read so far)"""
        out = (ctypes.c_uint64 * 3)()
        known = lib().w_disk_get(self.at, *raw(folder), out)
        return (out[0], out[1]) if known else None, out[2]

    def list(self, whole=False):
        """{"top": [[size, path]], "twins": [path], "folders": [[path, size, files]]}. Only top until it's done."""
        return read(take("disk_list", self.at, whole))

    def end(self):
        at, self.at = self.at, None
        if at:
            lib().w_disk_end(at)
