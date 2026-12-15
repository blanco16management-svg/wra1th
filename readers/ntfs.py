"""Reads the NTFS file table ($MFT) and change journal ($UsnJrnl). Deleted files keep their entry until it's reused."""
from __future__ import annotations

import re
import struct

from .common import filetime


class Entry:
    __slots__ = ("n", "seq", "used", "folder", "name", "parent", "pseq", "size", "created", "modified", "changed", "read", "runs", "data", "streams", "space")

    def path_part(self):
        return self.name


def runs_of(d, p, end):
    """Where the content is on disk: [(first cluster or None for a hole, length)]."""
    out, at = [], 0
    while p < end and d[p]:
        n, o = d[p] & 15, d[p] >> 4
        if p + 1 + n + o > end or not n:
            return out
        length = int.from_bytes(d[p + 1:p + 1 + n], "little")
        if o:
            at += int.from_bytes(d[p + 1 + n:p + 1 + n + o], "little", signed=True)
            out.append((at, length))
        else:
            out.append((None, length))
        p += 1 + n + o
    return out


def entry(d, number):
    """One 1024-byte (or larger) record, or None when it's unused."""
    if d[:4] != b"FILE" or len(d) < 48:
        return None
    fix, n = struct.unpack_from("<HH", d, 4)
    seq, _, first, flags = struct.unpack_from("<HHHH", d, 16)
    d = bytearray(d)
    for i in range(1, n):  # the last two bytes of every 512 are stored elsewhere
        if fix + 2 * i + 2 <= len(d) and 512 * i <= len(d):
            d[512 * i - 2:512 * i] = d[fix + 2 * i:fix + 2 * i + 2]
    d = bytes(d)
    if struct.unpack_from("<Q", d, 32)[0] & 0xFFFFFFFFFFFF:
        return None  # continues another entry
    e = Entry()
    e.n, e.seq, e.used, e.folder = number, seq, bool(flags & 1), bool(flags & 2)
    e.name, e.parent, e.pseq, e.size, e.runs, e.data, e.streams, e.space = "", 0, 0, 0, None, None, [], 9
    e.created = e.modified = e.changed = e.read = None
    p = first
    while p + 24 <= len(d):
        kind, size = struct.unpack_from("<II", d, p)
        if kind == 0xFFFFFFFF or size < 24 or p + size > len(d):
            break
        away, nlen, noff = struct.unpack_from("<BBH", d, p + 8)
        body = b""
        if not away:
            blen, boff = struct.unpack_from("<IH", d, p + 16)
            body = d[p + boff:p + min(boff + blen, size)]
        if kind == 0x10 and len(body) >= 32:
            e.created, e.modified, e.changed, e.read = (filetime(x) for x in struct.unpack_from("<4Q", body))
        elif kind == 0x30 and len(body) >= 66:
            space = {1: 0, 3: 1, 0: 2, 2: 3}.get(body[65], 4)  # prefer the long name over the 8.3 one
            if space < e.space:
                ref = struct.unpack_from("<Q", body)[0]
                e.space, e.parent, e.pseq = space, ref & 0xFFFFFFFFFFFF, ref >> 48
                e.name = body[66:66 + 2 * body[64]].decode("utf-16-le", "replace")
                if not e.size:
                    e.size = struct.unpack_from("<Q", body, 48)[0]
        elif kind == 0x80:
            name = d[p + noff:p + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
            if away:
                first_vcn, real = struct.unpack_from("<Q", d, p + 16)[0], struct.unpack_from("<Q", d, p + 48)[0] if size >= 56 else 0
                r = runs_of(d, p + struct.unpack_from("<H", d, p + 32)[0], p + size)
                if name:
                    e.streams.append((name, real, None, struct.unpack_from("<H", d, p + 14)[0]))
                elif not first_vcn:
                    e.size, e.runs = real, r
            elif name:
                e.streams.append((name, len(body), body, struct.unpack_from("<H", d, p + 14)[0]))
            else:
                e.size, e.data = len(body), body
        p += size
    return e


class Table:
    """The whole file table, with paths worked out from each entry's parent folder."""

    def __init__(self, stream, total=0, progress=None):
        head = stream.read(1024)
        self.size = struct.unpack_from("<I", head, 28)[0] if head[:4] == b"FILE" else 1024
        self.size = self.size if self.size in (1024, 2048, 4096) else 1024
        head += stream.read(self.size - len(head)) if self.size > len(head) else b""
        self.entries, n, buf = {}, 0, head
        while len(buf) == self.size:
            e = entry(buf, n)
            if e:
                self.entries[n] = e
            n += 1
            if progress and total and n % 5000 == 0:
                progress(min(0.99, n * self.size / total), f"Reading the file table, {n:,} entries…")
            buf = stream.read(self.size)
        self.count, self._paths = n, {5: ("", True)}

    def folder(self, n, seq, depth=0):
        """(path, certain) of a folder. Not certain when the entry has been reused for something else."""
        e = self.entries.get(n)
        if n == 5:
            return "", True
        if e is None or depth > 60 or not e.folder:
            return "?", False
        # A folder's number goes up by one when it's deleted
        sure = e.seq == seq or not e.used and e.seq == seq + 1
        if not sure:
            return "?", False
        if n not in self._paths:
            self._paths[n] = ("?", False)  # stops circles
            up, ok = self.folder(e.parent, e.pseq, depth + 1)
            self._paths[n] = (f"{up}\\{e.name}", ok)
        return self._paths[n]

    def path(self, e):
        up, ok = self.folder(e.parent, e.pseq)
        return f"{up}\\{e.name}", ok


ZONES = {"0": "this PC", "1": "the local network", "2": "a trusted site", "3": "the internet", "4": "a restricted site"}


def origin(e):
    """Where a downloaded file came from, when Windows kept a note with it."""
    for name, _, body, _ in e.streams:
        if name == "Zone.Identifier" and body:
            t = body.decode("utf-8", "replace")
            get = lambda k: (re.search(rf"{k}=(\S+)", t) or [None, ""])[1]
            return [("Came from", ZONES.get(get("ZoneId"), "")), ("Downloaded from", get("HostUrl")), ("Found on page", get("ReferrerUrl"))]
    return []


REASONS = [(0x200, "deleted"), (0x100, "created"), (0x1000, "old name"), (0x2000, "new name"), (0x1, "overwritten"), (0x2, "grew"), (0x4, "cut short")]


def journal(data):
    """Change journal records: (time, reason bits, entry number, parent, parent sequence, name, sequence)."""
    p, n = 0, len(data)
    while p + 60 <= n:
        size, major = struct.unpack_from("<IH", data, p)
        if size == 0:  # padding up to the next block
            q = (p // 4096 + 1) * 4096
            m = re.compile(rb"[^\0]").search(data, p)
            if not m:
                return
            p = max(p + 8, m.start() // 8 * 8) if m.start() > p else q
            continue
        if major not in (2, 3) or size < 60 or size > 1024 or p + size > n:
            p += 8
            continue
        wide = major == 3
        ref = struct.unpack_from("<Q", data, p + 8)[0]
        up = struct.unpack_from("<Q", data, p + (24 if wide else 16))[0]
        base = p + (40 if wide else 24)
        when, reason = struct.unpack_from("<QI", data, base + 8)
        nlen, noff = struct.unpack_from("<HH", data, base + 32)
        name = data[p + noff:p + noff + nlen].decode("utf-16-le", "replace")
        t = filetime(when)
        if t and name and noff >= 60:
            yield t, reason, ref & 0xFFFFFFFFFFFF, up & 0xFFFFFFFFFFFF, up >> 48, name, ref >> 48
        p += (size + 7) // 8 * 8
