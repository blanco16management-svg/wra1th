"""Reads Windows registry files (hives): SYSTEM, SOFTWARE, SAM, NTUSER.DAT, Amcache.hve."""
from __future__ import annotations

import struct

from .common import Problem, filetime, head, read_all

U16, U32, I32, U64 = (struct.Struct("<" + x).unpack_from for x in "HIiQ")


class Key:
    __slots__ = ("hive", "off", "name", "written", "_subs", "_nsub", "_vals", "_nval")

    def __init__(self, hive, off):
        d, p = hive.data, hive.cell(off)
        if d[p:p + 2] != b"nk":
            raise ValueError("not a key")
        self.hive, self.off = hive, off
        flags = U16(d, p + 2)[0]
        self.written = filetime(U64(d, p + 4)[0])
        self._nsub, self._subs = U32(d, p + 20)[0], U32(d, p + 28)[0]
        self._nval, self._vals = U32(d, p + 36)[0], U32(d, p + 40)[0]
        n = U16(d, p + 72)[0]
        raw = d[p + 76:p + 76 + n]
        self.name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")

    def subkeys(self):
        if self._nsub and self._subs != 0xFFFFFFFF:
            for off in self.hive.sublist(self._subs):
                try:
                    yield Key(self.hive, off)
                except (ValueError, struct.error, IndexError):
                    continue

    def sub(self, path):
        cur = self
        for part in path.replace("/", "\\").split("\\"):
            cur = next((k for k in cur.subkeys() if k.name.lower() == part.lower()), None)
            if cur is None:
                return None
        return cur

    def values(self):
        """{name: value}; the default value has the name ''."""
        return {n: v for n, v, _ in self.typed_values()}

    def typed_values(self):
        out, h, d = [], self.hive, self.hive.data
        if not self._nval or self._vals == 0xFFFFFFFF:
            return out
        try:
            base = h.cell(self._vals)
        except ValueError:
            return out
        for i in range(min(self._nval, 100000)):
            try:
                p = h.cell(U32(d, base + 4 * i)[0])
                if d[p:p + 2] != b"vk":
                    continue
                n, length, off, kind, flags = struct.unpack_from("<HIIIH", d, p + 2)
                raw = d[p + 20:p + 20 + n]
                name = raw.decode("latin-1") if flags & 1 else raw.decode("utf-16-le", "replace")
                out.append((name, h.value(kind, h.blob(length, off, p + 8)), kind))
            except (ValueError, struct.error, IndexError):
                continue
        return out

    def get(self, name, default=None):
        return next((v for n, v, _ in self.typed_values() if n.lower() == name.lower()), default)


class Hive:
    def __init__(self, path):
        self.path = path
        self.data = read_all(path)
        if self.data[:4] != b"regf":
            raise Problem(f"{getattr(path, 'name', path)} isn't a Windows registry file.")
        seq1, seq2 = U32(self.data, 4)[0], U32(self.data, 8)[0]
        self.dirty = seq1 != seq2  # Windows still had changes waiting in the .LOG files
        try:
            self.root = Key(self, U32(self.data, 36)[0])
        except (ValueError, struct.error, IndexError):
            raise Problem(f"{getattr(path, 'name', path)} is damaged: the first key can't be read.")

    def cell(self, off):
        p = off + 4096
        if off == 0xFFFFFFFF or p + 4 > len(self.data):
            raise ValueError("outside the file")
        return p + 4

    def sublist(self, off, depth=0):
        d = self.data
        try:
            p = self.cell(off)
        except ValueError:
            return
        sig, n = d[p:p + 2], U16(d, p + 2)[0]
        for i in range(n):
            try:
                if sig in (b"lf", b"lh"):
                    yield U32(d, p + 4 + 8 * i)[0]
                elif sig == b"li":
                    yield U32(d, p + 4 + 4 * i)[0]
                elif sig == b"ri" and depth < 4:
                    yield from self.sublist(U32(d, p + 4 + 4 * i)[0], depth + 1)
            except struct.error:
                return

    def blob(self, length, off, inline_at):
        d = self.data
        if length & 0x80000000:
            return d[inline_at - 0:inline_at + min(length & 0x7FFFFFFF, 4)]
        if not length:
            return b""
        p = self.cell(off)
        if length > 16344 and d[p:p + 2] == b"db":  # big data, stored in segments
            n, lst = U16(d, p + 2)[0], self.cell(U32(d, p + 4)[0])
            out = b"".join(d[self.cell(U32(d, lst + 4 * i)[0]):][:16344] for i in range(n)) if n < 4096 else b""
            return out[:length]
        return d[p:p + length]

    @staticmethod
    def value(kind, raw):
        if kind in (1, 2, 6):
            return raw.decode("utf-16-le", "replace").split("\0")[0]
        if kind == 4 and len(raw) >= 4:
            return U32(raw)[0]
        if kind == 5 and len(raw) >= 4:
            return struct.unpack(">I", raw[:4])[0]
        if kind == 11 and len(raw) >= 8:
            return U64(raw)[0]
        if kind == 7:
            return [x for x in raw.decode("utf-16-le", "replace").split("\0") if x]
        return bytes(raw)

    def key(self, path):
        return self.root.sub(path)

    def control_set(self):
        """The SYSTEM settings that were in use when the file was saved."""
        sel = self.key("Select")
        n = sel.get("Current") if sel else None
        return (self.key(f"ControlSet{n:03d}") if isinstance(n, int) else None) or self.key("ControlSet001")

    def kind(self):
        names = {k.name.lower() for k in self.root.subkeys()}
        if "select" in names or "controlset001" in names:
            return "SYSTEM"
        if "microsoft" in names and ("classes" in names or "clients" in names or "policies" in names):
            return "SOFTWARE"
        if names == {"sam"}:
            return "SAM"
        if "root" in names and self.key("Root") and {k.name.lower() for k in self.key("Root").subkeys()} & {
                "file", "inventoryapplicationfile", "programs", "inventoryapplication"}:
            return "AMCACHE"
        if "software" in names and names & {"control panel", "environment", "console", "keyboard layout"}:
            return "NTUSER"
        if "local settings" in names:
            return "USRCLASS"
        return ""


def is_hive(path):
    return head(path, 4) == b"regf"
