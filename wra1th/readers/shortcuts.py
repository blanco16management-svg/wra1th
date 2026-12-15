"""Reads Windows shortcuts (.lnk) and Jump Lists: which files and folders somebody opened."""
from __future__ import annotations

import struct

from .common import Problem, filetime, read_all

LNK_MAGIC = bytes.fromhex("4c0000000114020000000000c000000000000046")
DRIVE = {0: "unknown", 1: "no root folder", 2: "removable (USB stick, card)", 3: "fixed disk", 4: "network drive", 5: "CD/DVD", 6: "RAM disk"}

# Jump Lists are named after the program that made them. Only well documented ids are listed.
APP_IDS = {
    "1b4dd67f29cb1962": "File Explorer", "f01b4d95cf55d32a": "File Explorer", "5d696d521de238c3": "Google Chrome",
    "9b9cdc69c1c24e2b": "Notepad", "918e0ecb43d17e23": "Notepad", "290532160612e071": "WinRAR", "1bc392b8e104a00e": "Remote Desktop",
    "7e4dca80246863e3": "Control Panel", "fb3b0dbfee58fac8": "Microsoft Word", "a7bd71699cd38d1c": "Microsoft Word",
    "b8ab77100df80ab2": "Microsoft Excel", "9839aec31243a928": "Microsoft Excel", "d00655d2aa12ff6d": "Microsoft PowerPoint",
}


def _cstr(d, p, wide=False):
    if p <= 0 or p >= len(d):
        return ""
    if wide:
        end = p
        while end + 1 < len(d) and (d[end] or d[end + 1]):
            end += 2
        return d[p:end].decode("utf-16-le", "replace")
    end = d.find(b"\0", p)
    return d[p:end if end >= 0 else len(d)].decode("cp1252", "replace")


def _idlist(d):
    """Best-effort path from the shell item list, for shortcuts that carry no plain path."""
    parts, p = [], 0
    while p + 3 <= len(d):
        n = struct.unpack_from("<H", d, p)[0]
        if n < 3 or p + n > len(d):
            break
        it, kind = d[p:p + n], d[p + 2]
        if kind & 0x70 == 0x20 and n > 4:
            parts.append(_cstr(it, 3).rstrip("\\"))
        elif kind & 0x70 == 0x30 and n > 14:
            name = _cstr(it, 14, bool(kind & 4))
            at = it.find(b"\x04\x00\xef\xbe")  # extension block with the long name
            if at > 4:
                ver = struct.unpack_from("<H", it, at - 2)[0]
                off = at + {3: 16, 7: 34, 8: 38, 9: 42}.get(ver, 42)
                name = _cstr(it, off, True) or name
            parts.append(name)
        p += n
    return "\\".join(x for x in parts if x)


def parse_lnk(d):
    if len(d) < 76 or d[:20] != LNK_MAGIC:
        raise ValueError("not a shortcut")
    flags, attrs = struct.unpack_from("<II", d, 20)
    made, opened, changed, length = struct.unpack_from("<QQQI", d, 28)
    out = {"created": filetime(made), "accessed": filetime(opened), "modified": filetime(changed), "size": length,
           "folder": bool(attrs & 0x10), "path": "", "args": "", "drive": "", "serial": "", "label": "", "machine": "", "mac": ""}
    p = 76
    try:
        if flags & 1:
            n = struct.unpack_from("<H", d, p)[0]
            out["path"] = _idlist(d[p + 2:p + 2 + n])
            p += 2 + n
        if flags & 2 and not flags & 0x100:
            n, hlen, lf, vol, base, net, suffix = struct.unpack_from("<7I", d, p)
            li = d[p:p + n]
            if lf & 1:
                path = _cstr(li, base) + _cstr(li, suffix)
                if hlen >= 0x24:
                    ub, us = struct.unpack_from("<II", li, 28)
                    path = (_cstr(li, ub, True) + _cstr(li, us, True)) or path
                out["path"] = path or out["path"]
                vlen, dt, serial, lab = struct.unpack_from("<IIII", li, vol)
                out["drive"] = DRIVE.get(dt, "")
                out["serial"] = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}" if serial else ""
                out["label"] = (_cstr(li[vol:vol + vlen], struct.unpack_from("<I", li, vol + 16)[0], True) if lab == 0x14
                                else _cstr(li[vol:vol + vlen], lab))
            elif lf & 2:
                share = _cstr(li, net + struct.unpack_from("<I", li, net + 8)[0])
                out["path"] = share + ("\\" if share and _cstr(li, suffix) else "") + _cstr(li, suffix) or out["path"]
                out["drive"] = DRIVE[4]
            p += n
        wide = bool(flags & 0x80)
        for bit, key in ((4, "name"), (8, "relative"), (16, "workdir"), (32, "args"), (64, "icon")):
            if flags & bit:
                n = struct.unpack_from("<H", d, p)[0]
                raw = d[p + 2:p + 2 + n * (2 if wide else 1)]
                out[key] = raw.decode("utf-16-le" if wide else "cp1252", "replace")
                p += 2 + len(raw)
        while p + 8 <= len(d):
            n, sig = struct.unpack_from("<II", d, p)
            if n < 8:
                break
            if sig == 0xA0000003 and n >= 0x60:
                out["machine"] = _cstr(d, p + 16)
                droid = d[p + 48:p + 64]
                if droid[7] >> 4 == 1:  # time-based id, ends with the network card's address
                    out["mac"] = ":".join(f"{x:02X}" for x in droid[10:16])
            p += n
    except (struct.error, IndexError):
        pass  # keep what was read
    out["end"] = p
    if not out["path"]:
        out["path"] = out.get("relative") or out.get("name") or ""
    return out


class Compound:
    """Just enough of the OLE compound file format to list and read streams."""

    def __init__(self, d):
        if d[:8] != bytes.fromhex("d0cf11e0a1b11ae1"):
            raise ValueError("not a compound file")
        self.d = d
        self.ss, self.mini = 1 << struct.unpack_from("<H", d, 30)[0], 1 << struct.unpack_from("<H", d, 32)[0]
        nfat, dir0, _, self.cutoff, mfat0, _, difat, ndifat = struct.unpack_from("<I I I I I I I I", d, 44)
        fats = [x for x in struct.unpack_from("<109I", d, 76) if x < 0xFFFFFFFA]
        while difat < 0xFFFFFFFA and ndifat:
            sec = struct.unpack(f"<{self.ss // 4}I", self.sector(difat))
            fats += [x for x in sec[:-1] if x < 0xFFFFFFFA]
            difat, ndifat = sec[-1], ndifat - 1
        self.fat = [x for f in fats[:nfat] for x in struct.unpack(f"<{self.ss // 4}I", self.sector(f))]
        raw = self.chain(dir0)
        self.minifat = list(struct.unpack(f"<{len(m) // 4}I", m)) if (m := self.chain(mfat0)) else []
        self.entries = {}
        root = None
        for p in range(0, len(raw) - 127, 128):
            n, kind = struct.unpack_from("<HB", raw, p + 64)
            if kind in (1, 2, 5) and 2 <= n <= 64:
                start, length = struct.unpack_from("<II", raw, p + 116)
                e = (raw[p:p + n - 2].decode("utf-16-le", "replace"), start, length)
                if kind == 5:
                    root = e
                elif kind == 2:
                    self.entries[e[0]] = e
        self.ministream = self.chain(root[1]) if root else b""

    def sector(self, n):
        s = self.d[(n + 1) * self.ss:(n + 2) * self.ss]
        return s + b"\0" * (self.ss - len(s))

    def chain(self, n):
        out, seen = [], set()
        while n < 0xFFFFFFFA and n not in seen and n < len(self.fat):
            seen.add(n)
            out.append(self.sector(n))
            n = self.fat[n]
        return b"".join(out)

    def read(self, name):
        _, start, length = self.entries[name]
        if length >= self.cutoff:
            return self.chain(start)[:length]
        out, n, seen = [], start, set()
        while n < 0xFFFFFFFA and n not in seen and n < len(self.minifat):
            seen.add(n)
            out.append(self.ministream[n * self.mini:(n + 1) * self.mini])
            n = self.minifat[n]
        return b"".join(out)[:length]


def parse_automatic(path):
    """Entries of an .automaticDestinations-ms file, newest first."""
    try:
        cf = Compound(read_all(path, 256 << 20))
    except (ValueError, struct.error) as e:
        raise Problem(f"{path.name} isn't a readable Jump List ({e}).")
    out, dest = [], cf.read("DestList") if "DestList" in cf.entries else b""
    if len(dest) >= 32:
        version = struct.unpack_from("<I", dest)[0]
        p, fixed = 32, 114 if version == 1 else 130
        while p + fixed <= len(dest):
            num, last = struct.unpack_from("<I", dest, p + 88)[0], filetime(struct.unpack_from("<Q", dest, p + 100)[0])
            pin = struct.unpack_from("<i", dest, p + 108)[0]
            count = struct.unpack_from("<I", dest, p + 116)[0] if version > 1 else None
            n = struct.unpack_from("<H", dest, p + fixed - 2)[0]
            text = dest[p + fixed:p + fixed + n * 2].decode("utf-16-le", "replace")
            link = {}
            if f"{num:x}" in cf.entries:
                try:
                    link = parse_lnk(cf.read(f"{num:x}"))
                except ValueError:
                    pass
            out.append({"path": text, "last": last, "pinned": pin >= 0, "count": count, "link": link,
                        "machine": dest[p + 72:p + 88].split(b"\0")[0].decode("latin-1")})
            p += fixed + n * 2 + (4 if version > 1 else 0)
    return out


def parse_custom(path):
    """Shortcuts inside a .customDestinations-ms file (pinned items and tasks)."""
    d, out, p = read_all(path, 256 << 20), [], 0
    while True:
        p = d.find(LNK_MAGIC, p)
        if p < 0:
            return out
        try:
            link = parse_lnk(d[p:])
            out.append(link)
            p += max(link["end"], 76)
        except ValueError:
            p += 20


def app_name(path):
    app = path.name.split(".")[0].lower()
    return APP_IDS.get(app, f"Unknown program ({app})")
