"""Reads the details cameras hide in photos: date, camera, settings, place and a small preview."""
from __future__ import annotations

import mmap
import struct

IFD0 = {0x010E: "Description", 0x010F: "Maker", 0x0110: "Model", 0x0112: "Orientation", 0x0131: "Software", 0x0132: "Changed", 0x013B: "Artist", 0x8298: "Copyright"}
SUB = {0x829A: "Exposure", 0x829D: "Aperture", 0x8827: "ISO", 0x9003: "Taken", 0x9004: "Digitized", 0x9010: "Offset", 0x9011: "OffsetTaken", 0x920A: "Focal",
       0x9286: "Comment", 0xA002: "Width", 0xA003: "Height", 0xA430: "Owner", 0xA431: "Serial", 0xA433: "LensMaker", 0xA434: "Lens", 0xA435: "LensSerial"}
GPS = {1: "LatRef", 2: "Lat", 3: "LonRef", 4: "Lon", 5: "AltRef", 6: "Alt", 7: "Time", 0x11: "Direction", 0x1D: "Date"}
SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def ifd(d, off, e, tags):
    out, nxt = {}, 0
    if off + 2 > len(d) or off < 8:
        return out, 0
    n = struct.unpack_from(e + "H", d, off)[0]
    for i in range(min(n, 500)):
        p = off + 2 + 12 * i
        if p + 12 > len(d):
            return out, 0
        tag, kind, count = struct.unpack_from(e + "HHI", d, p)
        if tag not in tags or kind not in SIZES:
            continue
        size = SIZES[kind] * count
        at = p + 8 if size <= 4 else struct.unpack_from(e + "I", d, p + 8)[0]
        if at + size > len(d) or size > 1 << 20:
            continue
        raw = d[at:at + size]
        if kind == 2:
            v = raw.split(b"\0")[0].decode("utf-8", "replace").strip()
        elif kind in (1, 7):
            v = raw if count > 1 else raw[0]
        elif kind in (5, 10):
            f = struct.unpack(f"{e}{count * 2}{'I' if kind == 5 else 'i'}", raw)
            v = [a / b if b else 0.0 for a, b in zip(f[::2], f[1::2])]
        else:
            v = struct.unpack(f"{e}{count}{ {3: 'H', 4: 'I', 9: 'i'}[kind]}", raw)
        out[tags[tag]] = v[0] if isinstance(v, (list, tuple)) and len(v) == 1 else v
    end = off + 2 + 12 * n
    if end + 4 <= len(d):
        nxt = struct.unpack_from(e + "I", d, end)[0]
    return out, nxt


def tiff(d):
    """All known fields of an EXIF block."""
    e = {b"II": "<", b"MM": ">"}.get(d[:2])
    if not e or len(d) < 16:
        return {}
    try:
        main, second = ifd(d, struct.unpack_from(e + "I", d, 4)[0], e, {**IFD0, 0x8769: "sub", 0x8825: "gps"})
        out = {k: v for k, v in main.items() if k not in ("sub", "gps")}
        if isinstance(main.get("sub"), int):
            out.update(ifd(d, main["sub"], e, SUB)[0])
        if isinstance(main.get("gps"), int):
            out["gps"] = ifd(d, main["gps"], e, GPS)[0]
        if second:
            t = ifd(d, second, e, {0x0201: "at", 0x0202: "n"})[0]
            if isinstance(t.get("at"), int) and isinstance(t.get("n"), int):
                thumb = d[t["at"]:t["at"] + t["n"]]
                if thumb[:3] == b"\xff\xd8\xff" and len(thumb) < 1 << 17:
                    out["thumb"] = thumb
        return out
    except struct.error:
        return {}


def find(d):
    """The EXIF block inside a JPEG, HEIC, PNG, WebP or TIFF."""
    if d[:2] in (b"II", b"MM"):
        return d
    if d[:2] == b"\xff\xd8":
        p = 2
        while p + 4 <= len(d) and d[p] == 0xFF and d[p + 1] != 0xDA:
            n = struct.unpack_from(">H", d, p + 2)[0]
            if d[p + 1] == 0xE1 and d[p + 4:p + 10] == b"Exif\0\0":
                return d[p + 10:p + 2 + n]
            p += 2 + n
        return b""
    if d[:8] == b"\x89PNG\r\n\x1a\n":
        p = 8
        while p + 8 <= len(d):
            n = struct.unpack_from(">I", d, p)[0]
            if d[p + 4:p + 8] == b"eXIf":
                return d[p + 8:p + 8 + n]
            p += 12 + n
        return b""
    at = 0
    while True:  # HEIC and WebP: look for the block itself
        at = d.find(b"Exif\0\0", at)
        if at < 0:
            return b""
        if d[at + 6:at + 8] in (b"II", b"MM"):
            return d[at + 6:at + 6 + (1 << 20)]
        at += 6


def read(f, size):
    """(what tiff() finds, what png_text() finds) for an open picture. Photos are many megabytes and the details sit in the first few kilobytes, so only those are read when that's enough."""
    d = f.read(1 << 18)
    if size > len(d):
        if d[:2] in (b"II", b"MM"):  # a raw photo: its details can be anywhere, but they say where
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as whole:
                return tiff(whole), []
        if d[:2] == b"\xff\xd8":
            if not enough(d):
                d += f.read()
        elif d[:8] == b"\x89PNG\r\n\x1a\n":
            d = png_parts(f, size)
        else:
            at = d.find(b"Exif\0\0")
            while at >= 0 and d[at + 6:at + 8] not in (b"II", b"MM"):
                at = d.find(b"Exif\0\0", at + 6)
            d += f.read(at + 6 + (1 << 20)) if at >= 0 else f.read()
    return tiff(find(d)), png_text(d)


def enough(d):
    """Would find() give the same answer for the whole JPEG as for this beginning of it?"""
    p = 2
    while p + 4 <= len(d) and d[p] == 0xFF and d[p + 1] != 0xDA:
        n = struct.unpack_from(">H", d, p + 2)[0]
        if d[p + 1] == 0xE1 and d[p + 4:p + 10] == b"Exif\0\0":
            return p + 2 + n <= len(d)
        p += 2 + n
    return p + 4 <= len(d)


def png_parts(f, size):
    """A PNG without the picture itself."""
    out, p = bytearray(b"\x89PNG\r\n\x1a\n"), 8
    while p + 8 <= size:
        f.seek(p)
        top = f.read(8)
        n = struct.unpack_from(">I", top)[0]
        if top[4:] in (b"eXIf", b"tEXt", b"iTXt"):
            out += top + f.read(n + 4)
        p += 12 + n
    return bytes(out)


def png_text(d):
    out, p = [], 8
    while d[:4] == b"\x89PNG" and p + 8 <= len(d):
        n = struct.unpack_from(">I", d, p)[0]
        if d[p + 4:p + 8] in (b"tEXt", b"iTXt"):
            key, _, val = d[p + 8:p + 8 + n].partition(b"\0")
            out.append((key.decode("latin-1"), val.strip(b"\0").decode("utf-8", "replace")[:8000]))
        p += 12 + n
    return out


def place(gps):
    """(latitude, longitude) in degrees, or None."""
    try:
        def deg(v, ref):
            v = list(v) if isinstance(v, (list, tuple)) else [v]
            x = v[0] + (v[1] / 60 if len(v) > 1 else 0) + (v[2] / 3600 if len(v) > 2 else 0)
            return -x if str(ref).upper() in ("S", "W") else x
        lat, lon = deg(gps["Lat"], gps.get("LatRef", "N")), deg(gps["Lon"], gps.get("LonRef", "E"))
    except (KeyError, TypeError, IndexError):
        return None
    return (lat, lon) if -90 <= lat <= 90 and -180 <= lon <= 180 and (lat or lon) else None
