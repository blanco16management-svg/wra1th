"""Hidden files: finds pictures, documents, archives and programs buried inside any other file."""
from __future__ import annotations

import mmap
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

from .common import Problem, Result, count, exact, size, walk
from .filetypes import identify
from .recover import Recovery

EXPLAIN = {
    "what": "Complete files hidden inside other files: a ZIP glued to the end of a photo, pictures inside a document, or everything left in a disk image.",
    "where": "Most file types start with a fixed signature. The tool looks for those everywhere in the file, not just at the start, and works out where each one ends.",
    "careful": "The original name and date are gone. A large file that was stored in pieces comes out damaged, and some finds are normal, like icons inside programs.",
}
SIGS = [(b"\xff\xd8\xff", "jpg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8[79]a", "gif"), (b"%PDF-1", "pdf"), (b"PK\x03\x04", "zip"), (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"SQLite format 3\0", "db"), (b"\x1f\x8b\x08[\0-\x1f]", "gz"), (b"MZ[\0-\xff]{58}", "exe"), (b"\x7fELF[\x01\x02][\x01\x02]\x01", "elf"), (b"RIFF[\0-\xff]{4}(?:WAVE|AVI |WEBP)", "riff"),
        (b"ftyp(?:isom|mp4|heic|mif1|qt  |M4[AV] |avc1|MSNV)", "mp4"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "doc"), (b"regf[\0-\xff]{32}", "hive"), (b"ElfFile\0", "evtx"), (b"ID3[\x02-\x04]\0", "mp3"), (b"OggS\0\x02", "ogg"), (b"BZh[1-9]1AY&SY", "bz2"), (b"\xfd7zXZ\0", "xz")]
# Every alternative starts with a fixed byte and has no group, which lets Python skip ahead quickly
FIND = re.compile(b"|".join(s for s, _ in SIGS), re.S)
EACH = [(re.compile(s, re.S), k) for s, k in SIGS]
GROUP = {"jpg": "image", "png": "image", "gif": "image", "pdf": "doc", "doc": "doc", "zip": "archive", "rar": "archive", "7z": "archive", "gz": "archive", "bz2": "archive", "xz": "archive", "exe": "program", "elf": "program", "db": "db", "hive": "db", "evtx": "db"}
MOST = 256 << 20


def jpeg_end(m, p, end):
    q = p + 2
    while q + 4 <= end:
        if m[q] != 0xFF:
            return None
        kind = m[q + 1]
        if kind == 0xFF:
            q += 1
            continue
        if kind == 0xD9:
            return q + 2
        if 0xD0 <= kind <= 0xD8 or kind == 1:
            q += 2
            continue
        n = struct.unpack_from(">H", m, q + 2)[0]
        if n < 2:
            return None
        q += 2 + n
        if kind == 0xDA:  # the picture itself runs until the next real marker
            while True:
                q = m.find(b"\xff", q, end)
                if q < 0 or q + 1 >= end:
                    return None
                if m[q + 1] == 0 or 0xD0 <= m[q + 1] <= 0xD7:
                    q += 2
                    continue
                break
    return None


def png_end(m, p, end):
    q = p + 8
    while q + 12 <= end:
        n = struct.unpack_from(">I", m, q)[0]
        if n > MOST or q + 12 + n > end or not re.match(rb"[A-Za-z]{4}$", m[q + 4:q + 8]):
            return None
        q += 12 + n
        if m[q - 8 - n:q - 4 - n] == b"IEND":
            return q
    return None


def gif_end(m, p, end):
    if p + 13 > end:
        return None
    q = p + 13 + (3 << ((m[p + 10] & 7) + 1) if m[p + 10] & 0x80 else 0)

    def blocks(q):
        while q < end and m[q]:
            q += m[q] + 1
        return q + 1
    while q < end:
        if m[q] == 0x3B:
            return q + 1
        if m[q] == 0x21:
            q = blocks(q + 2)
        elif m[q] == 0x2C and q + 10 < end:
            q = blocks(q + 10 + (3 << ((m[q + 9] & 7) + 1) if m[q + 9] & 0x80 else 0) + 1)
        else:
            return None
    return None


def zip_end(m, p, end):
    """Follow the archive to its closing record, which must point back at this start."""
    q = p
    while True:
        q = m.find(b"PK\x05\x06", q, min(end, p + MOST))
        if q < 0 or q + 22 > end:
            return None
        csize, coff, note = struct.unpack_from("<IIH", m, q + 12)
        if q - csize - coff == p:
            return min(end, q + 22 + note)
        q += 4


def pe_end(m, p, end):
    pe = p + struct.unpack_from("<I", m, p + 60)[0]
    if pe + 24 > end or pe - p > 4096 or m[pe:pe + 4] != b"PE\0\0":
        return None
    n, opt = struct.unpack_from("<H", m, pe + 6)[0], struct.unpack_from("<H", m, pe + 20)[0]
    if not 0 < n < 97 or pe + 24 + opt + 40 * n > end:
        return None
    last = max(sum(struct.unpack_from("<II", m, pe + 24 + opt + 40 * i + 16)) for i in range(n))
    return p + last if 512 <= last <= MOST else None


def gz_end(m, p, end):
    z, q = zlib.decompressobj(31), p
    try:
        while q < end and not z.eof and q - p < MOST:
            z.decompress(m[q:q + 65536], 1 << 20)
            while z.unconsumed_tail:
                z.decompress(z.unconsumed_tail, 1 << 20)
            q += 65536
    except zlib.error:
        return None
    return min(q, end) - len(z.unused_data) if z.eof else None


def boxes_end(m, p, end):
    q, seen = p, 0
    while q + 8 <= end:
        n = struct.unpack_from(">I", m, q)[0]
        kind = m[q + 4:q + 8]
        if n == 1 and q + 16 <= end:
            n = struct.unpack_from(">Q", m, q + 8)[0]
        if n < 8 or q + n > end or not re.match(rb"[A-Za-z0-9 ]{4}$", kind):
            break
        seen += kind in (b"moov", b"mdat", b"meta")
        q += n
    return q if seen else None


def end_of(kind, m, p, end):
    """Where the file that starts at p stops; None when it isn't a real one."""
    if kind == "jpg":
        return jpeg_end(m, p, end)
    if kind == "png":
        return png_end(m, p, end)
    if kind == "gif":
        return gif_end(m, p, end)
    if kind == "zip":
        return zip_end(m, p, end)
    if kind == "exe":
        return pe_end(m, p, end)
    if kind == "gz":
        return gz_end(m, p, end)
    if kind == "mp4":
        return boxes_end(m, p, end)
    if kind == "pdf":
        stop = min(end, p + MOST)
        nxt = m.find(b"%PDF-1", p + 8, stop)
        at = m.rfind(b"%%EOF", p, nxt if nxt > 0 else stop)
        return at + 5 if at > 0 else None
    if kind == "riff":
        return min(end, p + 8 + struct.unpack_from("<I", m, p + 4)[0])
    if kind == "db":
        page, pages = struct.unpack_from(">H", m, p + 16)[0], struct.unpack_from(">I", m, p + 28)[0] if p + 32 <= end else 0
        page = 65536 if page == 1 else page
        return min(end, p + page * pages) if page in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) and pages else None
    if kind == "7z":
        off, n = struct.unpack_from("<QQ", m, p + 12) if p + 28 <= end else (0, 0)
        return p + 32 + off + n if 0 < off + n <= end - p - 32 else None
    if kind == "hive":
        n = struct.unpack_from("<I", m, p + 40)[0] if p + 44 <= end else 0
        return p + 4096 + n if n and n % 4096 == 0 and p + 4096 + n <= end else None
    if kind == "evtx":
        n = struct.unpack_from("<H", m, p + 42)[0] if p + 44 <= end else 0
        return min(end, p + 4096 + 65536 * n) if n else None
    return min(end, p + (32 << 20))  # rar, doc, elf, audio: no length inside, so take what follows


def inner(kind, data):
    if kind == "zip":
        import io
        import zipfile
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
            return identify(data[:512], names), names
        except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
            pass
    return identify(data[:512]), []


EXT = {"Word document": "docx", "Excel workbook": "xlsx", "PowerPoint presentation": "pptx", "Android app": "apk", "WAV audio": "wav", "AVI video": "avi", "WebP picture": "webp", "HEIC photo": "heic", "QuickTime video": "mov", "AAC audio": "m4a"}


def run(paths, progress=None, limit=5000):
    files = [f for p in map(Path, paths) for f in ([p] if p.is_file() else walk(p, depth=10)) if f.is_file() and f.stat().st_size > 64][:500]
    if not files:
        raise Problem("There are no files with content in there.")
    res, items = Result("hidden", "Hidden files", unit="files", group="Found inside", explain=EXPLAIN, undated="Found inside", undated_why="Files found this way have lost their dates."), []
    for k in (("image", "Picture", "photo", "c"), ("doc", "Document", "file", "a"), ("archive", "Archive", "zip", "b"), ("program", "Program", "app", ""), ("media", "Sound or video", "video", ""), ("db", "Database or system file", "db", "")):
        res.kind(*k)
    total, done, after = sum(f.stat().st_size for f in files), 0, []
    for f in files:
        n = f.stat().st_size
        with open(f, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
            own = identify(m[:512])
            own_end, skip = None, 0
            kind0 = next((k for k in ("jpg", "png", "gif", "gz", "zip", "mp4", "pdf") if {"jpg": "JPEG picture", "png": "PNG picture", "gif": "GIF picture", "gz": "Gzip archive", "zip": "ZIP archive", "pdf": "PDF document"}.get(k) == own[0]), None)
            if kind0:
                own_end = end_of(kind0, m, 0, n)
                if kind0 in ("zip", "gz", "png", "gif"):
                    skip = own_end or 0  # their content is compressed, so looking inside finds nothing real
                if own_end and kind0 in ("jpg", "png", "gif") and n - own_end > 8 and m[own_end:n].strip(b"\0"):
                    after.append((f, own_end, n - own_end, m[own_end:own_end + 200]))
            p = max(1, skip)
            while len(items) < limit:
                x = FIND.search(m, p)
                if not x:
                    break
                if progress:
                    progress(min(0.99, (done + x.start()) / max(1, total)), f"Searching {f.name}…")
                hit = x.start()
                kind = next(k for pat, k in EACH if pat.match(m, hit))
                at = hit - 4 if kind == "mp4" else hit  # its signature comes after four bytes of length
                end = end_of(kind, m, at, n) if at > 0 else None
                if not end or end - at < 60:
                    p = hit + 1
                    continue
                (name, group, _), names = inner(kind, m[at:min(end, at + (64 << 20))])
                group = GROUP.get(kind, group if group in ("image", "media", "doc", "db") else "media") if group in ("other", "text") or kind in GROUP and kind != "zip" else group
                ext = EXT.get(name, kind if kind not in ("riff", "hive") else "bin")
                title = f"{f.stem[:40]}-{at:X}.{ext}"
                res.add(None, group, title, f"{name}, inside {f.name}", f.name, size(end - at), fields=[("Type", name), ("Size", exact(end - at)), ("Found in", str(f)), ("Starts at", f"{at:,} (0x{at:X})"), ("Ends at", f"{end:,}")], body="Inside:\n" + "\n".join(names[:200]) if names else None)
                items.append({"name": title, "path": f"{f.name} at {at:,}", "size": end - at, "state": name, "good": True, "time": None, "file": f, "at": at, "end": end})
                p = end if kind in ("zip", "png", "jpg", "gz", "gif", "7z") else hit + 8
        done += n
    for f, at, n, sample in after:
        e = res.add(None, "db", f"{size(n)} after the end of {f.name}", "Data glued to the end of a picture", f.name, size(n), fields=[("Found in", str(f)), ("Starts at", f"{at:,} (0x{at:X})"), ("Size", f"{n:,} bytes"), ("Looks like", identify(sample)[0]), ("First bytes", sample[:48].hex(" ")), ("As text", "".join(chr(c) if 32 <= c < 127 else "·" for c in sample))])
        items.append({"name": f"{f.stem[:40]}-tail.bin", "path": f"end of {f.name}", "size": n, "state": "Extra data", "good": True, "time": None, "file": f, "at": at, "end": at + n})
        e["tail"] = True
    tails = [e for e in res.events if e.pop("tail", False)]
    if tails:
        res.note("Something after the end of a picture", "A picture viewer ignores whatever comes after the picture. That makes it a classic hiding place.", tails)
    if not res.events:
        raise Problem("No hidden files found in " + (files[0].name if len(files) == 1 else f"those {count(len(files), 'file')}") + ".")
    kinds = Counter(i["state"] for i in items)
    res.fact("Found", ", ".join(f"{n:,} × {k}" for k, n in kinds.most_common(5)))
    if len(items) >= limit:
        res.warn(f"Stopped after {limit:,} finds.")

    def read(it):
        with open(it["file"], "rb") as fh:
            fh.seek(it["at"])
            left = it["end"] - it["at"]
            while left > 0:
                b = fh.read(min(left, 1 << 20))
                if not b:
                    return
                left -= len(b)
                yield b
    res.recover = Recovery(items, read)
    for p in map(Path, paths):
        res.file(p)
    return res
