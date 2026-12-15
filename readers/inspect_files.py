"""File inspector: what files really are, their fingerprints, and what they reveal about themselves."""
from __future__ import annotations

import ctypes
import hashlib
import io
import plistlib
import re
import struct
import unicodedata
import zipfile
from collections import Counter
from pathlib import Path

from .common import MAX_HASH, Problem, Result, count, exact, iso, size, sqlite_copy, tables, unix, walk
from .filetypes import entropy, identify

EXPLAIN = {
    "what": "Every file with its real type, fingerprints and hidden details, placed at the time it was last changed.",
    "where": "The real type comes from the file's first bytes, not its name. Fingerprints (hashes) identify a file exactly: search for one online to see if others know it. "
             "Documents and programs also carry details about who made them.",
    "careful": "“Changed” is the date on this disk and can be reset by copying. A fingerprint nobody knows proves nothing, good or bad. Looking a file up by its "
               "fingerprint is safe; uploading it to a website shares the whole file.",
}
KINDS = [("program", "Program or script", "app", "b"), ("doc", "Document", "file", "a"), ("image", "Picture", "photo", "c"), ("archive", "Archive", "zip", ""), ("media", "Sound or video", "video", ""),
         ("db", "Database or system file", "db", ""), ("text", "Text", "text", ""), ("other", "Unknown or empty", "alert", "")]
RISKY = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "vbs", "ps1", "hta", "msi", "lnk", "jar"}

try:
    _libc = ctypes.CDLL(None, use_errno=True)
except (OSError, TypeError):  # Windows
    _libc = None


def xattr(path, name):
    if _libc is None:
        return b""
    buf = ctypes.create_string_buffer(65536)
    n = _libc.getxattr(str(path).encode(), name.encode(), buf, 65536, 0, 0)
    return buf.raw[:n] if n > 0 else b""


def origin(path):
    """Where macOS says a download came from."""
    out = []
    raw = xattr(path, "com.apple.metadata:kMDItemWhereFroms")
    try:
        urls = [u for u in plistlib.loads(raw) if isinstance(u, str) and u] if raw else []
    except Exception:
        urls = []
    if urls:
        out += [("Downloaded from", urls[0])] + ([("Found on page", urls[1])] if len(urls) > 1 else [])
    q = xattr(path, "com.apple.quarantine").decode("utf-8", "replace").split(";")
    if len(q) >= 3 and q[2]:
        out.append(("Downloaded with", q[2]))
        try:
            out.append(("Downloaded at", iso(int(q[1], 16) * 10 ** 6)))
        except ValueError:
            pass
    return out


def pdf(d, flags):
    out = []
    for key, label in ((b"Title", "Title"), (b"Author", "Author"), (b"Creator", "Made with"), (b"Producer", "PDF made by"), (b"CreationDate", "Created"), (b"ModDate", "Changed inside")):
        m = re.search(rb"/" + key + rb"\s*(\((?:\\.|[^\\)]){0,400}\)|<[0-9A-Fa-f\s]{0,800}>)", d)
        if not m:
            continue
        raw = m.group(1)
        raw = bytes.fromhex(re.sub(rb"[^0-9A-Fa-f]", b"", raw).decode()[:800] + "0" * (len(re.sub(rb"[^0-9A-Fa-f]", b"", raw)) % 2)) if raw[:1] == b"<" else re.sub(rb"\\([()\\])", rb"\1", raw[1:-1])
        v = raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff" else raw.decode("latin-1")
        m = re.match(r"D:(\d{4})(\d\d)(\d\d)(\d\d)?(\d\d)?", v)
        out.append((label, f"{m.group(1)}-{m.group(2)}-{m.group(3)} {m.group(4) or '00'}:{m.group(5) or '00'}" if m else v))
    pages = max([int(x) for x in re.findall(rb"/Count\s+(\d+)", d)] or [0])
    active = [n for k, n in ((rb"/JavaScript|/JS\b", "JavaScript"), (rb"/Launch\b", "starts a program"), (rb"/EmbeddedFile", "files inside")) if re.search(k, d)]
    if active:
        flags["active"] = True
    return out + [("Pages", pages or ""), ("Contains", ", ".join(active)), ("Locked", "Yes, with a password" if b"/Encrypt" in d else "")]


def office(z, flags):
    out = []

    def xml(name):
        try:
            with z.open(name) as f:
                return f.read(1 << 20).decode("utf-8", "replace")
        except (KeyError, RuntimeError, zipfile.BadZipFile, OSError):
            return ""
    core, app, names = xml("docProps/core.xml"), xml("docProps/app.xml"), z.namelist()
    for tag, label in (("dc:title", "Title"), ("dc:creator", "Author"), ("cp:lastModifiedBy", "Last saved by"), ("dcterms:created", "Created"), ("dcterms:modified", "Saved"), ("cp:revision", "Times saved")):
        m = re.search(rf"<{tag}[^>]*>([^<]*)</", core)
        out.append((label, m.group(1) if m else ""))
    for tag, label in (("Company", "Company"), ("Application", "Made with"), ("TotalTime", "Minutes of editing"), ("Template", "Template")):
        m = re.search(rf"<{tag}>([^<]*)</", app)
        out.append((label, m.group(1) if m else ""))
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        flags["macro"] = True
        out.append(("Contains", "Macros (small programs)"))
    for n in names:
        if n.endswith("settings.xml.rels"):
            m = re.search(r'Target="(https?://[^"]+)"', xml(n))
            if m:
                flags["template"] = True
                out.append(("Fetches a template from", m.group(1)))
    return out


def program(d, flags):
    """Windows programs: when built, for what, and by whom."""
    try:
        pe = struct.unpack_from("<I", d, 60)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            return [("Kind", "Old DOS program")]
        machine, nsec, stamp, _, _, opt, traits = struct.unpack_from("<HHIIIHH", d, pe + 4)
        o = pe + 24
        plus = struct.unpack_from("<H", d, o)[0] == 0x20B
        sub = struct.unpack_from("<H", d, o + 68)[0]
        dirs = o + (112 if plus else 96)
        signed = struct.unpack_from("<I", d, dirs + 8 * 4 + 4)[0] > 0
        net = struct.unpack_from("<I", d, dirs + 8 * 14 + 4)[0] > 0
        secs, packed = [], False
        for i in range(min(nsec, 40)):
            p = o + opt + 40 * i
            name = d[p:p + 8].rstrip(b"\0").decode("latin-1")
            rsize, roff = struct.unpack_from("<II", d, p + 16)
            h = entropy(d[roff:roff + min(rsize, 1 << 20)])
            secs.append(f"{name} ({h:.1f})")
            packed |= name.startswith("UPX") or h > 7.2 and struct.unpack_from("<I", d, p + 36)[0] & 0x20000000 != 0
    except struct.error:
        return [("Kind", "Damaged Windows program")]
    if packed:
        flags["packed"] = True
    if not signed:
        flags["unsigned"] = True
    info = []
    for key, label in (("CompanyName", "Company"), ("ProductName", "Product"), ("FileDescription", "Description"), ("FileVersion", "Version"), ("OriginalFilename", "Original name")):
        at = d.find(key.encode("utf-16-le"))
        if at >= 0:
            s = d[at + len(key) * 2:at + len(key) * 2 + 400].decode("utf-16-le", "replace").lstrip("\0").split("\0")[0]
            info.append((label, "".join(ch for ch in s if ch.isprintable())))
    return info + [("Built", f"{iso(unix(stamp))} (can be faked)" if unix(stamp) and 0x30000000 < stamp < 0x80000000 else "date removed or faked"), ("For", {0x14C: "32-bit Windows", 0x8664: "64-bit Windows", 0xAA64: "Windows on ARM"}.get(machine, hex(machine)) + (", .NET" if net else "")),
                   ("Type", "Driver" if sub == 1 else "Library (DLL)" if traits & 0x2000 else "Command line program" if sub == 3 else "Program with windows"), ("Signed", "Yes (signature not checked)" if signed else "No"), ("Packed", "Yes, its real code is hidden until it runs" if packed else ""), ("Sections (noise 0 to 8)", ", ".join(secs))]


def run(paths, progress=None, limit=5000):
    res = Result("files", "File inspector", unit="files", group="File types", explain=EXPLAIN)
    for k in KINDS:
        res.kind(*k)
    files = []
    for p in map(Path, paths):
        files += [p] if p.is_file() else [f for f in walk(p, limit=limit * 4, depth=12) if f.is_file() and f.name != ".DS_Store"]
    if not files:
        raise Problem("There are no files in there.")
    if len(files) > limit:
        res.warn(f"Only the first {limit:,} of {len(files):,} files were opened.")
    marks = {k: [] for k in ("mismatch", "trick", "macro", "template", "active", "packed", "noise")}
    hashes = Counter()
    for i, f in enumerate(files[:limit]):
        if progress and i % 5 == 0:
            progress(i / min(limit, len(files)), f"Reading {f.name}…")
        try:
            st = f.stat()
            big = st.st_size > 200 << 20
            h = [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]
            data = b""
            with open(f, "rb") as fh:
                if big:
                    data = fh.read(8 << 20)
                    fh.seek(0)
                    for block in iter(lambda: fh.read(1 << 20), b"") if st.st_size <= MAX_HASH else ():
                        for x in h:
                            x.update(block)
                else:
                    data = fh.read()
                    for x in h:
                        x.update(data)
        except OSError as e:
            res.warn(f"{f.name} couldn't be opened ({e.strerror}).")
            continue
        flags, body, names, z = {}, None, None, None
        if data[:4] == b"PK\x03\x04" and not big:
            try:
                z = zipfile.ZipFile(io.BytesIO(data))
                names = z.namelist()
            except (zipfile.BadZipFile, ValueError, NotImplementedError, struct.error):
                pass
        name, group, exts = identify(data[:8192], names)
        noise, ext, more = entropy(data[:1 << 20]), f.suffix.lower().lstrip("."), []
        try:
            if name == "PDF document":
                more = pdf(data[:20 << 20], flags)
            elif name == "Windows program":
                more = program(data, flags)
            elif z is not None:
                if group == "doc":
                    more = office(z, flags)
                locked = any(x.flag_bits & 1 for x in z.infolist())
                more.append(("Locked", "Yes, with a password" if locked else ""))
                body = f"{count(len(names), 'file')} inside:\n" + "\n".join(f"{size(x.file_size):>9}  {x.filename}" for x in z.infolist()[:400])
            elif name == "Old Office document":
                from .shortcuts import Compound
                streams = list(Compound(data).entries)
                if any(s in ("VBA", "_VBA_PROJECT", "PROJECT", "dir") for s in streams):
                    flags["macro"] = True
                    more.append(("Contains", "Macros (small programs)"))
                more.append(("Parts", ", ".join(streams[:20])))
            elif name == "SQLite database":
                with sqlite_copy(f) as con:
                    body = "Tables:\n" + "\n".join(sorted(tables(con)))
            elif group == "text":
                body = data[:6000].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        except (Problem, ValueError, struct.error, KeyError, IndexError, RuntimeError):
            more.append(("Note", "The details inside couldn't be read"))
        digest = h[2].hexdigest() if st.st_size <= MAX_HASH else ""
        hashes[digest] += 1
        born = getattr(st, "st_birthtime", None)
        e = res.add(unix(st.st_mtime), group, f.name, name + (f", {f.parent}" if len(files) > 1 else ""), name, size(st.st_size),
                    fields=[("Real type", name), ("Name says", f".{ext}" if ext else "no extension"), ("Size", exact(st.st_size)), ("Folder", str(f.parent)), ("Created here", iso(unix(born)) if born else ""), *origin(f), *more,
                            ("SHA-256", digest), ("SHA-1", h[1].hexdigest() if digest else ""), ("MD5", h[0].hexdigest() if digest else ""), ("Noise", f"{noise:.2f} of 8" + (", so compressed or encrypted" if noise > 7.6 else ""))], body=body)
        odd = [unicodedata.name(ch, "hidden character") for ch in f.name if ch in "‪‫‬‭‮⁦⁧⁨⁩​‎‏"]
        if odd or re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp[34]|zip)\s*\.(" + "|".join(RISKY) + r")$", f.name, re.I):
            marks["trick"].append(e)
        if re.fullmatch(r"[a-z][a-z0-9-]{1,23}", ext) and exts and ext not in exts.split() and not (group == "archive" and ext in ("docx", "xlsx", "pptx")):
            marks["mismatch"].append(e)
        for k in ("macro", "template", "active", "packed"):
            if flags.get(k):
                marks[k].append(e)
        if name == "Unknown" and noise > 7.9 and st.st_size > 4096:
            marks["noise"].append(e)
    for key, title, text in (("trick", "Misleading file names", "A hidden character or a double ending makes the file look harmless, like invoice.pdf.exe."),
                             ("mismatch", "The name doesn't match the content", "The ending says one thing, the content is another. Sometimes a mistake, sometimes a disguise."),
                             ("macro", "Office files with macros", "Small programs inside a document. A common way to deliver malware, and also used in normal spreadsheets."),
                             ("template", "Documents that fetch something online", "The document loads a template from the internet when it's opened. Malware uses this trick."),
                             ("active", "PDFs with active content", "The PDF has JavaScript, files inside, or starts a program."),
                             ("packed", "Packed programs", "The real code is compressed or scrambled. Some installers do this, and so does most malware."),
                             ("noise", "Looks encrypted", "Pure noise without any known format. Could be an encrypted container.")):
        if marks[key]:
            res.note(title, text, marks[key])
    twins = sum(n - 1 for d, n in hashes.items() if d and n > 1)
    res.fact("Files", f"{len(res.events):,}")
    if twins:
        res.fact("Exact copies", str(twins))
    for p in map(Path, paths):
        res.file(p)
    return res
