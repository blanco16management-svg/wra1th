"""Text inside files: web addresses, e-mail, IP numbers, hidden flags and everything else readable in any file."""
from __future__ import annotations

import base64
import binascii
import mmap
import re
from pathlib import Path

from .common import Problem, Result, count, walk

EXPLAIN = {
    "what": "Everything readable inside files that aren't text: programs, memory dumps, disk images, unknown formats.",
    "where": "Both plain text and the two-byte text Windows uses are searched. Base64, a common way to hide text, is unpacked when the result is readable.",
    "careful": "A web address inside a program doesn't mean it was ever visited. The position tells where in the file the text starts.",
}
ASCII, WIDE = re.compile(rb"[\x20-\x7e\t]{6,2000}"), re.compile(rb"(?:[\x20-\x7e\t]\0){6,2000}")
RULES = [
    ("flag", re.compile(r"\b[A-Za-z0-9_]{2,16}\{[\x21-\x7a|~ ]{4,120}\}")), ("web", re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\\^`{|}]{4,}")),
    ("mail", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,12}\b")),
    ("ip", re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")),
    ("path", re.compile(r"(?:\b[A-Za-z]:\\|\\\\[\w.-]+\\)[^\"<>|*?\r\n]{3,}|(?<!\w)/(?:Users|home|etc|var|tmp|usr|opt)/[^\s\"'<>]{2,}")),
    ("registry", re.compile(r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\"\r\n]{3,}|\bSoftware\\(?:Microsoft|Classes)\\[^\"\r\n]{3,}")),
    ("command", re.compile(r"(?i)\b(?:powershell|cmd\.exe|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|curl|wget|bash -c)\b.{3,}")),
]
B64 = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])")


def unbase(s):
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-16-le", "utf-8") if raw[1:2] == b"\0" else ("utf-8",):
        try:
            t = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if len(t) >= 8 and all(ch.isprintable() or ch in "\r\n\t" for ch in t) and sum(ch.isalnum() or ch == " " for ch in t) > len(t) * 0.6:
            return t
    return None


def run(paths, progress=None, per_kind=4000):
    res = Result("text", "Text inside files", unit="texts", group="Files", explain=EXPLAIN)
    for k in (("flag", "Possible CTF flag", "bookmark", "b"), ("hidden", "Unpacked from Base64", "lock", "a"), ("web", "Web address", "link", "c"), ("mail", "E-mail address", "mail"), ("ip", "IP number", "wifi"),
              ("command", "Command", "typed"), ("path", "File or folder", "folder"), ("registry", "Registry key", "gear"), ("plain", "Other text", "text")):
        res.kind(*k)
    files = [f for p in map(Path, paths) for f in ([p] if p.is_file() else walk(p, depth=10)) if f.is_file() and f.stat().st_size][:400]
    if not files:
        raise Problem("There are no files with content in there.")
    seen, left, total = {}, {}, sum(f.stat().st_size for f in files)
    done = 0

    def hit(kind, text, f, pos, how):
        text = text.strip()
        key = (kind, text, f)
        if key in seen:
            seen[key]["times"] += 1
            return
        n = left.get(kind, 0)
        left[kind] = n + 1
        if n >= per_kind:
            return
        e = res.add(None, kind, text[:600], f"{f.name}, position {pos:,}", f.name, fields=[("File", str(f)), ("Position", f"{pos:,} (0x{pos:X})"), ("Stored as", how)], body=text if len(text) > 600 else None)
        e["times"] = 1
        seen[key] = e

    for f in files:
        with open(f, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
            for pattern, enc, how in ((ASCII, "latin-1", "plain text"), (WIDE, "utf-16-le", "Windows text (UTF-16)")):
                for k, x in enumerate(pattern.finditer(m)):
                    if progress and k % 5000 == 0:
                        progress(min(0.99, (done + x.start() / 2) / max(1, total)), f"Searching {f.name}…")
                    s, pos, special = x.group().decode(enc), x.start(), False
                    for kind, rule in RULES:
                        for y in rule.finditer(s):
                            if kind == "flag" and re.search(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-", y.group()):
                                continue  # just a Windows id number
                            hit(kind, y.group().rstrip(".,;)"), f, pos + y.start() * (2 if enc != "latin-1" else 1), how)
                            special = True
                    for y in B64.finditer(s):
                        t = unbase(y.group())
                        if t:
                            hit("hidden", t, f, pos, "Base64")
                            special = True
                    if not special and len(s.strip()) >= 8 and sum(ch.isalnum() or ch == " " for ch in s) > len(s) * 0.7 and re.search(r"[A-Za-z]{4}", s):
                        hit("plain", s, f, pos, how)
        done += f.stat().st_size
    for e in res.events:
        n = e.pop("times", 1)
        if n > 1:
            e["side"] = f"{n:,}×"
    over = {k: n for k, n in left.items() if n > per_kind}
    for k, n in over.items():
        label = res.kinds[res._kind[k]]["label"]
        res.warn(f"{label}: showing the first {per_kind:,} of {n:,}.")
    if not res.events:
        raise Problem("Nothing readable in there. The file may be compressed or encrypted.")
    flags = [e for e in res.events if res.kinds[e["k"]]["key"] == "flag"]
    if flags and len(flags) < 200:
        res.note("Possible CTF flags", "Text in the form name{…}. Programs contain harmless text like this too.", flags)
    for p in map(Path, paths):
        res.file(p)
    res.fact("Searched", count(len(files), "file"))
    return res
