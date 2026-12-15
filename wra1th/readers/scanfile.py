"""The .wra1th file: everything a scan found, in one file. Make it on one computer, read it on another.

It's a ZIP with scan.json (what was scanned) and one results/….json per tool. Files can come from anybody,
so nothing in them is trusted: the contents are checked and cleaned before they reach the screen or a page."""
from __future__ import annotations

import json
import os
import re
import time
import zipfile
import zlib
from pathlib import Path

from .common import CONTROL, Problem

FORMATS, VERSION, EXT = ("wra1th-scan", "wraith-scan", "forensic-scan"), 1, ".wra1th"  # scans made under the old names still open
ENDINGS = (EXT, ".wraith", ".forensic")
LIMIT = 600 << 20  # unpacked size of one result


class Saved:
    """A result read back from a file. It can do what the menu and the page need."""

    def __init__(self, data):
        self.data, self.recover, self.page = data, None, None
        self.tool, self.title, self.unit = data["tool"], data["title"], data["unit"]
        self.kinds, self.notes, self.warnings = data["kinds"], data["notes"], data["warnings"]
        self.facts = [tuple(f) for f in data["facts"]]
        self.events = [{"k": r[1]} for r in data["events"]]

    def export(self):
        return self.data


def save(path, results, about):
    """results: {tool: Result}. Written next to the target first, so a full disk never leaves half a file."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    meta = {"format": FORMATS[0], "version": VERSION, "made": int(time.time()), **about, "results": list(results)}
    try:
        fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "w+b") as f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("scan.json", json.dumps(meta, ensure_ascii=False, indent=1))
            for tool, r in results.items():
                z.writestr(f"results/{tool}.json", json.dumps(r.export(), ensure_ascii=False, separators=(",", ":")))
        os.replace(tmp, path)
    except OSError as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise Problem(f"Couldn't save {path.name}: {e.strerror or e}")
    return path


def is_scan(path):
    return str(path).lower().endswith(ENDINGS) and Path(path).is_file()


def read(path, tools):
    """(about, {tool: Saved})"""
    broken = Problem(f"{Path(path).name} isn't a WRA1TH scan, or it's damaged.")
    try:
        with zipfile.ZipFile(path) as z:
            def part(name, limit):
                if z.getinfo(name).file_size > limit:
                    raise broken
                with z.open(name) as f:
                    raw = f.read(limit + 1)
                if len(raw) > limit:
                    raise broken
                return json.loads(raw.decode("utf-8"))
            meta = tidy(part("scan.json", 1 << 20))
            if meta.get("format") not in FORMATS:
                raise broken
            if int(meta.get("version", 0)) > VERSION:
                raise Problem("This scan was made with a newer WRA1TH. Type: wra1th update")
            out = {t: Saved(check(part(f"results/{t}.json", LIMIT))) for t in meta.get("results", []) if t in tools}
    except Problem:
        raise
    except (OSError, zipfile.BadZipFile, zlib.error, KeyError, ValueError, TypeError, IndexError, AttributeError, RuntimeError, NotImplementedError, RecursionError):
        raise broken
    if not out:
        raise broken
    about = {k: str(meta.get(k) or "")[:200] for k in ("name", "kind", "note")}
    about["made"] = int(meta.get("made") or 0)
    return about, out


def tidy(v):
    """Drop control characters from every text, at any depth."""
    if isinstance(v, str):
        return CONTROL.sub("", v)
    if isinstance(v, list):
        return [tidy(x) for x in v]
    if isinstance(v, dict):
        return {CONTROL.sub("", str(a)): tidy(b) for a, b in v.items()}
    return v


def check(d):
    """The page trusts its data to have this shape, so make sure it does."""
    d = tidy(d)
    text = lambda v: v if isinstance(v, str) else "" if v is None else str(v)
    n_in = lambda v, n: v if type(v) is int and 0 <= v < n else None
    out = {k: text(d.get(k)) for k in ("tool", "title", "unit", "groupLabel", "undated", "undatedWhy", "urlLabel")}
    out["explain"] = {text(a): text(b) for a, b in dict(d.get("explain") or {}).items()}
    out["kinds"] = [{"key": text(k.get("key")), "label": text(k.get("label")), "icon": re.sub(r"\W", "", text(k.get("icon"))), "color": k.get("color") if k.get("color") in ("a", "b", "c") else "", "dim": bool(k.get("dim"))} for k in d["kinds"]]
    for k in ("sources", "labels", "warnings"):
        out[k] = [text(x) for x in d.get(k) or []]
    total, labels, rows = len(d["events"]), len(out["labels"]), []

    def pairs(v):
        v = list(v or [])
        return [x for i in range(0, len(v) - 1, 2) if n_in(v[i], labels) is not None for x in (v[i], text(v[i + 1]))]
    for r in d["events"]:
        r = list(r) + [None] * (13 - len(r))
        t = r[0] if type(r[0]) is int and abs(r[0]) < 1 << 53 else None
        if n_in(r[1], len(out["kinds"])) is None:
            raise ValueError("kind")
        thumb = r[11] if isinstance(r[11], str) and re.match(r"data:image/(jpeg|png|gif|webp);base64,[A-Za-z0-9+/=]*$", r[11]) else None
        rows.append([t, r[1], *map(text, r[2:7]), pairs(r[7]), pairs(r[8]), n_in(r[9], total), n_in(r[10], len(out["sources"])), thumb, text(r[12])])
    out["events"] = rows
    out["notes"] = [{"title": text(n.get("title")), "text": text(n.get("text")), "level": text(n.get("level")), "events": [i for i in n.get("events") or [] if n_in(i, total) is not None]} for n in d.get("notes") or []]
    out["facts"] = [[text(a), text(b)] for a, b in d.get("facts") or []]
    out["evidence"] = [{**{k: text(e.get(k)) for k in ("name", "path", "size", "sha256")}, "modified": e.get("modified") if type(e.get("modified")) is int else None} for e in d.get("evidence") or []]
    return out
