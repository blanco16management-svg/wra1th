"""Turns a tool's result into one self-contained page. It has no outside links, loads nothing and works offline."""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

from tui import STATE_DIR
from . import pack

OUT = STATE_DIR / "pages"
TEMPLATE = Path(__file__).with_name("page.html")


def build(result, about=None):
    """about: {name, kind, note, made} of the scan."""
    data = pack.ready(result) if isinstance(result, dict) else pack.of(result)
    data = {**data, "about": about or getattr(result, "about", None) or {}, "prompts": pack.prompts(), "sizes": {k: {"name": a, "limit": n} for k, (a, n) in pack.SIZES.items()},
            "pack": {"columns": pack.COLUMNS, "skip": pack.SKIP, "dull": pack.DULL, "cuts": pack.CUTS}}
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # Evidence decides what's in here, so make sure none of it can close the script tag.
    text = text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    name = data["about"].get("name") or next((f[1] for f in data["facts"] if f[0] == "Computer name"), "") or (data["evidence"][0]["name"] if data["evidence"] else "")
    title = " - ".join(x for x in (name, "" if data["tool"] == "scan" else data["title"], "WRA1TH") if x)
    page = TEMPLATE.read_text(encoding="utf-8")
    before, after = page.split("__DATA__")
    return before.replace("__TITLE__", html.escape(title)) + text + after


def save(result, stem, about=None):
    """Write the page where only you can read it, and return its path."""
    OUT.mkdir(parents=True, exist_ok=True)
    os.chmod(OUT, 0o700)
    safe = re.sub(r"[^\w .-]+", "-", stem).strip(" .-")[:80] or "page"
    path = OUT / f"{result.title} - {safe}.html"
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(build(result, about))
    os.replace(tmp, path)
    return path


def saved():
    try:
        return sorted(OUT.glob("*.html"), key=lambda p: -p.stat().st_mtime)
    except OSError:
        return []
