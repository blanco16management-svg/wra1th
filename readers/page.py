"""Turns a tool's result into one self-contained page. It has no outside links, loads nothing and works offline."""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

from tui import STATE_DIR

OUT = STATE_DIR / "pages"
TEMPLATE = Path(__file__).with_name("page.html")


def build(result):
    data = result.export() if hasattr(result, "export") else result
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # Evidence decides what's in here, so make sure none of it can close the script tag.
    text = text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    name = data["evidence"][0]["name"] if data["evidence"] else ""
    page = TEMPLATE.read_text(encoding="utf-8")
    before, after = page.split("__DATA__")
    return before.replace("__TITLE__", html.escape(f"{data['title']}: {name}" if name else data["title"])) + text + after


def save(result, stem):
    """Write the page where only you can read it, and return its path."""
    OUT.mkdir(parents=True, exist_ok=True)
    os.chmod(OUT, 0o700)
    safe = re.sub(r"[^\w .-]+", "-", stem).strip(" .-")[:80] or "page"
    path = OUT / f"{result.title} - {safe}.html"
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(build(result))
    os.replace(tmp, path)
    return path


def saved():
    try:
        return sorted(OUT.glob("*.html"), key=lambda p: -p.stat().st_mtime)
    except OSError:
        return []
