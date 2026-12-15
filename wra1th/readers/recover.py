"""Writes recovered files to a new folder in Downloads. Nothing is ever written back to the evidence."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .common import Problem


class Recovery:
    """What a tool can write back out: a list of items and a function that returns one item's bytes in blocks."""

    def __init__(self, items, read, what="files"):
        self.items, self.read, self.what = items, read, what  # item: name, path, size, state, good

    def write(self, items, folder, progress=None):
        done, failed = [], []
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        for i, it in enumerate(items):
            if progress:
                progress(i / max(1, len(items)), f"Saving {it['name']}…")
            safe = re.sub(r"[\x00-\x1f/\\:<>|?*‪-‮⁦-⁩]+", "_", it["name"]).replace('"', "_").strip(". ")[:120] or "file"
            safe = "_" + safe if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", safe) else safe
            path, n = folder / safe, 2
            while path.exists():
                path = folder / f"{Path(safe).stem} {n}{Path(safe).suffix}"
                n += 1
            try:
                total = 0
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)  # never executable
                with os.fdopen(fd, "wb") as f:
                    for block in self.read(it):
                        f.write(block)
                        total += len(block)
                if not total and it.get("size"):
                    path.unlink()
                    failed.append(it["name"])
                else:
                    done.append(path)
            except (OSError, Problem):
                failed.append(it["name"])
                if path.exists():
                    path.unlink()
        return done, failed


def new_folder(title):
    base = Path.home() / "Downloads"
    n, path = 2, base / f"Recovered {title}"
    while path.exists():
        path = base / f"Recovered {title} {n}"
        n += 1
    return path
