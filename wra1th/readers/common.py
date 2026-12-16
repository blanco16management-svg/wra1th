"""Shared pieces: the result format every tool fills in, time conversion, fingerprints, and finding evidence files."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import tempfile
from collections import deque, namedtuple
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache
from itertools import islice
from pathlib import Path

import fast
from system import WINDOWS, denied

MAX_HASH = 4 * 1000 ** 3  # don't fingerprint files above 4 GB, it takes minutes


class Problem(Exception):
    """Something went wrong in a way worth telling the user about, in plain words."""


# ═══════════════════════════════════════ time ═══════════════════════════════════════
# Every time in a result is microseconds since 1970 in UTC, or None when the record has no usable time.

EPOCH_1601 = 11644473600 * 10 ** 6
EPOCH_2001 = 978307200 * 10 ** 6
T_MIN = -EPOCH_1601 + 86400 * 10 ** 6 * 366
T_MAX = 4102444800 * 10 ** 6  # 2100


def _ok(us):
    return us if us is not None and 0 < us < T_MAX else None


def filetime(v):
    """Windows FILETIME: 100-nanosecond steps since 1601."""
    return _ok(v // 10 - EPOCH_1601) if v else None


def webkit(v):
    """Chrome: microseconds since 1601."""
    return _ok(int(v) - EPOCH_1601) if v else None


def unix(v):
    return _ok(int(v * 10 ** 6)) if v else None


def mac_absolute(v):
    """Safari: seconds since 2001."""
    return _ok(int(v * 10 ** 6) + EPOCH_2001) if v else None


def iso(us, seconds=True):
    """UTC text for a fields table."""
    if us is None:
        return ""
    from datetime import datetime, timedelta
    d = datetime(1970, 1, 1) + timedelta(microseconds=us)
    return d.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d") + (" UTC" if seconds else "")


def local_naive(year, month, day, hour=0, minute=0, second=0):
    """A clock reading without a time zone, read as this Mac's time zone."""
    from datetime import datetime
    try:
        return _ok(int(datetime(year, month, day, hour, minute, min(second, 59)).timestamp() * 10 ** 6))
    except (ValueError, OverflowError, OSError):
        return None


def stamp(us):
    """2026-12-15T20:00:00.123456Z, for a file that computers read too."""
    from datetime import datetime, timedelta
    try:
        return None if us is None else (datetime(1970, 1, 1) + timedelta(microseconds=us)).isoformat() + "Z"
    except OverflowError:
        return None


ISO = re.compile(r"\s*(\d{4})([-/]?)(\d\d?)\2(\d\d?)(?:(?:\s*T\s*|\s+)(\d\d?):?(\d\d)(?::?(\d\d)(?:[.,](\d+))?)?\s*(Z|UTC|GMT|[+-]\d\d(?::?\d\d)?)?)?\s*(?:\[[\w/+-]+\])?\s*$", re.I)


def moment(year, month, day, hour=0, minute=0, second=0, us=0, zone=None, utc=False):
    """Microseconds since 1970 for a date as people write it. zone: Z or +01:00. Without one it's this computer's time, unless utc."""
    from datetime import datetime, timedelta
    if not zone and not utc:
        t = local_naive(year, month, day, hour, minute, second)
        return None if t is None else t + us
    try:
        t = (datetime(year, month, day, hour, minute, min(second, 59)) - datetime(1970, 1, 1)) // timedelta(microseconds=1) + us
    except (ValueError, OverflowError):
        return None
    m = re.match(r"([+-])(\d\d):?(\d\d)?", zone or "")
    return t - (int(m[2]) * 60 + int(m[3] or 0)) * 60 * 10 ** 6 * (-1 if m[1] == "-" else 1) if m else t


def from_iso(text, utc=False):
    """2026-12-15T20:00:00.123Z, 2026-12-15 20:00 and their relatives. None when it's something else."""
    m = ISO.match(text) if len(text) < 80 else None
    if not m or not m[2] and (len(m[3]) < 2 or len(m[4]) < 2 or not m[5]):  # 20261215T200000 is a time, 20261215 only a number
        return None
    return moment(int(m[1]), int(m[3]), int(m[4]), int(m[5] or 0), int(m[6] or 0), int(m[7] or 0), int((m[8] or "")[:6].ljust(6, "0")), m[9], utc)


def span(us):
    """How long something lasted, in words."""
    if not us or us < 0:
        return ""
    s = us / 10 ** 6
    if s < 1:
        return "under 1 s"
    if s < 60:
        return f"{int(s)} s"
    if s < 3600:
        return f"{int(s // 60)} min {int(s % 60)} s" if s < 600 else f"{int(s // 60)} min"
    if s < 86400:
        return f"{int(s // 3600)} h {int(s % 3600 // 60)} min"
    return f"{int(s // 86400)} d {int(s % 86400 // 3600)} h"


def size(n):
    if n is None or n < 0:
        return ""
    n = float(n)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("bytes", "KB") or n >= 100 else f"{n:.1f} {unit}"
        n /= 1000


def exact(n):
    """1.2 MB (1,234,567 bytes), or just the bytes when that's all there is."""
    return size(n) if n < 1024 else f"{size(n)} ({n:,} bytes)"


def count(n, word, many=None):
    return f"{n:,} {word if n == 1 else many or word + 's'}"


# ═══════════════════════════════════════ results ═══════════════════════════════════════

class Result:
    """What a tool found. The page (page.html) knows how to draw any of these.

    kinds    what sort of thing each event is (visit, download, program start…)
    events   the things that happened, with a time when there is one
    notes    things worth a closer look, each pointing at its events
    facts    short label/value lines about the evidence
    """

    def __init__(self, tool, title, unit="events", group="Group", explain=None, undated="No time recorded",
                 undated_why=""):
        self.tool, self.title, self.unit, self.group = tool, title, unit, group
        self.explain = explain or {}
        self.undated, self.undated_why = undated, undated_why
        self.kinds, self._kind = [], {}
        self.sources, self._source = [], {}
        self.events, self.notes, self.facts, self.evidence, self.warnings = [], [], [], [], []
        self.recover = None  # set by tools that can write files back out

    def kind(self, key, label, icon, color="", dim=False):
        if key not in self._kind:
            self._kind[key] = len(self.kinds)
            self.kinds.append({"key": key, "label": label, "icon": icon, "color": color, "dim": dim})

    def source(self, name):
        if name not in self._source:
            self._source[name] = len(self.sources)
            self.sources.append(name)
        return self._source[name]

    def add(self, t, kind, title, sub="", group="", side="", fields=(), raw=(), url="", key=None, parent=None,
            source=None, thumb=None, body=None):
        ev = {"t": t, "k": self._kind[kind], "title": clean(title), "sub": clean(sub), "group": clean(group),
              "side": clean(side), "fields": [(a, clean(v)) for a, v in fields if v not in (None, "", b"")],
              "raw": [(a, clean(v)) for a, v in raw if v not in (None, "", b"")], "url": clean(url), "key": key,
              "parent": parent, "src": self.source(source) if source else None, "thumb": thumb,
              "body": clean(body, 20000) if body else None, "n": len(self.events)}
        self.events.append(ev)
        return ev

    def note(self, title, text, events=(), level="look"):
        events = list(events)
        self.notes.append({"title": title, "text": text, "events": events, "level": level})

    def fact(self, label, value):
        if value not in (None, ""):
            self.facts.append((label, clean(value)))

    def warn(self, text):
        if text not in self.warnings:
            self.warnings.append(text)

    def file(self, path, digest=None, label=None):
        """Log an evidence file with its fingerprint."""
        path = Path(path)
        try:
            st = path.stat()
        except OSError:
            return
        if path.is_dir():
            self.evidence.append({"name": label or path.name, "path": str(path), "size": "folder", "sha256": "", "modified": None})
            return
        if digest is None:
            digest = sha256(path) if st.st_size <= MAX_HASH else ""
        self.evidence.append({"name": label or path.name, "path": str(path), "size": size(st.st_size), "sha256": digest,
                              "modified": int(st.st_mtime * 10 ** 6)})

    def export(self):
        """Compact form for the page: times in order, strings shared."""
        order = sorted(self.events, key=lambda e: (e["t"] is None, e["t"] or 0, e["n"]))
        index = {id(e): i for i, e in enumerate(order)}
        by_key = {e["key"]: i for i, e in enumerate(order) if e["key"] is not None}
        labels, label_ix = [], {}

        def flat(pairs):
            out = []
            for a, v in pairs:
                if a not in label_ix:
                    label_ix[a] = len(labels)
                    labels.append(a)
                out += [label_ix[a], v]
            return out

        rows = []
        for e in order:
            row = [e["t"], e["k"], e["title"], e["sub"], e["group"], e["side"], e["url"], flat(e["fields"]), flat(e["raw"]),
                   by_key.get(e["parent"]) if e["parent"] is not None else None, e["src"], e["thumb"], e["body"]]
            while row and row[-1] in (None, "", []):
                row.pop()
            rows.append(row)
        notes = []
        for n in self.notes:
            ids = sorted({index[id(e)] for e in n["events"] if id(e) in index})
            notes.append({"title": n["title"], "text": n["text"], "events": ids, "level": n["level"]})
        return {"tool": self.tool, "title": self.title, "unit": self.unit, "groupLabel": self.group, "explain": self.explain,
                "undated": self.undated, "undatedWhy": self.undated_why, "kinds": self.kinds, "sources": self.sources,
                "labels": labels, "events": rows, "notes": notes, "facts": self.facts, "evidence": self.evidence,
                "urlLabel": getattr(self, "url_label", ""), "warnings": self.warnings}


CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f‎‏‪-‮⁦-⁩]")


def clean(v, limit=4000):
    """Evidence text is untrusted: drop control characters and right-to-left tricks (evil‮gpj.exe), keep it bounded."""
    if v is None:
        return ""
    if isinstance(v, bytes):
        v = v.hex(" ")
    if not isinstance(v, str):
        return str(v)
    v = CONTROL.sub("", v).encode("utf-8", "replace").decode("utf-8")
    return v if len(v) <= limit else v[:limit] + f"… ({len(v):,} characters in all)"


# ═══════════════════════════════════════ reading files ═══════════════════════════════════════

def sha256(path):
    """Fingerprint of a file. Remembered, because several tools look at the same evidence."""
    st = os.stat(path)
    return _sha256(str(path), st.st_size, st.st_mtime_ns)


@lru_cache(maxsize=4096)
def _sha256(path, *_):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def head(path, n=64):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def read_all(path, limit=1 << 30):
    p = Path(path)
    try:
        if p.stat().st_size > limit:
            raise Problem(f"{p.name} is bigger than {size(limit)}, too big for this tool.")
        return p.read_bytes()
    except PermissionError:
        raise Problem(denied(p.name))
    except OSError as e:
        raise Problem(f"Couldn't read {p.name}: {e.strerror or e}")


SQLITE_MAGIC = b"SQLite format 3\x00"


@contextmanager
def sqlite_copy(path):
    """Open a database through a temporary copy, so the original is never locked, changed or cleaned up."""
    path = Path(path)
    with tempfile.TemporaryDirectory(prefix="wra1th-") as tmp:
        dest = Path(tmp) / "db"
        try:
            shutil.copyfile(path, dest)
            for side in ("-wal", "-journal"):  # recent changes a browser hadn't merged yet
                extra = path.with_name(path.name + side)
                if extra.exists():
                    shutil.copyfile(extra, str(dest) + side)
        except PermissionError:
            raise Problem(denied(path.name))
        except OSError as e:
            raise Problem(f"Couldn't copy {path.name}: {e.strerror or e}")
        con = sqlite3.connect(str(dest))
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        try:
            con.execute("PRAGMA trusted_schema=OFF")
            con.execute("SELECT count(*) FROM sqlite_master").fetchone()
            yield con
        except sqlite3.DatabaseError as e:
            raise Problem(f"{path.name} is damaged or isn't a complete database ({e}).")
        finally:
            con.close()


def tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def rows(con, table, cols, tail=""):
    """SELECT that survives old and new versions of a schema: columns that don't exist come back as None."""
    have = {r[1] for r in con.execute(f'PRAGMA table_info("{table}")')}
    if not have:
        return []
    Row = namedtuple("Row", cols)
    sel = ", ".join(f'"{c}"' if c in have else f"NULL AS \"{c}\"" for c in cols)
    return [Row(*r) for r in con.execute(f'SELECT {sel} FROM "{table}" {tail}')]


def db_tables(path):
    """Which tables a loose SQLite file has (empty set when it isn't one)."""
    if head(path, 16) != SQLITE_MAGIC:
        return set()
    from urllib.parse import quote
    try:
        con = sqlite3.connect(f"file:{'/' if WINDOWS else ''}{quote(str(path).replace(os.sep, '/'))}?mode=ro&immutable=1", uri=True)
        try:
            return tables(con)
        finally:
            con.close()
    except sqlite3.Error:
        return set()


# ═══════════════════════════════════════ finding evidence ═══════════════════════════════════════

SKIP_DIRS = {"node_modules", ".git", ".Trash", "Library", "Caches", ".venv", "venv", "__pycache__", "winsxs", "WinSxS",
             "assembly", "servicing", "DriverStore"}


def child(folder, *names):
    """Find folder/a/b/c ignoring upper and lower case, like Windows does."""
    cur = Path(folder)
    for name in names:
        nxt = cur / name
        if not nxt.exists():
            try:
                nxt = next((x for x in cur.iterdir() if x.name.lower() == name.lower()), None)
            except OSError:
                nxt = None
            if nxt is None:
                return None
        cur = nxt
    return cur


def windows_root(path):
    """The folder that holds Windows and Users, if `path` is a Windows drive or a copy of one."""
    p = Path(path)
    if p.is_dir():
        for cand in (p, p / "C", p / "c"):
            if cand.is_dir() and child(cand, "Windows", "System32", "config"):
                return cand
    return None


def user_folders(root):
    users = child(root, "Users") or child(root, "Documents and Settings")
    if not users:
        return []
    skip = {"public", "default", "default user", "all users", "desktop.ini"}
    try:
        return sorted(x for x in users.iterdir() if x.is_dir() and not x.is_symlink() and x.name.lower() not in skip)
    except OSError:
        return []


def files_in(folder):
    try:
        with os.scandir(folder or ()) as entries:
            return sorted(Path(x.path) for x in entries if x.is_file())
    except (OSError, TypeError):
        return []


def elsewhere(entry):
    """A folder that only points at another folder. Windows has many of them, some in circles."""
    return WINDOWS and entry.stat(follow_symlinks=False).st_reparse_tag in (0xA0000003, 0xA000000C)


def in_the_cloud(entry):
    """OneDrive files that aren't on the PC: reading one would download it."""
    return WINDOWS and bool(entry.stat(follow_symlinks=False).st_file_attributes & 0x441000)


def walk(root, limit=60000, depth=8):
    """Every file under a folder, bounded, without following links. Asks Windows once per folder and never once per file: that's what makes it quick."""
    quick = fast.walk(root, SKIP_DIRS, limit, depth)
    if quick is not None:
        yield from map(Path, quick)
        return
    todo, n = [(str(root), 0)], 0
    while todo:
        folder, deep = todo.pop()
        dirs, files = [], []
        try:
            with os.scandir(folder) as entries:
                for e in entries:
                    try:
                        if not e.is_dir():
                            files.append((e.name, in_the_cloud(e)))
                        elif deep < depth and e.name not in SKIP_DIRS and not e.name.endswith(".app") and not e.is_symlink() and not elsewhere(e):
                            dirs.append(e.name)
                    except OSError:
                        continue
        except OSError:
            continue
        at = Path(folder)
        for name, away in sorted(files):
            n += 1
            if n > limit:
                return
            if not away:
                yield at / name
        todo += [(os.path.join(folder, x), deep + 1) for x in sorted(dirs, reverse=True)]


def ahead(fn, items, n=8):
    """fn for every item, several at the same time, with the answers in order. For work that mostly waits for the disk or the antivirus."""
    items = iter(items)
    with ThreadPoolExecutor(n) as pool:
        waiting = deque(pool.submit(fn, x) for x in islice(items, n * 2))
        try:
            while waiting:
                first = waiting.popleft()
                yield first.result()
                waiting.extend(pool.submit(fn, x) for x in islice(items, 1))
        finally:
            for x in waiting:
                x.cancel()


def owner(path):
    """Which Windows account a file belongs to, from its folder."""
    parts = Path(path).parts
    low = [x.lower() for x in parts]
    for marker in ("users", "documents and settings"):
        if marker in low[:-1]:
            i = len(low) - 1 - low[::-1].index(marker)
            if i + 2 < len(parts):
                return parts[i + 1]
    return ""


def win_name(path):
    """The last part of a Windows or Unix path."""
    return re.split(r"[\\/]", (path or "").rstrip("\\/"))[-1]
