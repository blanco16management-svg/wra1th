"""Deleted database records: digs rows out of the unused space in SQLite files (browsers, phones and most apps)."""
from __future__ import annotations

import re
import sqlite3
import struct
from collections import Counter
from pathlib import Path

import fast
from .common import Problem, Result, head, mac_absolute, read_all, SQLITE_MAGIC, sqlite_copy, unix, walk, webkit

EXPLAIN = {
    "what": "Rows that were deleted from a database but whose bytes are still in the file, and earlier versions of rows that were changed later.",
    "where": "Browsers, phones and most apps keep their data in SQLite files. Deleting a row only marks its space as free. The old bytes stay until something "
             "new is written there. The -wal file next to a database can hold older copies too.",
    "careful": "Recovered rows can be damaged or mixed up, so check them against something else. Chrome, Firefox and iPhones wipe most deleted rows on purpose, "
               "so finding nothing says nothing about whether something was deleted.",
}
TIMEY = re.compile(r"(?i)time|date|created|modified|visited|added|accessed|sent|received|last_|when|stamp")
MAX_SCAN = 96 << 20
PLACES = ("Unused page", "Free space in the table", "Older copy in the -wal file")
SEARCHING = "Searching unused space…"


def varint(d, p):
    v = 0
    for i in range(9):
        if p + i >= len(d):
            return None, p
        x = d[p + i]
        if i == 8:
            return (v << 8) | x, p + 9
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            return v, p + i + 1


WIDTHS = (0, 1, 2, 3, 4, 6, 8, 8, 0, 0, -1, -1) + tuple((k - 12) // 2 for k in range(12, 128))


def width(kind):
    return WIDTHS[kind] if kind < 128 else (kind - 12) // 2


class Table:
    def __init__(self, con, name, root):
        self.name, self.root = name, root
        self.cols = [(r[1], (r[2] or "").upper(), r[3], r[5]) for r in con.execute(f'PRAGMA table_xinfo("{name}")') if r[6] != 2]
        pks = [i for i, c in enumerate(self.cols) if c[3]]
        self.alias = pks[0] if len(pks) == 1 and self.cols[pks[0]][1] == "INTEGER" else None
        self.n = len(self.cols)
        self.kinds = [self.affinity(c[1]) for c in self.cols]

    @staticmethod
    def affinity(t):
        return "int" if "INT" in t else "text" if re.search("CHAR|CLOB|TEXT", t) else "any" if not t or "BLOB" in t else "real" if re.search("REAL|FLOA|DOUB", t) else "num"

    def score(self, types):
        """How well a row's value types fit this table. None means it can't be from here."""
        if not (self.n - 6 <= len(types) <= self.n) or len(types) < min(self.n, 2):
            return None
        s = 0
        for i, k in enumerate(types):
            want, notnull = self.kinds[i], self.cols[i][2]
            if k == 0:
                if notnull and i != self.alias:
                    return None
                s += 2 if i == self.alias else 0
            elif i == self.alias:
                return None
            elif k in (8, 9) or k < 7:
                if want == "text":
                    return None
                s += 2 if want in ("int", "num") else 1 if want == "real" else 0
            elif k == 7:
                if want in ("int", "text"):
                    return None
                s += 2 if want == "real" else 0
            elif k % 2:
                if want in ("int", "real"):
                    return None
                s += 2 if want == "text" else 0
            else:
                if want in ("int", "real", "text"):
                    return None
                s += 2
        return s - 2 * (self.n - len(types))


class Digger:
    def __init__(self, path, con):
        d = self.d = read_all(path, 2 << 30)
        self.size = struct.unpack_from(">H", d, 16)[0]
        self.size = 65536 if self.size == 1 else self.size
        self.usable = self.size - d[20]
        self.enc = {2: "utf-16-le", 3: "utf-16-be"}.get(struct.unpack_from(">I", d, 56)[0], "utf-8")
        self.tables = [Table(con, n, r) for n, r, sql in con.execute("SELECT name, rootpage, sql FROM sqlite_master WHERE type='table' AND rootpage>0")
                       if not re.search(r"(?i)without\s+rowid", sql or "")]
        self.tables = [t for t in self.tables if t.n]
        self.owner, self.found, self.scanned, self.seen = {}, [], 0, set()
        self.wiped = self.free = 0

    def page(self, n):
        return self.d[(n - 1) * self.size:n * self.size]

    def claim(self, root, table):
        todo = [root]
        while todo:
            n = todo.pop()
            if n in self.owner or not 0 < n <= len(self.d) // self.size:
                continue
            self.owner[n] = table
            p, h = self.page(n), 100 if n == 1 else 0
            if len(p) > h + 12 and p[h] == 5:
                cells = struct.unpack_from(">H", p, h + 3)[0]
                todo.append(struct.unpack_from(">I", p, h + 8)[0])
                for i in range(min(cells, (len(p) - h - 12) // 2)):
                    c = struct.unpack_from(">H", p, h + 12 + 2 * i)[0]
                    if c + 4 <= len(p):
                        todo.append(struct.unpack_from(">I", p, c)[0])

    def freelist(self):
        trunk, seen = struct.unpack_from(">I", self.d, 32)[0], set()
        while trunk and trunk not in seen and trunk <= len(self.d) // self.size:
            seen.add(trunk)
            yield trunk, True
            p = self.page(trunk)
            nxt, n = struct.unpack_from(">II", p)
            for (x,) in struct.iter_unpack(">I", p[8:8 + 4 * min(n, self.size // 4 - 2)]):
                if x not in seen and 0 < x <= len(self.d) // self.size:
                    seen.add(x)
                    yield x, False
            trunk = nxt

    # ── reading one row ──
    def value(self, kind, raw):
        if kind == 0:
            return None
        if kind in (8, 9):
            return kind - 8
        if kind < 7:
            return int.from_bytes(raw, "big", signed=True)
        if kind == 7:
            return struct.unpack(">d", raw)[0] if len(raw) == 8 else None
        return raw.decode(self.enc) if kind % 2 else raw

    def types(self, d, p, end):
        out = []
        while p < end:
            k = d[p] if p < len(d) else None
            if k is not None and k < 128:  # nearly always one byte
                p += 1
                if k == 10 or k == 11:
                    return None
            else:
                k, p = varint(d, p)
                if k in (None, 10, 11) or width(k) > 1 << 24:
                    return None
            out.append(k)
        return out if p == end else None

    def values(self, d, p, types, limit):
        out, cut = [], False
        for k in types:
            n = width(k)
            raw = d[p:min(p + n, limit)]
            if len(raw) < n:
                cut = True
                if k < 12 or not raw:
                    out.append(None)
                    continue
                raw = raw[:len(raw) // 2 * 2] if self.enc != "utf-8" else raw
                out.append(raw.decode(self.enc, "ignore") if k % 2 else raw)
                p = limit
                continue
            try:
                v = self.value(k, raw)
            except UnicodeDecodeError:
                return None, False
            if isinstance(v, str) and sum(ch < " " and ch not in "\r\n\t" for ch in v) > len(v) // 20:
                return None, False
            out.append(v)
            p += n
        return out, cut

    def local(self, total):
        """How much of a long row is kept in this page; the rest is in overflow pages."""
        most = self.usable - 35
        if total <= most:
            return total
        least = (self.usable - 12) * 32 // 255 - 23
        k = least + (total - least) % (self.usable - 4)
        return k if k <= most else least

    def carve(self, d, lo, hi, owner, where, base):
        """Try to read a complete row at every position."""
        self.scanned += hi - lo
        p = lo
        while p < hi - 4:
            if d[p] < 4:
                p += 1
                continue
            total, q = varint(d, p)
            rowid, r = varint(d, q) if total is not None else (None, 0)
            if rowid is None or r >= hi or total > 1 << 26:
                p += 1
                continue
            hlen, s = varint(d, r)
            if hlen is None or not 3 <= hlen <= 2000 or hlen > total or r + hlen > hi:
                p += 1
                continue
            types = self.types(d, s, r + hlen)
            if not types or hlen + sum(map(width, types)) != total or not any(types):
                p += 1
                continue
            end = min(r + self.local(total), hi)
            vals, cut = self.values(d, r + hlen, types, end)
            if vals is None or not self.put(owner, types, vals, rowid, where, base + p, cut):
                p += 1
                continue
            p = max(end, p + 1)

    def headless(self, d, at, n, owner, where, base):
        """The first four bytes of a freed row get overwritten. Rebuild them from what the table looks like."""
        best = None
        for t in [owner] if owner else self.tables:
            for before in (2, 3, 4, 5, 6):  # bytes for the row's length and number
                h = at + before
                if before >= 4:
                    hlen, p = varint(d, h)
                    types = self.types(d, p, h + hlen) if hlen and 2 <= hlen <= 2000 and h + hlen <= at + n else None
                    lost = 0
                else:
                    lost, hlen, types, p = 4 - before - 1, None, [], at + 4  # the header's length, and maybe the first type
                    for _ in range(t.n - lost):
                        k, p = varint(d, p)
                        if k is None or width(k) < 0 or p > at + n:
                            types = None
                            break
                        types.append(k)
                    if types is not None:
                        if lost and t.alias != 0:
                            continue
                        types = [0] * lost + types
                        hlen = p - h
                if not types or not any(types):
                    continue
                total = hlen + sum(map(width, types))
                if before + total > n or (before in (2, 3) and total > 127 and before == 2):
                    continue
                s = t.score(types)
                if s is None or s < t.n * 0.6:
                    continue
                vals, cut = self.values(d, h + hlen, types, at + n)
                if vals is None or not any(isinstance(v, str) and len(v) > 2 or isinstance(v, int) and abs(v) > 255 for v in vals):
                    continue
                s += 3 * (before + total == n)
                if best is None or s > best[0]:
                    best = (s, t, types, vals, cut, before + total)
        if best:
            _, t, types, vals, cut, used = best
            self.put(t, types, vals, None, where, base + at, cut)
            return used
        return 0

    def put(self, owner, types, vals, rowid, where, at, cut):
        if owner is not None:
            table = owner if owner.score(types) is not None else None
            if table is None:
                return False
        else:
            ranked = sorted(((s, -i) for i, t in enumerate(self.tables) for s in [t.score(types)] if s is not None and s >= len(types) * 0.6), reverse=True)
            table = self.tables[-ranked[0][1]] if ranked else None
            if table is None and (len(types) < 3 or not any(isinstance(v, str) and len(v) >= 4 for v in vals)):
                return False
        if table and table.alias is not None and rowid is not None and table.alias < len(vals):
            vals[table.alias] = rowid
        key = (table.name if table else "", rowid, repr(vals))
        if key not in self.seen:
            self.seen.add(key)
            self.found.append((table, rowid, vals, where, at, cut))
        return True

    def leaf(self, d, n, owner, where, base, live=True):
        h = 100 if n == 1 else 0
        if len(d) < h + 8 or d[h] != 13:
            return
        block, cells, start = struct.unpack_from(">HHH", d, h + 1)
        start = start or 65536
        gap = h + 8 + 2 * cells
        if not live:
            for i in range(min(cells, (len(d) - h - 8) // 2)):
                c = struct.unpack_from(">H", d, h + 8 + 2 * i)[0]
                if c < self.usable:
                    self.one(d, c, owner, where, base)
        if gap < start <= self.usable and d[gap:start].strip(b"\0"):
            self.carve(d, gap, start, owner, where, base)
        hops = 0
        while block and block + 4 <= self.usable and hops < 2000:
            nxt, n_ = struct.unpack_from(">HH", d, block)
            if n_ < 4 or block + n_ > self.usable:
                break
            if d[block + 4:block + n_].strip(b"\0"):
                at, end = block, block + n_
                while at < end - 6:
                    used = self.headless(d, at, end - at, owner, where, base)
                    if not used:
                        break
                    at += used
                self.carve(d, at + (4 if at == block else 0), end, owner, where, base)
            else:
                self.wiped += n_
            self.free += n_
            hops += 1
            if nxt and nxt <= block:
                break
            block = nxt

    def one(self, d, c, owner, where, base):
        total, q = varint(d, c)
        rowid, r = varint(d, q) if total is not None else (None, 0)
        hlen, s = varint(d, r) if rowid is not None else (None, 0)
        if hlen is None or hlen > total or r + hlen > self.usable:
            return
        types = self.types(d, s, r + hlen)
        if types and hlen + sum(map(width, types)) == total:
            vals, cut = self.values(d, r + hlen, types, min(r + self.local(total), self.usable))
            if vals is not None:
                self.put(owner, types, vals, rowid, where, base + c, cut)

    def quick(self, progress, wal):
        """The same as run() by way of Rust. False when that doesn't work."""
        spec = "\n".join(f"{t.root},{-1 if t.alias is None else t.alias}," + "".join(kind[0] + str(int(bool(c[2]))) for kind, c in zip(t.kinds, t.cols)) for t in self.tables)
        got = fast.rows(self.d, wal, spec, MAX_SCAN, (lambda x: progress(x, SEARCHING)) if progress else None)
        if got is None:
            return False
        self.scanned, self.free, self.wiped, rows = got
        self.found = [(None if t is None else self.tables[t], row, [bytes.fromhex(v[0]) if isinstance(v, list) else v for v in vals], PLACES[place], at, bool(cut)) for t, row, place, at, cut, vals in rows]
        return True

    def run(self, progress=None, wal=b""):
        if self.quick(progress, wal):
            return
        for t in self.tables:
            self.claim(t.root, t)
        for i, (n, trunk) in enumerate(self.freelist()):
            if self.scanned > MAX_SCAN:
                break
            p = self.page(n)
            self.free += len(p)
            if not p[8 if trunk else 0:].strip(b"\0"):
                self.wiped += len(p)
                continue
            lo = 8 + 4 * min(struct.unpack_from(">I", p, 4)[0], self.size // 4 - 2) if trunk else 0
            self.carve(p, min(lo, self.usable), self.usable, None, PLACES[0], (n - 1) * self.size)
        for i, (n, t) in enumerate(list(self.owner.items())):
            if progress and i % 200 == 0:
                progress(i / max(1, len(self.owner)), SEARCHING)
            if self.scanned > MAX_SCAN:
                break
            self.leaf(self.page(n), n, t, PLACES[1], (n - 1) * self.size)
        if len(wal) > 32 and wal[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
            p = 32
            while p + 24 + self.size <= len(wal) and self.scanned <= MAX_SCAN:
                n = struct.unpack_from(">I", wal, p)[0]
                self.leaf(wal[p + 24:p + 24 + self.size], n, self.owner.get(n), PLACES[2], p + 24, live=False)
                p += 24 + self.size


def same(a, b):
    if isinstance(a, float) or isinstance(b, float):
        try:
            return abs(float(a) - float(b)) < 1e-6
        except (TypeError, ValueError):
            return False
    return a == b


class Finder:
    """Looks up whether a row still exists. Without an index the database reads its whole table for every question, so after a few of them the temporary copy gets one."""

    def __init__(self, con):
        self.con, self.asked, self.made = con, Counter(), {}
        try:
            con.execute("PRAGMA synchronous=OFF")
        except sqlite3.Error:
            pass

    def by(self, table, pick):
        """Words for the query that make it use the index on the longest value, which tells rows apart best."""
        col = max(pick, key=lambda x: len(str(x[1])))[0]
        key = (table, col)
        self.asked[key] += 1
        if self.asked[key] < 20:
            return ""
        if key not in self.made:
            name = f"wra1th_{len(self.made)}"
            try:
                self.con.execute(f'CREATE INDEX "{name}" ON {table} ({col})')
                self.made[key] = f' INDEXED BY "{name}"'
            except sqlite3.Error:  # a damaged table, or one that isn't really a table
                self.made[key] = ""
        return self.made[key]


def state(find, t, rowid, vals):
    """'live' when the row is still in the table, 'changed' when a newer version is, otherwise 'deleted'."""
    con = find.con
    cols = [c[0] for c in t.cols[:len(vals)]]
    names = ", ".join('"' + c.replace('"', '""') + '"' for c in cols)
    table = '"' + t.name.replace('"', '""') + '"'
    try:
        if rowid is not None:
            row = con.execute(f"SELECT {names} FROM {table} WHERE rowid=?", (rowid,)).fetchone()
            if row is None:
                return "deleted"
            return "live" if all(same(a, b) for a, b in zip(row, vals)) else "changed"
        pick = [('"' + c.replace('"', '""') + '"', v) for i, (c, v) in enumerate(zip(cols, vals)) if v is not None and i != t.alias]
        sql = " AND ".join(c + "=?" for c, _ in pick)
        return "live" if con.execute(f"SELECT 1 FROM {table}{find.by(table, pick)} WHERE {sql} LIMIT 1", [v for _, v in pick]).fetchone() else "deleted"
    except Exception:
        return "deleted"


def guess_time(name, v):
    """Databases store time in many ways; the size of the number gives it away."""
    if not TIMEY.search(name) or isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    for lo, hi, fn in ((1.1e16, 1.5e16, webkit), (1e15, 2.2e15, lambda x: int(x)), (1e12, 2.2e12, lambda x: int(x * 1000)), (9.5e8, 2.2e9, unix), (3e17, 9.4e17, lambda x: mac_absolute(x / 1e9)), (3e8, 9.4e8, mac_absolute)):
        if lo <= v < hi:
            return fn(v)
    return None


def show(v):
    if isinstance(v, bytes):
        return f"{len(v):,} bytes: {v[:24].hex(' ')}{'…' if len(v) > 24 else ''}"
    return str(v)


def databases(paths):
    for p in map(Path, paths):
        for f in [p] if p.is_file() else walk(p, depth=12):
            if head(f, 16) == SQLITE_MAGIC:
                yield f


def run(paths, progress=None):
    files = list(databases(paths))[:200]
    if not files:
        raise Problem("No databases in there. I look for SQLite files, such as a browser's History or a phone app's .db file.")
    res = Result("records", "Deleted database records", unit="records", group="Tables", explain=EXPLAIN, undated="No time in the row", undated_why="These rows have no column that looks like a time.")
    res.kind("deleted", "Deleted row", "trash", "a")
    res.kind("changed", "Earlier version of a row", "back", "c")
    res.kind("unknown", "Row from an unknown table", "db", "b")
    free = wiped = 0
    for i, f in enumerate(files):
        if progress:
            progress(i / len(files), f"Digging through {f.name}…")
        try:
            wal = f.with_name(f.name + "-wal")
            with sqlite_copy(f) as con:
                g = Digger(f, con)
                g.run(progress if len(files) == 1 else None, read_all(wal, 256 << 20) if wal.exists() else b"")
                free, wiped = free + g.free, wiped + g.wiped
                if g.scanned > MAX_SCAN:
                    res.warn(f"{f.name} has so much unused space that only the first part was searched.")
                find = Finder(con)
                for t, rowid, vals, where, at, cut in g.found:
                    what = state(find, t, rowid, vals) if t else "unknown"
                    if what == "live":
                        continue
                    names = [c[0] for c in t.cols] if t else [f"Column {n + 1}" for n in range(len(vals))]
                    pairs = list(zip(names, vals))
                    when = next((x for x in (guess_time(n, v) for n, v in pairs) if x), None)
                    texts = sorted((v for v in vals if isinstance(v, str) and v.strip()), key=lambda v: (not re.match(r"https?://", v), len(v) < 4, vals.index(v)))
                    title = texts[0] if texts else ", ".join(show(v) for v in vals if v is not None)[:120]
                    web = next((v for v in texts if re.match(r"https?://\S+$", v)), "")
                    res.add(when, what, title[:300], texts[1][:200] if len(texts) > 1 else "", (t.name if t else "Unknown table") + (f" ({f.name})" if len(files) > 1 else ""), f"row {rowid}" if rowid is not None else "", url=web, source=where,
                            fields=[(n, show(v)) for n, v in pairs if v is not None], raw=[("Database", str(f)), ("Table", t.name if t else "not known"), ("Position in the file", f"{at:,}"), ("Complete", "No, the end is missing" if cut else "Yes")])
        except (Problem, struct.error, IndexError) as e:
            if len(files) == 1 and isinstance(e, Problem):
                raise
            res.warn(str(e) if isinstance(e, Problem) else f"{f.name} is damaged.")
    res.fact("Databases", f"{len(files):,}")
    res.fact("Unused space", f"{free / 1024:,.0f} KB" + (f", {wiped * 100 // free}% of it wiped with zeros" if free and wiped else ""))
    if not res.events:
        raise Problem("No deleted rows could be recovered. " + ("The unused space was wiped, which browsers and phones often do on purpose." if wiped else "There's hardly any unused space in " + ("that file." if len(files) == 1 else "those files.")))
    for f in files[:60]:
        res.file(f)
    return res
