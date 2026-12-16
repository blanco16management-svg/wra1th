"""The Rust part and the Python it stands in for have to find exactly the same, in good files and in damaged ones.

  python fast.py [rounds] [seed]     and with --must it's an error when the Rust part can't be loaded"""
import collections
import os
import random
import sqlite3
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "wra1th"), str(HERE)]
os.environ["WRA1TH_HOME"] = tempfile.mkdtemp(prefix="wra1th-test-")
import fake_pc  # noqa: E402
import fast  # noqa: E402
import toolbox  # noqa: E402
from readers import case as C, common, deleted_records as D, evtx, filetypes, photos, prefetch  # noqa: E402
from readers.logins import MATTERS  # noqa: E402

if not fast.lib():
    print("the Rust part isn't loaded here:", fast.FILE.name, "there" if fast.FILE.exists() else "missing")
    sys.exit("--must" in sys.argv)
numbers = [int(x) for x in sys.argv[1:] if x.isdigit()]
rounds, rnd = numbers[0] if numbers else 120, random.Random(numbers[1] if len(numbers) > 1 else 1)
tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="wra1th-test-")))
pc = tmp / "pc åäö 日本"
fake_pc.make(str(pc), 0.1)


def python(fn):
    """The same without Rust."""
    was, fast.lib = fast.lib, lambda: None
    try:
        return fn()
    finally:
        fast.lib = was


def tried(fn):
    try:
        return fn()
    except Exception as e:
        return type(e).__name__


def hurt(b, times=None):
    b = bytearray(b)
    for _ in range(rnd.choice((0, 1, 3, 10, 60)) if times is None else times):
        p, what = rnd.randrange(len(b)), rnd.random()
        if what < .7:
            b[p] = rnd.choice((rnd.randrange(256), 0, 1, 0x0F, 0x0C, 0x21, 0xFF, 0x80))
        else:
            n, q = rnd.randrange(1, 200), rnd.randrange(len(b))
            b[p:p + n] = (b[q:q + n] if what < .85 else b"")[:len(b[p:p + n])].ljust(len(b[p:p + n]), b"\0")
    return bytes(b)


# ── a whole scan ──
def found():
    out = {}
    for tool, r in C.Case([str(pc)]).scan().parts:
        out[tool.id] = {k: v for k, v in r.export().items() if k != "evidence"}
    return out


a, b = found(), python(found)
assert set(a) >= {"browsers", "programs", "logins", "records", "photos"} and a == b, "a scan finds something else"
print("a scan:", {k: len(v["events"]) for k, v in a.items()})

# ── folders ──
tree = tmp / "tree"
for i in range(400):
    f = tree.joinpath(*(rnd.choice(("a", "B", "å", "node_modules", "x.app", "deep", "z z")) for _ in range(rnd.randrange(0, 14))), f"f{rnd.randrange(50)}{rnd.choice(('.txt', '', '.JPG'))}")
    f.parent.mkdir(parents=True, exist_ok=True)
    if not f.exists():
        f.write_bytes(b"x" * rnd.randrange(9000))
try:
    (tree / "loop").symlink_to(tree, target_is_directory=True), (tree / "alias").symlink_to(next(x for x in tree.rglob("*") if x.is_file())), (tree / "gone").symlink_to(tree / "nothing")
except OSError:  # Windows only allows it with extra rights
    pass
for limit in (1, 7, 100, 60000):
    for depth in (0, 1, 8, 20):
        walk = lambda: [str(x) for x in common.walk(tree, limit, depth)]
        assert walk() == python(walk), (limit, depth)
assert list(common.walk(tmp / "nothing")) == []


def count(root):
    s = toolbox.Scan(root)
    s.walk()
    return s.sizes[s.root], [(r["size"], r["path"]) for r in s.biggest()][:50], [(r["path"], r["size"], r["n"]) for r in s.listing(s.root)], s.denied


for root in (tree, pc):
    a, b = count(root), python(lambda: count(root))
    assert a[0] == b[0] and [x[0] for x in a[1]] == [x[0] for x in b[1]] and a[2:] == b[2:], (root, a[0], b[0])

if toolbox.WINDOWS:  # files with several names. Windows keeps writing in this folder while we look, so it's counted before and after
    system32 = lambda: count(os.path.join(os.environ["SystemRoot"], "System32"))
    a, b, c = system32(), python(system32), system32()
    print("System32:", a[0], b[0], c[0], "not read:", a[3], b[3], "changed:", [x for x in b[2] if x not in a[2] and x not in c[2]][:8])
    assert min(abs(x[0][0] - b[0][0]) for x in (a, c)) < b[0][0] / 100 and abs(a[0][1] - b[0][1]) < 50 and abs(a[3] - b[3]) < 50

# ── event logs: in a damaged one, one of the two may give up a little sooner ──
log, differ, events, f = (pc / "Windows/System32/winevt/Logs/Security.evtx").read_bytes(), 0, 0, tmp / "x.evtx"
for i in range(rounds):
    c = 4096 + 65536 * rnd.randrange((len(log) - 4096) // 65536)
    f.write_bytes(log[:4096] + (hurt(log[c:c + 65536], 0 if i < 3 else None))[:rnd.choice((65536, 65536, 65536, rnd.randrange(1, 65536)))])
    look = lambda: (list(evtx.events(f, None, MATTERS if i % 2 else None, rnd.choice((None, 1762000000000000)) if i > 2 else None)), evtx.events.damaged, evtx.events.total)
    state = rnd.getstate()
    a = tried(look)
    rnd.setstate(state)
    b = python(lambda: tried(look))
    events += len(a[0])
    differ += a != b
    assert a == b or i > 2, "a good log"
assert differ <= rounds // 20 + 2, f"{differ} of {rounds} logs differ"

# ── Prefetch ──
files = sorted((pc / "Windows/Prefetch").iterdir())
for i in range(rounds):
    d = rnd.choice(files).read_bytes()
    body, n = hurt(d[8:], i % 3), struct.unpack_from("<I", d, 4)[0]
    a, b = fast.unpack(body, n), tried(lambda: prefetch.xpress_huffman(body, n))
    assert a == (b if isinstance(b, bytes) else None) and (i % 3 or len(a) == n), i


# ── deleted rows ──
def database(f):
    """A database with deleted rows, and what its -wal file held."""
    con = sqlite3.connect(str(f))
    for x in (f"encoding='{rnd.choice(('UTF-8', 'UTF-16le', 'UTF-16be'))}'", f"page_size={rnd.choice((512, 1024, 4096))}", "secure_delete=0", rnd.choice(("journal_mode=WAL", "journal_mode=DELETE"))):
        con.execute("PRAGMA " + x)
    con.execute("CREATE TABLE a(id INTEGER PRIMARY KEY, url TEXT, n INT NOT NULL, t REAL, b BLOB)")
    con.execute("CREATE TABLE c(name VARCHAR, id INTEGER, x)")
    for k in range(rnd.randrange(20, 300)):
        con.execute("INSERT INTO a VALUES(?,?,?,?,?)", (rnd.choice((None, rnd.randrange(1 << 40))), "https://" + "åx🙂"[rnd.randrange(3)] * rnd.randrange(300), rnd.choice((0, 1, -5, 70000, 1 << 50)), rnd.random() * 10 ** rnd.randrange(-8, 20), rnd.choice((None, b"\0\1\2" * rnd.randrange(30)))))
        con.execute("INSERT INTO c VALUES(?,?,?)", (f"name {k}", rnd.randrange(1000), rnd.choice((1.5, "x", None, 7))))
    con.commit()
    con.execute("PRAGMA wal_checkpoint(FULL)")
    con.execute("DELETE FROM a WHERE id%3=0")
    con.execute("DELETE FROM c WHERE id%2=0")
    con.execute("UPDATE a SET n=n+1 WHERE id%5=0")
    con.commit()
    w = f.with_name(f.name + "-wal")
    wal = w.read_bytes() if w.exists() else b""
    con.close()
    return wal


rows = 0
for i in range(rounds // 3):
    f, bad = tmp / f"{i}.db", tmp / f"{i}.bad"
    wal = database(f)
    d = f.read_bytes()
    bad.write_bytes(d[:100] + hurt(d[100:], 0 if i < 5 else None))
    wal, con = hurt(wal) if wal and i > 4 else wal, sqlite3.connect(str(f))

    def dig():
        g = D.Digger(bad, con)
        g.run(None, wal)
        return [(t and t.name, *more) for t, *more in g.found], g.free, g.wiped, g.scanned
    a, b = tried(dig), python(lambda: tried(dig))
    con.close()
    assert repr(a) == repr(b) or isinstance(b, str), i
    rows += len(a[0]) if isinstance(a, tuple) else 0
assert rows > 100

# ── pictures ──
jpg = fake_pc.jpeg(9000)
at = jpg.index(b"Exif\0\0")
part = lambda kind, b: struct.pack(">I", len(b)) + kind + b + b"\0\0\0\0"
samples = [jpg, b"\xff\xd8\xff\xe0\0\x10JFIF" + bytes(9) + jpg[2:], b"\x89PNG\r\n\x1a\n" + part(b"IHDR", bytes(13)) + part(b"IDAT", rnd.randbytes(5000)) + part(b"tEXt", b"parameters\0Steps: 20, Sampler: x") + part(b"eXIf", jpg[at + 6:at + 80]) + part(b"IEND", b""),
           b"RIFF\0\0\0\0WEBPVP8X" + b"Exif\0\0zz" + b"\x11" * 300000 + jpg[at:at + 80], b"\0\0\0\x18ftypheic" + bytes(500) + jpg[at:at + 80], jpg[at + 6:], b"GIF89a" + bytes(400), b"BM" + bytes(90), b"BM", b"hello", b""]
for i in range(rounds):
    files = []
    for k, d in enumerate(samples):
        files.append(tmp / f"p{k}")
        files[-1].write_bytes(hurt(d[:700]) + d[700:] if d and i > 3 else d)
    look = lambda: list(photos.details_of(files))
    assert look() == python(look), i
    assert [bool(x) for x in fast.are_pictures(files)] == [filetypes.looks(x) for x in files], i

# ── stopping ──
state, began = fast.Progress(), time.time()


def enough(x):
    raise KeyboardInterrupt


try:
    fast.are_pictures(list(common.walk(pc)) * 20, enough)
    raise AssertionError("it should have stopped")
except KeyboardInterrupt:
    pass
assert time.time() - began < 5
print(f"Rust and Python agree: {events:,} events, {rows:,} deleted rows, {differ} of {rounds} damaged logs read a little differently")
