"""Locks real files, opens them again, and tries to break them."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "wra1th"))
TMP = tempfile.TemporaryDirectory()
os.environ["WRA1TH_HOME"] = str(Path(TMP.name) / "state")
import io  # noqa: E402
import tarfile  # noqa: E402
import vault as V  # noqa: E402

V.self_check()
assert V.MAGIC == b"WRAITHLOCK1\n" and V.EXT == ".wlock", "files locked before the new name must keep opening"
home = Path(TMP.name).resolve() / "box"
src = home / "Hemligt å ä ö"
(src / "empty").mkdir(parents=True)
(src / "deep" / ("x" * 60) / ("y" * 60)).mkdir(parents=True)
files = {"small.txt": b"hej", "nothing": b"", "block": b"a" * 16, "big.bin": os.urandom(3 * V.CHUNK + 5), f"deep/{'x' * 60}/{'y' * 60}/åäö 😀.txt": b"deep"}
for n, data in files.items():
    (src / n).write_bytes(data)
os.utime(src / "small.txt", (1_600_000_000, 1_600_000_000))
link = False
if os.name != "nt":
    os.symlink("small.txt", src / "link")
    os.chmod(src / "block", 0o755)
    link = True


def no(words, fn, *a):
    before = sorted(x.name for x in home.iterdir())
    try:
        fn(*a)
    except V.Problem as e:
        assert words in str(e), e
    else:
        raise SystemExit(f"it should have said: {words}")
    assert sorted(x.name for x in home.iterdir()) == before, "it left something behind"


out, n, size, before = V.lock(src, "lösenord 12345")
assert out.name == src.name + ".wlock" and n == len(files) and size == sum(map(len, files.values())) and src.exists()
raw = out.read_bytes()
assert b"small.txt" not in raw and b"hej" not in raw[80:200] and V.lock(src, "lösenord 12345")[0].read_bytes()[:100] != raw[:100]
assert sorted(x.name for x in home.iterdir()) == sorted([src.name, out.name, src.name + " (2).wlock"])
back, n, missed = V.unlock(out, " lösenord 12345 ")  # the same word, the way a Mac may write it
assert back.name == src.name + " (2)" and n == len(files) and not missed
assert {p.relative_to(back).as_posix(): p.read_bytes() for p in back.rglob("*") if p.is_file() and not p.is_symlink()} == files and (back / "empty").is_dir()
assert int((back / "small.txt").stat().st_mtime) == 1_600_000_000 and (not link or os.readlink(back / "link") == "small.txt" and (back / "block").stat().st_mode & 0o777 == 0o755)

no("password", V.unlock, out, "lösenord 12346")
bad = home / "bad.wlock"
for at in (90, len(raw) // 2, len(raw) - 1):  # one changed bit anywhere
    bad.write_bytes(raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:])
    no("damaged", V.unlock, bad, "lösenord 12345")
for cut in (raw[:-16], raw[:-1], raw[:100], raw[:20] + b"", raw + b"0" * 16):
    bad.write_bytes(cut)
    no("damaged", V.unlock, bad, "lösenord 12345")
bad.write_bytes(b"hello" * 100)
no("isn't a file locked", V.unlock, bad, "x")
for name, kind in (("../out", tarfile.REGTYPE), ("/out", tarfile.REGTYPE), ("a/../../out", tarfile.REGTYPE), ("pipe", tarfile.FIFOTYPE), ("hard", tarfile.LNKTYPE)):  # somebody sends a locked file with a trick inside
    with open(bad, "wb") as f:
        s = V.Sealer(f, "trick")
        with tarfile.open(fileobj=s, mode="w|") as t:
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.size = kind, "x" if kind == tarfile.LNKTYPE else "", 2 if kind == tarfile.REGTYPE else 0
            t.addfile(info, io.BytesIO(b"hi"))
        s.finish()
    no("", V.unlock, bad, "trick")
assert not (home.parent / "out").exists()


def stop(x, text=""):  # stopping halfway leaves nothing
    if x > 0.3:
        raise V.Problem("stopped")
no("stopped", V.lock, src, "lösenord 12345", stop)
no("stopped", V.unlock, out, "lösenord 12345", stop)

(src / "small.txt").write_bytes(b"new")
assert "changed" in V.remove(src, "delete", before) and src.exists()
before = V.lock(src, "lösenord 12345")[3]
assert "deleted" in V.remove(src, "delete", before) and not src.exists()
one = home / "one.txt"
one.write_bytes(b"1")
out = V.lock(one, "p" * 10)[0]
one.unlink()
assert V.unlock(out, "p" * 10)[0].read_bytes() == b"1"
assert V.cant_lock(str(Path.home())) and V.cant_lock(str(out)) and not V.cant_lock(str(one)) and len(set(V.strong() for _ in range(50))) == 50

child = subprocess.Popen([sys.executable, "-c", f"import time;f=open({str(one)!r},'r+');print(1,flush=True);time.sleep(60)"], stdout=subprocess.PIPE)
child.stdout.readline()
try:
    for where in (one, home):
        assert child.pid in V.holders(where), (where, V.holders(where))
    assert child.pid in [r["pid"] for r in V.using(one)]
finally:
    child.kill()
    child.wait()
assert child.pid not in V.holders(one)
print("locks and opens on", os.name, sys.version.split()[0])
