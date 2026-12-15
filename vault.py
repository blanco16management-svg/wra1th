"""LOCK FILES: one file or folder in, one password-locked .wlock file out. The same on Windows and Mac.

AES-256 comes from the system itself (CommonCrypto, Windows CNG). The password is stretched with PBKDF2 and everything is sealed
with HMAC-SHA256, so a changed or cut-off file is refused before anything is unpacked. The original is only touched after the
locked file has been opened again and every file in it compared.

    magic 12 · rounds 4 · salt 16 · iv 16 · seal of those 32 · AES-256-CBC of a tar · seal of everything 32
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import secrets
import shutil
import stat
import struct
import tarfile
import unicodedata
from pathlib import Path

import toolbox as X
import tui
from readers.common import Problem
from scanning import Work
from system import WINDOWS
from tui import Action, ActionScreen, Col, Flow, ListScreen, MenuScreen, Step, ask, b, human_size, item, muted, plural, short

EXT, MAGIC, ROUNDS = ".wlock", b"WRAITHLOCK1\n", 600_000
HEAD, SEAL, CHUNK = 48, 32, 1 << 20
WRONG = "That password isn't right"
DAMAGED = "This locked file is damaged or somebody changed it, so nothing was unpacked"


# ═══════════════════════════════════════ AES, from the system ═══════════════════════════════════════

class Aes:
    """AES-256-CBC, whole blocks at a time."""

    def __init__(self, key, iv, lock):
        self.lock, self.ref = lock, ctypes.c_void_p()
        if WINDOWS:
            self.lib, self.alg = ctypes.WinDLL("bcrypt"), ctypes.c_void_p()
            self.iv, mode = ctypes.create_string_buffer(iv, 16), "ChainingModeCBC"
            self.good(self.lib.BCryptOpenAlgorithmProvider(ctypes.byref(self.alg), ctypes.c_wchar_p("AES"), None, 0))
            self.good(self.lib.BCryptSetProperty(self.alg, ctypes.c_wchar_p("ChainingMode"), ctypes.c_wchar_p(mode), len(mode) * 2 + 2, 0))
            self.good(self.lib.BCryptGenerateSymmetricKey(self.alg, ctypes.byref(self.ref), None, 0, key, 32, 0))
        else:
            self.lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            self.lib.CCCryptorCreate.argtypes = [ctypes.c_uint32] * 3 + [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_void_p]
            self.lib.CCCryptorUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
            self.lib.CCCryptorRelease.argtypes = [ctypes.c_void_p]
            self.good(self.lib.CCCryptorCreate(0 if lock else 1, 0, 0, key, 32, iv, ctypes.byref(self.ref)))

    def good(self, code):
        if code:
            raise Problem("This computer's own encryption doesn't answer, so nothing was done")

    def run(self, data):
        if not data:
            return b""
        out = ctypes.create_string_buffer(len(data))
        if WINDOWS:
            n = ctypes.c_ulong()
            self.good((self.lib.BCryptEncrypt if self.lock else self.lib.BCryptDecrypt)(self.ref, data, len(data), None, self.iv, 16, out, len(data), ctypes.byref(n), 0))
        else:
            n = ctypes.c_size_t()
            self.good(self.lib.CCCryptorUpdate(self.ref, data, len(data), out, len(data), ctypes.byref(n)))
        if n.value != len(data):
            self.good(1)
        return out.raw

    def close(self):
        if WINDOWS:
            self.lib.BCryptDestroyKey(self.ref)
            self.lib.BCryptCloseAlgorithmProvider(self.alg, 0)
        else:
            self.lib.CCCryptorRelease(self.ref)


def self_check():
    """The official NIST example, before anything real is trusted to it."""
    h = bytes.fromhex
    key, plain, want = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"), h("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
    for lock, a, z in ((True, plain, want), (False, want, plain)):
        aes = Aes(key, bytes(range(16)), lock)
        got = aes.run(a[:16]) + aes.run(a[16:])
        aes.close()
        if got != z:
            raise Problem("This computer's own encryption gives wrong answers, so nothing was done")


def keys(password, salt, rounds):
    raw = hashlib.pbkdf2_hmac("sha256", unicodedata.normalize("NFC", password.strip()).encode(), salt, rounds, 64)
    return raw[:32], raw[32:]


class Sealer:
    """A file to write to. What comes out on the other side is encrypted and sealed."""

    def __init__(self, f, password):
        salt, iv = secrets.token_bytes(16), secrets.token_bytes(16)
        key, seal = keys(password, salt, ROUNDS)
        head = MAGIC + struct.pack(">I", ROUNDS) + salt + iv
        head += hmac.new(seal, head, "sha256").digest()
        self.f, self.aes, self.mac, self.rest = f, Aes(key, iv, True), hmac.new(seal, head, "sha256"), bytearray()
        f.write(head)

    def put(self, data):
        out = self.aes.run(bytes(data))
        self.mac.update(out)
        self.f.write(out)

    def write(self, data):
        self.rest += data
        if len(self.rest) >= CHUNK:
            n = len(self.rest) // 16 * 16
            self.put(self.rest[:n])
            del self.rest[:n]
        return len(data)

    def finish(self):
        n = 16 - len(self.rest) % 16
        self.put(self.rest + bytes([n]) * n)
        self.f.write(self.mac.digest())
        self.aes.close()


class Opener:
    """A locked file to read from. Checks the password and the whole seal first."""

    def __init__(self, path, password, step=lambda x: None):
        self.f, self.aes, self.ready, self.read_so_far = open(path, "rb"), None, b"", 0
        try:
            head = self.f.read(HEAD + SEAL)
            self.left = os.fstat(self.f.fileno()).st_size - HEAD - SEAL * 2
            if head[:12] != MAGIC:
                raise Problem("This isn't a file locked with WRAITH")
            rounds = struct.unpack(">I", head[12:16])[0] if len(head) == HEAD + SEAL else 0
            if self.left < 16 or self.left % 16 or not 100_000 <= rounds <= 10_000_000:
                raise Problem(DAMAGED)
            key, seal = keys(password, head[16:32], rounds)
            if not hmac.compare_digest(hmac.new(seal, head[:HEAD], "sha256").digest(), head[HEAD:]):
                raise Problem(WRONG)
            mac, todo, self.total = hmac.new(seal, head, "sha256"), self.left, self.left
            while todo:
                part = self.f.read(min(CHUNK, todo))
                if not part:
                    raise Problem(DAMAGED)
                mac.update(part)
                todo -= len(part)
                step(1 - todo / self.total)
            if not hmac.compare_digest(mac.digest(), self.f.read(SEAL)):
                raise Problem(DAMAGED)
            self.f.seek(HEAD + SEAL)
            self.aes = Aes(key, head[32:48], False)
        except BaseException:
            self.close()
            raise

    def read(self, n):
        while len(self.ready) < n and self.left:
            part = self.f.read(min(CHUNK, self.left))
            if not part or len(part) % 16:
                raise Problem(DAMAGED)
            self.left -= len(part)
            part = self.aes.run(part)
            self.ready += part if self.left else part[:-part[-1]]
        out, self.ready = self.ready[:n], self.ready[n:]
        return out

    def close(self):
        self.f.close()
        if self.aes:
            self.aes.close()
            self.aes = None


# ═══════════════════════════════════════ locking ═══════════════════════════════════════

def free_name(path):
    """The same name, or with a number when it's taken."""
    path, n = Path(path), 2
    end = path.suffix if not path.is_dir() else ""
    stem, new = path.name[:len(path.name) - len(end)], path
    while os.path.lexists(new):
        new, n = path.with_name(f"{stem} ({n}){end}"), n + 1
    return new


def contents(path):
    """Everything inside, folders first: [(where, name inside, stat)]. Anything that can't be read stops it."""
    def oops(e):
        raise Problem(f"{X.show(Path(e.filename or path).name)} can't be read, so nothing was locked")
    path, out = Path(path), []
    out.append((str(path), path.name, os.lstat(path)))
    if stat.S_ISDIR(out[0][2].st_mode):
        for folder, dirs, files in os.walk(path, onerror=oops):
            dirs.sort()
            inner = Path(folder).relative_to(path.parent).as_posix()
            out += [(os.path.join(folder, n), f"{inner}/{n}", os.lstat(os.path.join(folder, n))) for n in sorted(dirs) + sorted(files)]
    for where, _, st in out:
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)) or WINDOWS and stat.S_ISDIR(st.st_mode) and getattr(st, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C):
            raise Problem(f"{X.show(Path(where).name)} is a special file or a link to another folder, and can't be locked")
    return out


def picture(rows):
    return [(name, st.st_mode, st.st_size if stat.S_ISREG(st.st_mode) else 0, st.st_mtime_ns if not stat.S_ISDIR(st.st_mode) else 0) for _, name, st in rows]


class Through:
    """Reads a file, and keeps count and a fingerprint on the way."""

    def __init__(self, f, seen):
        self.f, self.seen, self.sha = f, seen, hashlib.sha256()

    def read(self, n=-1):
        data = self.f.read(n)
        self.sha.update(data)
        self.seen(len(data))
        return data


def lock(path, password, step=lambda x, text="": None):
    """Makes the locked file and proves that it opens. Returns (where it is, files, bytes). The original isn't touched."""
    self_check()
    path = Path(os.path.abspath(path))
    if os.path.islink(path):
        raise Problem("That's only a link. Pick the real file or folder")
    rows = contents(path)
    total, done, prints = sum(st.st_size for _, _, st in rows if stat.S_ISREG(st.st_mode)) or 1, [0], {}
    half = path.with_name(f".wraith-{secrets.token_hex(6)}.part")

    def seen(n):
        done[0] += n
        step(min(1, done[0] / total) * 0.5, "Locking…")
    try:
        with open(os.open(half, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
            sealer = Sealer(f, password)
            with tarfile.open(fileobj=sealer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for where, name, st in rows:
                    tar.inodes = {}  # a file with two names is stored twice
                    info = tar.gettarinfo(where, name)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    if not info.isreg():
                        tar.addfile(info)
                        continue
                    with open(where, "rb") as g:
                        through = Through(g, seen)
                        tar.addfile(info, through)
                    prints[name] = through.sha.digest()
            sealer.finish()
            f.flush()
            os.fsync(f.fileno())
        step(0.5, "Opening it again to be sure…")
        opener, left, count = Opener(half, password, lambda x: step(0.5 + x * 0.2, "Opening it again to be sure…")), dict(prints), 0
        try:
            with tarfile.open(fileobj=opener, mode="r|") as tar:
                for m in tar:
                    count += 1
                    if m.isreg():
                        sha, g = hashlib.sha256(), tar.extractfile(m)
                        for part in iter(lambda: g.read(CHUNK), b""):
                            sha.update(part)
                            step(0.7 + 0.28 * (1 - opener.left / opener.total), "Comparing every file…")
                        if left.pop(m.name, None) != sha.digest():
                            raise Problem("The locked copy isn't the same as the original, so it was thrown away")
        finally:
            opener.close()
        if left or count != len(rows) or picture(contents(path)) != picture(rows):
            raise Problem("Something in it changed while it was being locked. Close the programs that use it and try again")
        out = free_name(path.with_name(path.name + EXT))
        os.rename(half, out)
    except tarfile.TarError:
        raise Problem("It couldn't be packed, so nothing was locked")
    except OSError as e:
        raise Problem(f"Nothing was locked: {X.show(e.strerror or e)}")
    finally:
        if os.path.lexists(half):
            os.unlink(half)
    return out, len(prints), total if prints else 0, picture(rows)


def remove(path, how, before):
    """Takes the original away, if it's still exactly what was locked. Returns what happened in words."""
    if picture(contents(path)) != before:
        return "The original changed in the meantime, so it's still there"
    if how == "trash":
        if WINDOWS and sum(x[2] for x in before) > X.bin_room(path):
            return f"The {X.BIN} can't hold the original, so it's still there"
        good, _ = tui.move_to_trash([path])
        return f"The original is in the {X.BIN}. It can be read until you empty that" if good and not os.path.lexists(path) else "The original couldn't be moved, so it's still there"

    def again(fn, p, _):  # Windows refuses to delete read-only files
        os.chmod(p, stat.S_IWRITE)
        fn(p)
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, onerror=again if WINDOWS else None)
        else:
            if WINDOWS:
                os.chmod(path, stat.S_IWRITE)
            os.unlink(path)
    except OSError:
        return "The original couldn't be deleted completely. Look at what's left"
    return "The original is deleted"


# ═══════════════════════════════════════ unlocking ═══════════════════════════════════════

def inside(name):
    """The name as a safe place below the new folder."""
    parts = name.split("/")
    if not name or name.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise Problem("There's an unsafe name inside, so nothing was unpacked")
    if WINDOWS:
        parts = [re.sub(r'[<>:"|?*\\\x00-\x1f]', "_", p).rstrip(" .") or "_" for p in parts]
        parts = ["_" + p if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", p) else p for p in parts]
    return os.path.join(*parts)


def unlock(path, password, step=lambda x, text="": None):
    """Puts what's inside next to the locked file. Returns (where it is, files, links that couldn't be made)."""
    self_check()
    path = Path(os.path.abspath(path))
    box, links, dirs, missed, count, top = path.with_name(f".wraith-{secrets.token_hex(6)}"), [], [], 0, 0, ""
    opener = Opener(path, password, lambda x: step(x * 0.4, "Checking the seal…"))
    try:
        os.mkdir(box, 0o700)
        with tarfile.open(fileobj=opener, mode="r|") as tar:
            for m in tar:
                name = inside(m.name)
                top, to = top or name, os.path.join(box, name)
                if name != top and not name.startswith(top + os.sep):
                    raise Problem(DAMAGED)
                if m.isdir():
                    os.mkdir(to)
                    dirs.append((to, m))
                elif m.issym():
                    links.append((to, m.linkname))
                elif m.isreg():
                    with open(to, "xb") as f:
                        g = tar.extractfile(m)
                        for part in iter(lambda: g.read(CHUNK), b""):
                            f.write(part)
                            step(0.4 + 0.58 * (1 - opener.left / opener.total), "Unlocking…")
                    os.chmod(to, m.mode & 0o777 | 0o600)
                    os.utime(to, (m.mtime, m.mtime))
                    count += 1
                else:
                    raise Problem(DAMAGED)
        if not top:
            raise Problem(DAMAGED)
        for to, target in links:  # last, so nothing is ever written through one
            try:
                os.symlink(target, to)
            except (OSError, NotImplementedError):
                missed += 1
        for to, m in reversed(dirs):
            os.chmod(to, m.mode & 0o777 | 0o700)
            os.utime(to, (m.mtime, m.mtime))
        out = free_name(path.with_name(top))
        os.rename(os.path.join(box, top), out)
    except tarfile.TarError:
        raise Problem(DAMAGED)
    except OSError as e:
        raise Problem(f"Nothing was unpacked: {X.show(e.strerror or e)}")
    finally:
        opener.close()
        shutil.rmtree(box, ignore_errors=True)
    return out, count, missed


# ═══════════════════════════════════════ who has it open ═══════════════════════════════════════

def holders(path):
    """Numbers of the programs that have a file open, or anything in a folder."""
    path = os.path.abspath(path)
    if not WINDOWS:
        code, text = X.call(["/usr/sbin/lsof", "-nP", "-Fp", *(["+D"] if os.path.isdir(path) else ["--"]), path], 40)
        if code is None:
            raise RuntimeError("That took too long. Pick a smaller folder")
        return {int(x[1:]) for x in text.splitlines() if re.fullmatch(r"p\d+", x)}
    files = [path]
    if os.path.isdir(path):
        files = []
        for folder, _, names in os.walk(path):
            files += [os.path.join(folder, n) for n in names]
            if len(files) > 3000:
                break
    if not files:
        return set()

    class Info(ctypes.Structure):
        _fields_ = [("pid", ctypes.c_ulong), ("low", ctypes.c_ulong), ("high", ctypes.c_ulong), ("app", ctypes.c_wchar * 256), ("service", ctypes.c_wchar * 64),
                    ("kind", ctypes.c_int), ("state", ctypes.c_ulong), ("session", ctypes.c_ulong), ("restart", ctypes.c_int)]
    rm, me, key = ctypes.WinDLL("rstrtmgr"), ctypes.c_ulong(), ctypes.create_unicode_buffer(64)
    if rm.RmStartSession(ctypes.byref(me), 0, key):
        raise RuntimeError("Windows didn't answer")
    try:
        if rm.RmRegisterResources(me, len(files), (ctypes.c_wchar_p * len(files))(*files), 0, None, 0, None):
            raise RuntimeError("Windows couldn't look at that")
        need, n, why, rows = ctypes.c_uint(), ctypes.c_uint(0), ctypes.c_ulong(), None
        for _ in range(5):
            code = rm.RmGetList(me, ctypes.byref(need), ctypes.byref(n), rows, ctypes.byref(why))
            if code != 234:  # 234: there are more, ask again with room for them
                break
            n = ctypes.c_uint(need.value + 4)
            rows = (Info * n.value)()
        if code:
            raise RuntimeError("Windows couldn't look at that")
        return {rows[i].pid for i in range(n.value)} if rows else set()
    finally:
        rm.RmEndSession(me)


def using(path):
    found, procs = holders(path), X.processes()
    mine = X.family(procs)
    return [{"pid": p["pid"], "name": p["name"], "path": p.get("path", ""), "no": X.refuse(p["pid"], p["name"], mine)} for p in procs if p["pid"] in found and p["pid"] != os.getpid()]


class Using(X.Later, ListScreen):
    def __init__(self, app, path):
        super().__init__(app, ["TOOLBOX", "LOCK FILES", "WHO HAS IT OPEN"], [Col("PROGRAM", lambda r: b(r["name"]), 30), Col("NUMBER", lambda r: muted(str(r["pid"])), 9), Col("WHERE IT IS", lambda r: muted(X.show(short(r["path"]))))],
                         lambda: using(path), ident=lambda r: r["pid"], on_open=lambda r: X.ask_to_stop(self, r), loading="Looking for programs that have it open…",
                         empty="No program has it open." + ("" if X.WINDOWS else " Programs that belong to macOS aren't shown."), summary=lambda _: [b(X.show(Path(path).name)) + muted("   is open in these programs. Pick one to stop it.")])


# ═══════════════════════════════════════ the screens ═══════════════════════════════════════

CRUMBS = ["TOOLBOX", "LOCK FILES"]
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # nothing that looks like something else


def strong():
    return "-".join("".join(secrets.choice(LETTERS) for _ in range(5)) for _ in range(5))


def exists(text):
    return None if text.strip() and os.path.exists(X.one_path(text)) else "That isn't there"


def cant_lock(text):
    if exists(text):
        return exists(text)
    path = os.path.abspath(X.one_path(text))
    if path.lower().endswith(EXT):
        return "That's already locked"
    why = X.off_limits(path)
    return f"{why}. Pick something inside it instead" if why else None


def pick(app, title, prompt, go, check, start=""):
    path = X.one_path(start)
    if start and not check(start):
        go(app, path)
    else:
        app.push(ask(app, title, prompt, lambda v: go(app, X.one_path(v)), placeholder="~/Documents/private", default=start, crumbs=CRUMBS, note="Drag it here, or type where it is.", validate=lambda v, _: check(v)))


def done_screen(app, card, path, more=()):
    app.push(ActionScreen(app, CRUMBS, card, [*more, Action("", "SHOW IT", lambda _: tui.reveal(path) and None, "in Explorer" if WINDOWS else "in Finder"), Action("", "DONE", lambda _: app.pop())]))


def ask_lock(app, path):
    path, made = Path(os.path.abspath(path)), strong()

    def made_up(v, _):
        if v == "make":
            tui.copy_text(made)

    def done(flow, a):
        password = made if a["how"] == "make" else a["one"]
        app.pop()

        def work(step):
            out, n, size, before = lock(path, password, step)
            step(0.99, "Taking care of the original…")
            return out, n, size, remove(path, a["after"], before) if a["after"] != "keep" else "The original is still there, unlocked"

        def end(r):
            out, n, size, words = r
            done_screen(app, [b("Locked") + muted(f"   {plural(n, 'file')}, {human_size(size)}"), muted(X.show(short(out))), "", "It was opened again and every file in it compared.", words + "."], out,
                        [Action("", "COPY THE PASSWORD", lambda _: X.copy(app, made), "the one WRAITH made")] if a["how"] == "make" else [])
        app.push(Work(app, CRUMBS, f"LOCKING  {X.show(path.name)}", work, end))
    own, make = (lambda a: a["how"] == "own"), (lambda a: a["how"] == "make")
    app.push(Flow(app, f"Lock {X.show(path.name)}", [
        Step("select", "how", "Which password?", options=[("own", "MY OWN", "at least 10 characters"), ("make", "MAKE A STRONG ONE", "and copy it")], validate=made_up,
             note="Without the password nobody can open it again. Not you, not WRAITH, nobody."),
        Step("text", "one", "Type a password", when=own, secret=True, validate=lambda v, _: None if len(v) >= 10 else "Use at least 10 characters. A few random words work well"),
        Step("text", "two", "Once more", when=own, secret=True, validate=lambda v, a: None if v == a["one"] else "That isn't the same"),
        Step("select", "saved", made, when=make, options=[("yes", "I SAVED IT", "")], note="This is the password, and it's copied. Save it somewhere safe before you go on."),
        Step("select", "after", "And the original?", options=[("trash", f"MOVE TO THE {X.BIN.upper()}", "you can still get it back"), ("delete", "DELETE IT", "for good"), ("keep", "KEEP IT", "next to the locked one")],
             note="Only after the locked file has been opened again and checked."),
        Step("confirm", "sure", "Delete the original for good?", when=lambda a: a["after"] == "delete", default=False, validate=lambda v, _: None if v else "Press ← or esc to choose something else",
             note="After this the password is the only way in. Deleted files can sometimes still be recovered with special tools."),
    ], done, CRUMBS))


def ask_unlock(app, path):
    def go(password):
        def end(r):
            out, n, missed = r
            done_screen(app, [b("Unlocked") + muted(f"   {plural(n, 'file')}"), muted(X.show(short(out))), "", "The locked file is still there too." + (f" {plural(missed, 'link')} couldn't be made on this computer." if missed else "")], out)
        app.push(Work(app, CRUMBS, f"UNLOCKING  {X.show(Path(path).name)}", lambda step: unlock(path, password, step), end))
    app.push(Flow(app, f"Unlock {X.show(Path(path).name)}", [Step("text", "one", "The password", secret=True, validate=lambda v, _: None if v else "Type the password")], lambda flow, a: (app.pop(), go(a["one"])), CRUMBS))


def start_lock(app, start=""):
    pick(app, "Lock", "Which file or folder?", ask_lock, cant_lock, start)


def start_unlock(app, start=""):
    pick(app, "Unlock", "Which locked file?", ask_unlock, lambda v: exists(v) or (None if os.path.isfile(X.one_path(v)) else "That's a folder. Pick a .wlock file"), start)


def start_using(app, start=""):
    pick(app, "Who has it open", "Which file or folder?", lambda app, p: app.push(Using(app, p)), exists, start)


def drop(app, text):
    (start_unlock if X.one_path(text).lower().endswith(EXT) else start_lock)(app, text)


class LockScreen(MenuScreen):
    def __init__(self, app):
        rows = [("lock", "LOCK", "a file or folder, with a password", lambda: start_lock(app)), ("unlock", "UNLOCK", f"a {EXT} file", lambda: start_unlock(app)),
                ("using", "WHO HAS IT OPEN", "when a file can't be moved or deleted", lambda: start_using(app))]
        super().__init__(app, CRUMBS, [item(k, "", name, hint, go=go) for k, name, hint, go in rows], lambda it: it["go"](), question="")

    def dropped(self, text):
        drop(self.app, text)
