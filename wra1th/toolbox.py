"""Everyday tools: what uses a port, what slows the computer down, what fills the disk, is the internet working, is this file safe, and your servers."""
from __future__ import annotations

import csv
import fnmatch
import glob
import heapq
import ipaddress
import json
import os
import plistlib
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

import fast
import system
import terminals
import tui
from readers.common import MAX_HASH, clean, sha256
from readers.filetypes import ISO, MAGIC, OFFICE, identify
from system import WINDOWS
from tui import Action, ActionScreen, Col, DashScreen, Flow, ListScreen, MenuScreen, Step, T, accent, ask, b, bad, bar, c, confirm, faint, human_size, item, muted, ok, plural, short

SYSTEM32 = Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32"
BIN = "Recycle Bin" if WINDOWS else "Trash"


# ═══════════════════════════════════════ shared pieces ═══════════════════════════════════════

def tool(name):
    """Windows' own programs by their full path, so a file with the same name in some folder is never started instead."""
    return str(SYSTEM32 / name)


def call(args, timeout=15, env=None):
    """(exit code, everything it said). The code is None when it couldn't start or took too long."""
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env={**os.environ, "LC_ALL": "en_US.UTF-8", **(env or {})},
                           **({"creationflags": 0x08000000} if WINDOWS else {}))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None, ""
    try:
        return r.returncode, r.stdout.decode("utf-8-sig")
    except UnicodeDecodeError:  # older Windows programs write in the language's own code page
        return r.returncode, r.stdout.decode("oem" if WINDOWS else "utf-8", "replace")


def power(script, env=None, timeout=25):
    """Ask PowerShell. The script is always a fixed text; anything variable goes in through the environment."""
    return call([tool("WindowsPowerShell\\v1.0\\powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                 "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';" + script], timeout, env)[1]


def json_rows(text):
    """PowerShell writes a single answer without the list around it."""
    try:
        data = json.loads(text.strip().lstrip("\ufeff") or "[]")
    except ValueError:
        return []
    return [x for x in (data if isinstance(data, list) else [data]) if isinstance(x, dict)]


def show(text):
    """Names from outside, made harmless to print: no control codes, one line."""
    return re.sub(r"[\x80-\x9f]", "", clean(str(text))).replace("\n", " ").replace("\t", " ")


def copy(app, text):
    good = tui.copy_text(text)
    app.toast("Copied" if good else "Couldn't copy it", "ok" if good else "err")


def job(screen, work):
    """Do something slow in the background and say how it went. work() gives (words, kind)."""
    def go():
        try:
            words, kind = work()
        except Exception as e:  # a tool must never take the menu down with it
            words, kind = f"That didn't work: {show(e)}", "err"
        if words:
            screen.app.toast(words, kind)
        screen.reload()
    screen.app.toast("Working on it…", "info")
    threading.Thread(target=go, daemon=True).start()


class Later:
    """Lets background work open a question, but only while its own screen is in front."""
    then = None

    def tick(self):
        super().tick()
        if self.then:
            go, self.then = self.then, None
            go()


class Once(DashScreen):
    """Work that's done one time and then shown, also when the window changes size. R does it again."""

    def __init__(self, app, crumbs, work, lines, loading, actions=None):
        self.work, self.show_lines, self.result, self.failed, self.proc, self.left = work, lines, None, None, None, False
        super().__init__(app, crumbs, self.load, actions=actions and (lambda: actions(self) if self.result else []), loading=loading)

    def load(self, w):
        if self.failed:
            raise self.failed
        if self.result is None:
            try:
                self.result = self.work(self)
            except Exception as e:
                self.failed = e
                raise
            self.rebuild_menu()
        return self.show_lines(self.result, w)

    def key(self, k):
        if k == "r":
            if not self._busy:
                self.result = self.failed = self.lines = self.err = None
                self.reload()
        else:
            super().key(k)

    def on_leave(self):
        self.left = True
        if self.proc and self.proc.poll() is None:
            self.proc.kill()


def one_path(text):
    """A path as typed, or as the terminal writes it when a file is dragged in."""
    text = (text or "").strip()
    if not text or os.path.exists(os.path.expanduser(text)):
        return os.path.expanduser(text)
    if not WINDOWS:
        try:
            parts = shlex.split(text)
            if len(parts) == 1:
                return os.path.expanduser(parts[0])
        except ValueError:
            pass
    return os.path.expanduser(text.strip("'\""))


# ═══════════════════════════════════════ running programs ═══════════════════════════════════════

VITAL = {"kernel_task", "launchd", "windowserver", "loginwindow", "csrss", "wininit", "winlogon", "services", "lsass", "smss", "lsaiso", "svchost", "dwm", "fontdrvhost",
         "system", "system idle process", "secure system", "registry", "memory compression", "memcompression"}
PS_WINDOWS = ("$r=@(Get-CimInstance Win32_Process|Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,KernelModeTime,UserModeTime,WorkingSetSize);"
              "if(-not $r){$r=@(Get-Process|Select-Object Id,ProcessName,Path,CPU,WorkingSet64)};ConvertTo-Json -Compress -InputObject $r")


def base(name):
    """kernel_task, /sbin/launchd and C:\\Windows\\System32\\LSASS.EXE in one form."""
    name = re.split(r"[\\/]", str(name or "").strip())[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def parse_ps(text):
    """ps -o pid=,ppid=,uid=,pcpu=,rss=,comm= (some languages write 1,5 instead of 1.5)"""
    out = []
    for ln in text.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(-?\d+)\s+([\d.,]+)\s+(\d+)\s+(.+?)\s*$", ln)
        if m:
            path = m[6]
            out.append({"pid": int(m[1]), "ppid": int(m[2]), "cpu": float(m[4].replace(",", ".")), "mem": int(m[5]) * 1024,
                        "name": show(path.split("/")[-1].lstrip("-") if path.startswith(("/", "-")) else path), "path": path if path.startswith("/") else ""})
    return out


def parse_windows_processes(text):
    """Seconds of processor time so far in `time`; a percentage needs two looks."""
    out = []
    for x in json_rows(text):
        pid = x.get("ProcessId", x.get("Id"))
        if not isinstance(pid, int):
            continue
        spent = float(x.get("CPU") or 0) if "CPU" in x else (int(x.get("KernelModeTime") or 0) + int(x.get("UserModeTime") or 0)) / 10 ** 7
        out.append({"pid": pid, "ppid": int(x.get("ParentProcessId") or 0), "name": show(x.get("Name") or x.get("ProcessName") or ""), "path": x.get("ExecutablePath") or x.get("Path") or "",
                    "time": spent, "cpu": None, "mem": int(x.get("WorkingSetSize") or x.get("WorkingSet64") or 0)})
    return out


def percent(now, before, seconds, cores):
    """Fill in `cpu` from two looks, as a share of the whole processor like Task Manager does."""
    old = {(p["pid"], p["name"]): p["time"] for p in before}
    for p in now:
        was = old.get((p["pid"], p["name"]))
        if was is not None and seconds > 0:
            p["cpu"] = 0.0 if p["pid"] == 0 else min(100.0, max(0.0, (p["time"] - was) / seconds / max(1, cores) * 100))
    return now


def processes():
    if WINDOWS:
        import winproc
        return [{**p, "name": show(p["name"])} for p in winproc.processes()] or parse_windows_processes(power(PS_WINDOWS))
    return parse_ps(call(["/bin/ps", "-axwwo", "pid=,ppid=,uid=,pcpu=,rss=,comm="])[1])


def family(rows, pid=None):
    """This program and everything it runs inside."""
    up, out, pid = {p["pid"]: p["ppid"] for p in rows}, set(), pid or os.getpid()
    while pid and pid not in out:
        out.add(pid)
        pid = up.get(pid, 0)
    return out


def refuse(pid, name, mine=()):
    """Why a program must not be stopped, or nothing when it may."""
    if pid in (0, 1, 4) or pid < 0 or base(name) in VITAL:
        return f"{show(name) or 'This'} keeps {'Windows' if WINDOWS else 'the Mac'} running, so it can't be stopped here"
    if pid in mine or pid in (os.getpid(), os.getppid()):
        return "WRA1TH runs inside it, so stopping it would close WRA1TH too"
    return ""


def alive(pid):
    if WINDOWS:
        import winproc
        there = winproc.alive(pid)
        return there if there is not None else pid in parse_tasklist(call([tool("tasklist.exe"), "/fi", f"PID eq {int(pid)}", "/fo", "csv", "/nh"])[1])
    state = call(["/bin/ps", "-o", "stat=", "-p", str(int(pid))])[1].strip()
    return bool(state) and not state.startswith("Z")


def stop_program(pid, name, force=False, rows=None):
    """(how it went, words). how: gone, alive (it ignored the request) or no. Looks again first, because numbers get reused."""
    rows = processes() if rows is None else rows
    if not rows:
        return "no", "Couldn't check which program this is, so nothing was stopped"
    now = next((p for p in rows if p["pid"] == pid), None)
    if not now:
        return "gone", f"{name} had already stopped"
    if base(now["name"]) != base(name):
        return "no", "That program is gone and its number now belongs to another one. Nothing was stopped"
    why = refuse(pid, now["name"], family(rows))
    if why:
        return "no", why
    if WINDOWS:
        call([tool("taskkill.exe"), *(["/f"] if force else []), "/pid", str(pid)])
    else:
        try:
            os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            return "gone", f"{name} has stopped"
        except PermissionError:
            return "no", f"{name} belongs to macOS or another user, so macOS won't let you stop it"
    for _ in range(12):
        time.sleep(0.25)
        if not alive(pid):
            return "gone", f"{name} has stopped"
    if force:
        return "no", f"{name} can't be stopped" + (" without administrator rights" if WINDOWS else "")
    return "alive", f"{name} is still running"


def ask_to_stop(screen, p):
    """The whole conversation: refuse, ask, ask nicely, and only then offer force."""
    app, name, pid = screen.app, p["name"], p["pid"]
    why = p.get("no") or refuse(pid, name)
    if why:
        app.toast(why, "info")
        return

    def go(force):
        app.pop_to(screen)

        def work():
            how, words = stop_program(pid, name, force)
            if how == "alive":
                screen.then = lambda: app.push(confirm(app, "Stop a program", f"{name} didn't stop. Force it?", lambda: go(True), default=False, crumbs=screen.crumbs,
                                                       note="It's cut off at once, without a chance to save. Anything not saved in it is lost."))
            return words, {"gone": "ok", "alive": "info", "no": "err"}[how]
        job(screen, work)
    app.push(confirm(app, "Stop a program", f"Stop {name}?", lambda: go(False), default=False, crumbs=screen.crumbs, note="It's asked to close. Anything not saved in it can be lost."))


def reveal_program(app, path):
    """The app someone knows, not the file deep inside it."""
    m = re.match(r"(/.*?\.app)/", path or "")
    path = m[1] if m else path
    if path and os.path.exists(path):
        tui.reveal(path)
    else:
        app.toast("The computer won't say where that program is", "info")


class Programs(Later, ListScreen):
    def __init__(self, app):
        self.by, self.before = "cpu", None
        super().__init__(app, ["TOOLBOX", "RUNNING PROGRAMS"], [
            Col("PROGRAM", lambda p: p["name"], 30), Col("PROCESSOR", lambda p: self.cpu(p), 9, ">"), Col("MEMORY", lambda p: muted(human_size(p["mem"], True)), 9, ">"),
            Col("NUMBER", lambda p: faint(str(p["pid"])), 7, ">"), Col("WHERE IT IS", lambda p: muted(show(short(p["path"]))))],
            self.get, ident=lambda p: p["pid"], refresh=0.5 if WINDOWS else 3, on_open=self.manage, side=self.manage, extra_keys={"tab": self.flip}, hints=[("tab", "sort by memory or processor")],
            summary=lambda rows: [muted(f"{plural(len(rows), 'program')}, the one using the most ") + b("memory" if self.by == "mem" else "processor") + muted(" first. " + ("100% is the whole processor." if WINDOWS else "100% is one processor core."))],
            loading="Looking at what runs…")

    def cpu(self, p):
        return muted("…") if p["cpu"] is None else c(f"{p['cpu']:.1f}%", T.yellow if p["cpu"] >= 50 else T.muted)

    def get(self):
        rows, at = processes(), time.time()
        if not rows:
            raise RuntimeError("The computer didn't say what's running. Press ctrl-r to try again")
        if WINDOWS:
            if self.before:
                percent(rows, self.before[0], at - self.before[1], os.cpu_count() or 1)
                self.refresh = 3
            self.before = (rows, at)
        mine = family(rows)
        for p in rows:
            p["no"] = refuse(p["pid"], p["name"], mine)
        return self.order([p for p in rows if p["name"] != "<defunct>"])  # those have ended already

    def order(self, rows):
        return sorted(rows, key=lambda p: (-(p[self.by] or 0), p["name"].lower()))

    def flip(self, _):
        self.by, self.sel_id, self.top = "mem" if self.by == "cpu" else "cpu", None, 0
        if self.items:
            self.items = self.order(self.items)

    def manage(self, p):
        app = self.app
        card = [b(p["name"]) + muted(f"   number {p['pid']}"), muted(show(short(p["path"])) or "the computer won't say where it is"), muted(f"{strip(self.cpu(p))} processor, {human_size(p['mem'], True)} memory")]
        app.push(ActionScreen(app, self.crumbs + [p["name"]], card, [
            Action("", "STOP IT", lambda _: ask_to_stop(self, p), "it's part of the system" if p["no"] and "WRA1TH" not in p["no"] else "WRA1TH runs inside it" if p["no"] else "asks it to close first", danger=True),
            Action("", "SHOW THE FILE", lambda _: reveal_program(app, p["path"]), "in Explorer" if WINDOWS else "in Finder"),
            Action("", "COPY THE DETAILS", lambda _: copy(app, f"{p['name']}, number {p['pid']}, {strip(self.cpu(p))} processor, {human_size(p['mem'], True)} memory, {show(p['path']) or 'place unknown'}"))], parent=self, it=p))


def strip(text):
    return tui.strip_ansi(text)


# ═══════════════════════════════════════ ports ═══════════════════════════════════════

USUAL = {22: "remote login", 53: "name lookups", 80: "a website", 88: "signing in", 135: "Windows itself", 139: "file sharing", 443: "a website", 445: "file sharing", 548: "file sharing", 631: "printing", 1433: "a database",
         3000: "a website being built", 3306: "a database", 3389: "remote desktop", 4200: "a website being built", 5000: "AirPlay, or a website being built", 5040: "Windows itself", 5173: "a website being built", 5432: "a database",
         5900: "screen sharing", 6379: "a database", 7000: "AirPlay", 8000: "a website being built", 8080: "a website being built", 8443: "a website", 8888: "a website being built", 11434: "AI on this computer", 27017: "a database", 32400: "Plex"}


def split_address(text):
    """'[::1]:80', '*:80' and '127.0.0.1:80' as (address, port)"""
    host, _, port = text.rpartition(":")
    return (host.strip("[]") or "*", int(port)) if port.isdigit() else (None, 0)


def only_here(address):
    host, _, zone = address.partition("%")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or zone.startswith("lo")


def reach(addresses):
    return "only this computer" if addresses and all(only_here(a) for a in addresses) else "everybody on the network"


def gather_ports(found):
    """[(pid, name, address, port)] to one row per program and port."""
    out = {}
    for pid, name, address, port in found:
        row = out.setdefault((pid, port), {"pid": pid, "port": port, "name": name, "at": []})
        if address not in row["at"]:
            row["at"].append(address)
    return sorted(out.values(), key=lambda r: (r["port"], r["pid"]))


def parse_lsof(text):
    """lsof -F pcn: p starts a program, c is its name, every n is one address. Odd letters come as \\x20."""
    found, pid, name = [], None, ""
    for ln in text.splitlines():
        kind, v = ln[:1], ln[1:]
        if kind == "p" and v.isdigit():
            pid, name = int(v), ""
        elif kind == "c":
            name = show(re.sub(rb"\\x([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), v.encode("utf-8")).decode("utf-8", "replace"))
        elif kind == "n" and pid is not None:
            host, port = split_address(v.split("->")[0])
            if host:
                found.append((pid, name, host, port))
    return gather_ports(found)


def parse_netstat(text, names):
    """Windows netstat -ano. The word for “listening” differs per language, the empty far end (0.0.0.0:0) doesn't."""
    found = []
    for ln in text.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[0].upper() == "TCP" and p[-1].isdigit() and p[2] in ("0.0.0.0:0", "[::]:0", "*:*", "*:0"):
            host, port = split_address(p[1])
            if host:
                found.append((int(p[-1]), names.get(int(p[-1]), ""), host, port))
    return gather_ports(found)


def parse_tasklist(text):
    """tasklist /fo csv /nh as {number: name}. Only the first two columns are read, the rest depends on the language."""
    return {int(r[1]): show(r[0]) for r in csv.reader(text.splitlines()) if len(r) >= 4 and r[1].isdigit()}


def listening():
    """Windows' own list of programs that wait for connections."""
    from readers.connections import table
    try:
        return gather_ports([(pid, "", at, port) for family in (2, 23) for pid, at, port, _, _, state in table(family) if state == 2])
    except (OSError, AttributeError, struct.error):
        return []


def ports():
    if WINDOWS:
        rows = listening() or parse_netstat(call([tool("netstat.exe"), "-ano"], 20)[1], parse_tasklist(call([tool("tasklist.exe"), "/fo", "csv", "/nh"], 20)[1]))
    else:
        code, text = call(["/usr/sbin/lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-FpcnL"], 20)
        if code is None:
            raise RuntimeError("That took too long. Press ctrl-r to try again")
        rows = parse_lsof(text)
    procs = processes()
    mine, by = family(procs), {p["pid"]: p for p in procs}
    for r in rows:
        p = by.get(r["pid"], {})
        r["name"], r["path"] = p.get("name") or r["name"] or "unknown", p.get("path", "")
        r["reach"], r["no"] = reach(r["at"]), refuse(r["pid"], r["name"], mine)
    return rows


class Ports(Later, ListScreen):
    def __init__(self, app):
        super().__init__(app, ["TOOLBOX", "PORTS"], [
            Col("PORT", lambda r: b(str(r["port"])), 6, ">"), Col("PROGRAM", lambda r: r["name"], 26), Col("WHO CAN REACH IT", lambda r: muted(r["reach"]) if r["reach"].startswith("only") else c(r["reach"], T.yellow), 25),
            Col("OFTEN USED FOR", lambda r: muted(USUAL.get(r["port"], "")))],  # the number is on the next screen
            ports, ident=lambda r: (r["pid"], r["port"]), refresh=5, on_open=self.manage, side=self.manage, loading="Looking for open ports…", empty="No program is waiting for connections.",
            summary=lambda _: [muted("Programs that wait for others to connect. ") + muted("A firewall can still keep the network out." if WINDOWS else "Programs that belong to macOS itself aren't listed.")])

    def manage(self, r):
        app, port = self.app, r["port"]
        host = "localhost" if any(only_here(a) or a in ("*", "0.0.0.0", "::") for a in r["at"]) else f"[{r['at'][0]}]" if ":" in r["at"][0] else r["at"][0]
        url = f"http://{host}:{port}"
        card = [b(f"Port {port}") + muted(f"   {r['name']}, number {r['pid']}"), muted("Can be reached by ") + r["reach"] + muted(f"   ({', '.join(r['at'])})"), muted(show(short(r["path"])))]
        app.push(ActionScreen(app, self.crumbs + [str(port)], card, [
            Action("", f"OPEN {url.upper()[7:]}", lambda _: app.toast("Opened in your browser" if tui.open_path(url) else "Couldn't open your browser", "info"), "in your browser, works when it's a website"),
            Action("", "STOP THE PROGRAM", lambda _: ask_to_stop(self, r), "it's part of the system" if r["no"] and "WRA1TH" not in r["no"] else "WRA1TH runs inside it" if r["no"] else "this frees the port", danger=True),
            Action("", "SHOW THE FILE", lambda _: reveal_program(app, r["path"])),
            Action("", "COPY THE DETAILS", lambda _: copy(app, f"Port {port}: {r['name']}, number {r['pid']}, can be reached by {r['reach']} ({', '.join(r['at'])})"))], parent=self, it=r))


# ═══════════════════════════════════════ what fills the disk ═══════════════════════════════════════

CLOUD = 0x441000  # Windows marks files that are only in OneDrive with one of these
RUNS = set("exe scr com pif bat cmd js jse vbs vbe wsf ps1 hta msi lnk jar reg cpl app command workflow scpt applescript pkg sh py".split())


def space(st):
    """What a file really takes on the disk."""
    if getattr(st, "st_file_attributes", 0) & CLOUD:
        return 0
    return st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size


class Totals:
    """What the Rust part counted, used like {folder: [size, files]}."""

    def __init__(self, count):
        self.of, self.less = count, {}

    def get(self, folder, other=None):
        got = None if self.less.get(folder) == "gone" else self.of.get(folder)[0]
        return other if got is None else [x - y for x, y in zip(got, self.less.get(folder, (0, 0)))]

    def __getitem__(self, folder):
        return self.get(folder, [0, 0])

    def add(self, folder, size, n):
        was = self.less.get(folder, (0, 0))
        if was != "gone":
            self.less[folder] = (was[0] - size, was[1] - n)

    def pop(self, folder, _=None):
        self.less[folder] = "gone"


class Sums(dict):
    """The same for a count in Python."""

    def add(self, folder, size, n):
        if folder in self:
            self[folder][0] += size
            self[folder][1] += n


class Scan:
    """Walks a folder once in the background. Every folder's total is kept, so going deeper is instant."""

    def __init__(self, root):
        self.root = os.path.abspath(str(root))
        self.shared = os.environ.get("SystemRoot", "C:\\Windows").lower()
        self.quick = fast.Disk(self.root, self.shared) if fast.lib() else None
        self.sizes, self.top, self.seen, self.twins = Totals(self.quick) if self.quick else Sums({self.root: [0, 0]}), [], set(), set()
        self.missed, self.done, self.halt, self.began, self.lock, self.gone = 0, False, False, time.time(), threading.Lock(), []
        self.dev = os.lstat(self.root).st_dev if not os.path.islink(self.root) else os.stat(self.root).st_dev

    def start(self):
        threading.Thread(target=self.walk, daemon=True).start()
        return self

    def stop(self):
        self.halt = True
        if self.quick:
            self.quick.stop()

    @property
    def denied(self):
        return self.quick.get(self.root)[1] if self.quick else self.missed

    def walk(self):
        if self.quick and self.quick.run():
            self.twins = set(self.quick.list(True)["twins"])
        else:
            self.quick, self.sizes = None, Sums({self.root: [0, 0]})
            self.slow()
        self.done = True

    def enter(self, path, st):
        """Whether a folder belongs to this walk: not on another drive, not a link in disguise, not only in the cloud."""
        if path == "/System/Volumes":  # the same files a second time
            return False
        if WINDOWS:
            return getattr(st, "st_reparse_tag", 0) not in (0xA0000003, 0xA000000C) and not st.st_file_attributes & 0x40000
        return st.st_dev == self.dev and not getattr(st, "st_flags", 0) & 0x40000000

    def slow(self):
        """The same count in Python."""
        stack = [self.root]
        while stack and not self.halt:
            folder, size, n = stack.pop(), 0, 0
            shared = WINDOWS and folder.lower().startswith(self.shared)  # Windows gives its own files several names, other folders hardly ever
            try:
                with os.scandir(folder) as entries:
                    for e in entries:
                        if self.halt:
                            break
                        try:
                            st = e.stat(follow_symlinks=False)
                            if stat.S_ISDIR(st.st_mode):
                                if self.enter(e.path, st):
                                    self.sizes[e.path] = [0, 0]
                                    stack.append(e.path)
                                continue
                            if stat.S_ISLNK(st.st_mode):
                                continue
                            if shared and st.st_size > 65536:  # only a much slower question tells how many names a file has
                                st = os.lstat(e.path)
                        except OSError:
                            self.missed += 1
                            continue
                        n += 1
                        if st.st_nlink > 1:
                            if (st.st_dev, st.st_ino) in self.seen:
                                self.twins.add(e.path)
                                continue
                            self.seen.add((st.st_dev, st.st_ino))
                        took = space(st)
                        size += took
                        if len(self.top) < 100 or took > self.top[0][0]:
                            with self.lock:
                                (heapq.heappush if len(self.top) < 100 else heapq.heapreplace)(self.top, (took, e.path))
            except OSError:
                self.missed += 1
            self.count(folder, size, n)

    def count(self, folder, size, n):
        """Add to a folder and everything above it."""
        while True:
            self.sizes.add(folder, size, n)
            up = os.path.dirname(folder)
            if folder == self.root or up == folder:
                return
            folder = up

    def biggest(self):
        if self.quick:
            self.top = [tuple(x) for x in self.quick.list()["top"]]
        with self.lock:
            top = sorted(self.top, reverse=True)
        return [{"path": p, "name": os.path.basename(p), "dir": False, "size": s, "n": 1} for s, p in top if not any(p == x or p.startswith(x + os.sep) for x in self.gone)]

    def listing(self, folder):
        """What's directly inside, biggest first."""
        out = []
        with os.scandir(folder) as entries:
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if stat.S_ISDIR(st.st_mode):
                    size, n = self.sizes.get(e.path, (None, 0))
                    out.append({"path": e.path, "name": e.name, "dir": True, "size": size, "n": n})
                else:
                    twin = e.path in self.twins
                    out.append({"path": e.path, "name": e.name, "dir": False, "size": 0 if twin else space(st), "n": 1, "twin": twin})
        return sorted(out, key=lambda r: (-(r["size"] or 0), r["name"].lower()))

    def forget(self, r):
        """Something went to the Trash."""
        path = r["path"]
        size, n = self.sizes.get(path, [0, 0]) if r["dir"] else (r["size"], 1)
        self.count(os.path.dirname(path), -size, -n)
        self.sizes.pop(path, None)
        self.gone.append(path.rstrip(os.sep))


def off_limits(path, home=None, windows=WINDOWS):
    """Why something shouldn't go to the Trash, or nothing when it may."""
    sep, low = ("\\", str(path).rstrip("\\").lower()) if windows else ("/", str(path).rstrip("/").lower())
    home = str(home or Path.home()).rstrip(sep).lower()
    own = str(Path(__file__).resolve().parent).lower()
    inside = lambda p: low == p or low.startswith(p + sep)
    if home == low or home.startswith(low + sep):
        return "Everything you have is in there"
    if inside(own) or own.startswith(low + sep):
        return "WRA1TH itself is in there"
    if windows:
        if re.fullmatch(r"[a-z]:", low) or re.match(r"[a-z]:\\(windows|program files|program files \(x86\)|programdata|\$recycle\.bin|system volume information|recovery|boot|efi|users)(\\|$)", low) and not low.startswith(home + sep) or re.match(r"[a-z]:\\(pagefile|hiberfil|swapfile)\.sys$", low):
            return "Windows needs this"
        mine = {"appdata", "appdata\\local", "appdata\\roaming", "appdata\\locallow"}
    else:
        if re.match(r"/(system|library|usr|bin|sbin|etc|dev|cores|private/etc|private/var/(db|vm|root)|users/shared)(/|$)", low) or low in ("/applications", "/volumes", "/private", "/private/var", "/private/tmp", "/opt", "/users"):
            return "macOS needs this"
        if re.fullmatch(r"/volumes/[^/]+", low):
            return "That's a whole drive"
        mine = {"library", "library/application support", "library/keychains", "library/preferences", "library/mobile documents", ".ssh", ".trash"}
    return "This folder is part of how your account works" if low[len(home) + 1:] in mine | {"desktop", "documents", "downloads", "pictures", "music", "movies", "videos", "onedrive"} and low.startswith(home + sep) else ""


def bin_room(path):
    """Windows: the biggest thing the Recycle Bin takes, in bytes. Anything bigger would be deleted for good without a word."""
    import ctypes
    import winreg
    if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(os.path.splitdrive(str(path))[0] + "\\")) != 3:
        return 0  # sticks and network drives have no Recycle Bin
    caps = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume") as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                with winreg.OpenKey(k, winreg.EnumKey(k, i)) as v:
                    try:
                        off = winreg.QueryValueEx(v, "NukeOnDelete")[0]
                    except OSError:
                        off = 0
                    caps.append(0 if off else winreg.QueryValueEx(v, "MaxCapacity")[0] * 2 ** 20)
    except OSError:
        pass
    return min(caps) if caps else 10 ** 9


def ask_to_trash(screen, scan, r):
    app, name = screen.app, show(r["name"])
    why = off_limits(r["path"])
    if why:
        app.toast(f"{why}, so it stays", "info")
        return

    def work():
        if WINDOWS and (r["size"] or 0) > bin_room(r["path"]):
            return "The Recycle Bin can't hold that, Windows would delete it for good. Use SHOW IT instead", "err"
        good, words = tui.move_to_trash([r["path"]])
        if good and os.path.lexists(r["path"]):
            good, words = False, "It's still there"
        if not good:
            return show(words) or f"Couldn't move it to the {BIN}", "err"
        scan.forget(r)
        return f"Moved to the {BIN}", "ok"
    size = human_size(r["size"]) if r["size"] is not None else "unknown size"
    app.push(confirm(app, "What fills the disk", f"Move “{tui.fit(name, 60, pad=False)}” to the {BIN}?   {size}", lambda: (app.pop_to(screen), job(screen, work)), default=False, crumbs=screen.crumbs,
                     note=(f"{plural(r['n'], 'file')} inside go with it. " if r["dir"] else "") + f"You can put it back from the {BIN}. The space is free when you empty it."))


def manage_path(screen, scan, r):
    app, path = screen.app, r["path"]

    def open_it(_):
        go = lambda: app.toast("Opened" if tui.open_path(path) else "Couldn't open it", "info")
        if Path(path).suffix.lower().lstrip(".") in RUNS or not WINDOWS and not r["dir"] and os.access(path, os.X_OK):
            app.push(confirm(app, "Open", f"Start “{show(r['name'])}”?", go, default=False, crumbs=screen.crumbs, note="This is a program. Opening it runs it."))
        else:
            go()
    rows = [Action("", "GO INTO IT", lambda _: (app.pop(), screen.go(r)) and None)] if r["dir"] and r["size"] is not None and hasattr(screen, "go") else []
    rows += [Action("", "OPEN", open_it), Action("", "SHOW IT", lambda _: tui.reveal(path) and None, "in Explorer" if WINDOWS else "in Finder"), Action("", "COPY WHERE IT IS", lambda _: copy(app, show(path))),
             None if r["dir"] else Action("", "CHECK THIS FILE", lambda _: app.push(CheckFile(app, path)), "what it is and who made it"),
             Action("", f"MOVE TO THE {BIN.upper()}", lambda _: ask_to_trash(screen, scan, r), "asks first", danger=True)]
    app.push(ActionScreen(app, screen.crumbs[:2] + [show(r["name"])], [b(show(r["name"])) + muted(f"   {human_size(r['size'])}" + (f" in {plural(r['n'], 'file')}" if r["dir"] else "")), muted(show(short(path)))], rows, parent=screen, it=r))


class Folder(ListScreen):
    """One folder, biggest things first, with totals that grow while the walk goes on."""

    def __init__(self, app, scan, path, owner=False):
        self.scan, self.path, self.owner = scan, path, owner
        self.TOP = {"path": "+top", "name": "The 100 biggest files", "dir": False, "size": None, "n": 0}
        mine = lambda r: r is not self.TOP
        super().__init__(app, ["TOOLBOX", "DISK", show(os.path.basename(path) or path)], [
            Col("NAME", lambda r: (accent("▸ ") if r["dir"] else "  ") + show(r["name"]) if mine(r) else accent("+ " + r["name"])),
            Col("", lambda r: bar(r["size"] / self.total, 16, T.accent) if mine(r) and r["size"] else "", 16), Col("SIZE", lambda r: ("" if not mine(r) else muted("—") if r["size"] is None else human_size(r["size"]) if r["n"] or scan.done else muted("…")), 9, ">"),
            Col("FILES", lambda r: muted(f"{r['n']:,}" if r["n"] or scan.done else "") if r["dir"] and r["size"] is not None else muted("not counted") if r["dir"] else muted("counted elsewhere") if r.get("twin") else "", 22)],
            self.get, ident=lambda r: r["path"], refresh=1, on_open=self.enter, side=lambda r: manage_path(self, scan, r) if mine(r) else self.enter(r), summary=self.about, empty="This folder is empty.",
            extra_keys={"tab": lambda r: self.enter(self.TOP)}, hints=[("tab", "biggest files")], loading="Looking inside…")

    @property
    def total(self):
        return max(1, self.scan.sizes.get(self.path, (1, 0))[0])

    def animating(self):
        return super().animating() or not self.scan.done

    def about(self, _):
        size, n = self.scan.sizes.get(self.path, (0, 0))
        left = f"{b(human_size(size))} {muted('in ' + plural(n, 'file').replace(str(n), f'{n:,}'))}"
        return [muted(show(short(self.path))), left + ("" if self.scan.done else "   " + accent(tui.spinner()) + muted(" still counting")) + (muted(f"   {plural(self.scan.denied, 'place')} couldn't be read") if self.scan.denied else "")]

    def get(self):
        was = self.scan.done
        try:
            rows = self.scan.listing(self.path)
        except PermissionError:
            raise RuntimeError("The computer won't let WRA1TH read this folder")
        except OSError:
            raise RuntimeError("This folder isn't there any more")
        self.refresh = 0 if was else 1
        return [self.TOP] + rows if rows else []

    def tick(self):
        if not self.refresh and not self.scan.done:
            self.refresh = 1
        super().tick()

    def go(self, r):
        self.app.push(Folder(self.app, self.scan, r["path"]))

    def enter(self, r):
        if r is self.TOP:
            self.app.push(Biggest(self.app, self.scan))
        elif r["dir"] and r["size"] is None:
            self.app.toast("That's on another drive or only in the cloud, so it isn't counted", "info")
        elif r["dir"]:
            self.go(r)
        else:
            manage_path(self, self.scan, r)

    def on_show(self):
        self.reload()

    def on_leave(self):
        if self.owner:
            self.scan.stop()


class Biggest(ListScreen):
    def __init__(self, app, scan):
        self.scan = scan
        super().__init__(app, ["TOOLBOX", "DISK", "BIGGEST FILES"], [Col("SIZE", lambda r: b(human_size(r["size"])), 9, ">"), Col("FILE", lambda r: show(r["name"]), 38), Col("FOLDER", lambda r: muted(show(short(os.path.dirname(r["path"])))))],
                         self.get, ident=lambda r: r["path"], refresh=1, on_open=lambda r: manage_path(self, scan, r), side=lambda r: manage_path(self, scan, r), empty="No files found.",
                         summary=lambda _: [muted(f"The 100 biggest files in {show(short(scan.root))}") + ("" if scan.done else "   " + accent(tui.spinner()) + muted(" still looking"))])

    def get(self):
        self.refresh = 0 if self.scan.done else 1
        return self.scan.biggest()

    def animating(self):
        return super().animating() or not self.scan.done


class Disk(DashScreen):
    """Free space per drive, and which folder to look into."""

    def __init__(self, app):
        self.drives = []
        super().__init__(app, ["TOOLBOX", "DISK"], self.look, actions=self.acts, loading="Looking for drives…")

    def look(self, w):
        found, out = [] if WINDOWS else [{"path": Path("/"), "name": "This Mac"}], []
        found += [d for d in system.drives() if not system.is_device(d["path"])]
        self.drives = found
        self.rebuild_menu()
        for d in found:
            try:
                use = shutil.disk_usage(d["path"])
            except OSError:
                continue
            frac = 1 - use.free / max(1, use.total)
            out.append(tui.fit(b(show(d["name"])), 22) + bar(frac, 24) + f"  {b(human_size(use.free))} " + muted(f"free of {human_size(use.total)}"))
        return out + ["", muted("Pick where to look. It can take a minute or two, and you can look around while it counts.")]

    def acts(self):
        home = Path.home()
        rows = [Action("", "YOUR OWN FILES", lambda _: self.go(home), short(home)), Action("", "DOWNLOADS", lambda _: self.go(home / "Downloads"), "often full of things you forgot") if (home / "Downloads").is_dir() else None]
        rows += [Action("", ("ALL OF " if i == 0 else "") + show(d["name"]).upper(), lambda _, d=d: self.go(d["path"]), "the whole drive") for i, d in enumerate(self.drives)]
        return rows + [Action("", "ANOTHER FOLDER", lambda _: self.type_one(), "drag it in or type where it is")]

    def type_one(self, start=""):
        self.app.push(ask(self.app, "What fills the disk", "Which folder?", lambda v: self.go(one_path(v)), placeholder="~/Pictures", default=start, crumbs=self.crumbs, note="Drag a folder here, or type where it is.",
                          validate=lambda v, _: None if os.path.isdir(one_path(v)) else "There's no folder there"))

    def dropped(self, text):
        self.type_one(text)

    def key(self, k):
        if k in ("/", "~", "'", '"'):
            self.type_one(k)
        else:
            super().key(k)

    def go(self, path):
        path = os.path.realpath(str(path))
        try:
            scan = Scan(path).start()
        except OSError:
            self.app.toast("That folder isn't there any more", "err")
            return
        self.app.push(Folder(self.app, scan, scan.root, owner=True))


# ═══════════════════════════════════════ network ═══════════════════════════════════════

TUNNEL = re.compile(r"(?i)\bvpn\b|wireguard|wintun|openvpn|tap-windows|tailscale|zerotier|nordlynx|anyconnect|fortinet|globalprotect|pangp|proton|mullvad|warp")
NET_WINDOWS = ("$a=@([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()|Where-Object{$_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'}|ForEach-Object{$p=$_.GetIPProperties();"
               "[pscustomobject]@{Name=$_.Name;About=$_.Description;Type=[int]$_.NetworkInterfaceType;Ip=@($p.UnicastAddresses|ForEach-Object{$_.Address.ToString()});"
               "Router=@($p.GatewayAddresses|ForEach-Object{$_.Address.ToString()});Dns=@($p.DnsAddresses|ForEach-Object{$_.ToString()})}});ConvertTo-Json -Compress -Depth 4 -InputObject $a")


def real_ip(text):
    """The address without its zone, or nothing when it isn't one worth showing."""
    try:
        ip = ipaddress.ip_address(str(text).split("%")[0])
    except ValueError:
        return ""
    return "" if ip.is_loopback or ip.is_unspecified or ip.is_link_local and ip.version == 6 or str(ip).startswith("fec0:") else str(ip)


def parse_ifconfig(text):
    """{en0: [addresses]}, without the ones that only exist inside the computer"""
    out, name = {}, ""
    for ln in text.splitlines():
        m = re.match(r"([a-z]+[a-z0-9]*): flags=", ln)
        if m:
            name = m[1]
        m = re.match(r"\s+inet6? (\S+)", ln)
        if m and name and real_ip(m[1]) and "temporary" not in ln and "deprecated" not in ln:
            out.setdefault(name, []).append(real_ip(m[1]))
    return out


def parse_route(text):
    """(router, card) from route -n get default"""
    get = lambda k: next(iter(re.findall(rf"(?m)^\s*{k}: (\S+)", text)), "")
    return real_ip(get("gateway")), get("interface")


def parse_scutil_dns(text):
    """Only the first resolver: the others are for special names."""
    return list(dict.fromkeys(re.findall(r"nameserver\[\d+\] : (\S+)", text.split("resolver #2")[0])))


def parse_hardware(text):
    return {m[2]: m[1] for m in re.finditer(r"Hardware Port: (.+)\nDevice: (\S+)", text)}


def parse_vpn(text, cards=(), card=""):
    """The connected VPNs by name, or a guess from the kind of card the traffic goes through."""
    names = re.findall(r'(?m)^\*?\s*\(Connected\).*?"([^"]+)"', text)
    if names:
        return "on: " + ", ".join(show(n) for n in names)
    tunnel = [x for x in [card, *cards] if re.match(r"(utun|ppp|ipsec|tun|tap|wg)\d*$", x or "")]
    return "on" if tunnel else ""


def parse_wlan(text):
    """netsh wlan show interfaces: SSID is SSID in every language"""
    m = re.search(r"(?m)^\s*SSID\s*:\s*(.+?)\s*$", text)
    return show(m[1]) if m else ""


def parse_windows_network(text):
    """The same facts as on a Mac. Types: 71 is Wi-Fi, 23 a dialled connection, 131 a tunnel."""
    cards, router, dns, vpn, wifi = [], "", [], [], False
    listed = lambda v: [v] if isinstance(v, str) else [x for x in v or [] if isinstance(x, str)]
    for x in json_rows(text):
        about, kind = f"{x.get('Name')} {x.get('About')}", x.get("Type")
        if re.search(r"(?i)teredo|isatap|6to4", about):
            continue
        ips, way = [i for i in map(real_ip, listed(x.get("Ip"))) if i], [i for i in map(real_ip, listed(x.get("Router"))) if i]
        if not ips:
            continue
        cards.append({"name": show(x.get("Name")), "ips": sorted(ips, key=lambda i: ":" in i)})
        wifi |= kind == 71
        if kind in (23, 131) or TUNNEL.search(about):
            vpn.append(show(x.get("Name")))
        if way and (not router or ":" in router and ":" not in way[0]):
            router, dns = sorted(way, key=lambda i: ":" in i)[0], [i for i in map(real_ip, listed(x.get("Dns"))) if i] or dns
    return {"cards": cards, "router": router, "dns": dns, "wifi": "" if wifi else None, "vpn": "on: " + ", ".join(vpn) if vpn else "", "linked": bool(router or cards)}


def network():
    """cards, router, dns, wifi (None: not in use, empty: the name is hidden), vpn"""
    if WINDOWS:
        facts = parse_windows_network(power(NET_WINDOWS))
        if facts["wifi"] is not None:
            facts["wifi"] = parse_wlan(call([tool("netsh.exe"), "wlan", "show", "interfaces"])[1])
        return facts
    ips, (router, card) = parse_ifconfig(call(["/sbin/ifconfig", "-a"])[1]), parse_route(call(["/sbin/route", "-n", "get", "default"], 5)[1])
    ports_, wifi = parse_hardware(call(["/usr/sbin/networksetup", "-listallhardwareports"])[1]), None
    radio = next((d for d, n in ports_.items() if n in ("Wi-Fi", "AirPort")), "")
    if radio and ips.get(radio):
        name = re.search(r"(?m)^\s*SSID : (.+)$", call(["/usr/sbin/ipconfig", "getsummary", radio], 5)[1])
        wifi = show(name[1]) if name and "redacted" not in name[1] else ""
    tunnels = [n for n, a in ips.items() if any(":" not in i for i in a)]
    cards = [{"name": ports_.get(n) or ("VPN" if re.match(r"utun|ppp|ipsec", n) else n), "ips": sorted(a, key=lambda i: ":" in i)} for n, a in sorted(ips.items(), key=lambda x: x[0] != card)]
    return {"cards": cards, "router": router, "dns": parse_scutil_dns(call(["/usr/sbin/scutil", "--dns"], 5)[1]), "wifi": wifi, "vpn": parse_vpn(call(["/usr/sbin/scutil", "--nc", "list"], 5)[1], tunnels, card), "linked": bool(card)}


def ping(address):
    """True, False, or None when there's nothing to ask"""
    try:
        if ipaddress.ip_address(address).version != 4:
            return None
    except ValueError:
        return None
    if WINDOWS:  # “unreachable” counts as an answer for ping itself, so look for the one word that's the same in every language
        return "TTL=" in call([tool("ping.exe"), "-n", "2", "-w", "1500", address], 10)[1].upper()
    return call(["/sbin/ping", "-n", "-c", "2", "-t", "4", address], 8)[0] == 0


def knock(host, port, timeout=4):
    """(seconds it took or None, the first line the other side says)"""
    began = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            took = time.time() - began
            s.settimeout(1.5)
            try:
                return took, show(s.recv(120).split(b"\n")[0].decode("latin-1")).strip()
            except OSError:
                return took, ""
    except (OSError, UnicodeError):
        return None, ""


def resolves(name="example.com", timeout=6):
    got = []

    def work():
        try:
            got.extend(socket.getaddrinfo(name, 80))
        except (OSError, UnicodeError):
            pass
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return bool(got)


def where_it_breaks(linked, router, internet, names):
    """(works, what's wrong in a sentence, what to try)"""
    if internet and names:
        return True, "Everything works.", "" if router is not False else "Your router ignores the test, which is normal for some."
    if names:
        return True, "The internet works.", "Something on this network blocks the test to 1.1.1.1, which is common at work and in schools."
    if internet:
        return False, "The internet works, but names like example.com can't be looked up.", "Try CLEAR THE DNS MEMORY, then restart the router. A VPN that's half on can cause this too."
    if not linked:
        return False, "This computer isn't connected to any network.", "Turn on Wi-Fi, or plug in the network cable."
    if router is False:
        return False, "The router doesn't answer, so it breaks between this computer and the router.", "Turn Wi-Fi off and on, move closer, or restart the router."
    return False, "The router works, but it has no internet." if router else "There's a connection, but no internet.", "Restart the router. If that doesn't help, the problem is most likely at your internet provider."


def check_connection(screen):
    steps = []

    def say(name, state, note=""):
        steps.append((ok if state else bad if state is False else lambda t: muted("• ") + t)(tui.fit(name, 34) + muted(note)))
        screen.lines = list(steps)
        screen.app.dirty = True
    facts = network()
    say("Connected to a network", facts["linked"], facts["wifi"] or "")
    router = ping(facts["router"])
    say("The router answers", router, facts["router"] if router is not None else "its address isn't known")
    internet = ping("1.1.1.1") or knock("1.1.1.1", 443)[0] is not None
    say("The internet answers", internet, "1.1.1.1, run by Cloudflare")
    names = resolves()
    say("Names can be looked up", names, "example.com")
    return steps, where_it_breaks(facts["linked"], router, internet, names)


def connection_lines(result, w):
    steps, (good, words, hint) = result
    return steps + ["", b(words) if good else c(words, T.yellow)] + [muted(x) for x in tui.wrap(hint, w - 8) if hint]


def parse_quality(text):
    """networkQuality -c: (download, upload) in bits per second, and the delay in milliseconds"""
    try:
        d = json.loads(text[text.index("{"):])
        return float(d.get("dl_throughput") or 0), float(d.get("ul_throughput") or 0), float(d.get("base_rtt") or 0)
    except (ValueError, TypeError):
        return None


def download_speed(url, screen=None, limit=40):
    """Bits per second, measured from the first byte on."""
    got, early, began, last = 0, 0, None, 0
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=15) as r:
        while True:
            block = r.read(1 << 16)
            now = time.time()
            if began is None:
                began, early = now, len(block)  # this part came in before the clock started
            got += len(block)
            if not block or now - began > limit or screen and screen.left:
                break
            if screen and now - last > 0.3:
                last = now
                screen.lines = [accent(tui.spinner()) + f" {got / 10 ** 6:.0f} MB so far"]
                screen.app.dirty = True
    if got <= early:
        raise RuntimeError("Nothing came in")
    return (got - early) * 8 / max(0.001, now - began)


SPEED_URL = "https://speed.cloudflare.com/__down?bytes=25000000"


def speed_test(screen):
    if WINDOWS:
        try:
            return download_speed(SPEED_URL, screen), 0, 0
        except Exception as e:
            raise RuntimeError("Couldn't reach speed.cloudflare.com. Try CHECK THE CONNECTION") from e
    try:
        screen.proc = subprocess.Popen(["/usr/bin/networkQuality", "-c"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        raise RuntimeError("This Mac has no built-in speed test, that came with macOS 12")
    try:
        text = screen.proc.communicate(timeout=90)[0].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        screen.proc.kill()
        raise RuntimeError("The test took too long")
    got = parse_quality(text)
    if not got or not got[0]:
        raise RuntimeError("The test didn't work. Try CHECK THE CONNECTION")
    return got


def speed_words(mbit):
    return ("Very fast. Big downloads and several films at once are no problem." if mbit >= 200 else "Fast enough for a whole family streaming at once." if mbit >= 50 else
            "Fine for films and video calls, big downloads take a while." if mbit >= 15 else "Enough for web pages and one video." if mbit >= 4 else "Slow. Even web pages will take their time.")


def speed_lines(result, w):
    down, up, delay = result
    row = lambda name, v: tui.fit(name, 12) + b(tui.rjust(f"{v / 10 ** 6:.0f}" if v >= 10 ** 7 else f"{v / 10 ** 6:.1f}", 6)) + muted(" Mbit/s") + tui.rjust(f"{v / 8 / 10 ** 6:.1f}", 9) + muted(" MB/s")
    return [row("Download", down)] + ([row("Upload", up)] if up else []) + ([tui.fit("Delay", 12) + b(tui.rjust(f"{delay:.0f}", 6)) + muted(" ms")] if delay else []) + \
        ["", speed_words(down / 10 ** 6), muted("Mbit/s is what providers advertise, MB/s is what you see when something downloads.")]


ADDRESS_SITE = "api.ipify.org"


def public_address(screen=None):
    text = call([tool("curl.exe") if WINDOWS else "/usr/bin/curl", "-q", "-fsS", "--max-time", "10", f"https://{ADDRESS_SITE}"], 14)[1].strip()
    if not real_ip(text):
        raise RuntimeError(f"{ADDRESS_SITE} didn't answer. Try CHECK THE CONNECTION")
    return real_ip(text)


class Network(DashScreen):
    def __init__(self, app):
        super().__init__(app, ["TOOLBOX", "NETWORK"], self.look, actions=self.acts, loading="Looking at the network…")

    def look(self, w):
        f = network()
        row = lambda name, v: tui.fit(muted(name), 16) + v
        out = [row("Wi-Fi name", b(f["wifi"]) if f["wifi"] else muted("connected, but the computer won't say the name"))] if f["wifi"] is not None else []
        for card in f["cards"]:
            out.append(row(card["name"], b(card["ips"][0]) + (muted("  and " + card["ips"][1]) if len(card["ips"]) > 1 else "")))
        if not f["cards"]:
            out.append(bad("Not connected to any network"))
        return out + [row("Router", f["router"] or muted("not known")), row("DNS servers", ", ".join(f["dns"][:4]) or muted("not known")), row("VPN", f["vpn"] or muted("off, as far as the computer knows"))]

    def acts(self):
        app, at = self.app, self.crumbs

        def address(_):
            app.push(Once(app, at + ["PUBLIC ADDRESS"], public_address, lambda ip, w: [b(ip), "", muted("This is the address websites see. It belongs to your router or VPN and can change.")], f"Asking {ADDRESS_SITE}…",
                          actions=lambda screen: [Action("", "COPY IT", lambda _: copy(app, screen.result))]))

        def flush(_):
            def go():
                if WINDOWS:
                    job(self, lambda: ("The DNS memory is empty again", "ok") if call([tool("ipconfig.exe"), "/flushdns"])[0] == 0 else ("Windows didn't want to do that", "err"))
                else:
                    good, why = terminals.launch("sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder", "Clear the DNS memory")
                    app.toast("Type your Mac password in the new window" if good else why, "info" if good else "err")
            app.push(confirm(app, "Network", "Clear the DNS memory?", go, default=False, crumbs=at, note="The computer forgets which address belongs to which website and looks it up again. Nothing else changes." + ("" if WINDOWS else " macOS asks for your password in a new window.")))
        return [Action("", "CHECK THE CONNECTION", lambda _: app.push(Once(app, at + ["CHECK"], check_connection, connection_lines, "Checking, this takes a few seconds…")), "finds where it breaks, asks your router, 1.1.1.1 and your DNS server"),
                Action("", "SPEED TEST", lambda _: app.push(Once(app, at + ["SPEED TEST"], speed_test, speed_lines, "Measuring, about 20 seconds…")), "downloads 25 MB from speed.cloudflare.com" if WINDOWS else "uses Apple's servers, and can take 500 MB or more on a fast line"),
                Action("", "MY PUBLIC ADDRESS", address, f"asks the website {ADDRESS_SITE}"),
                Action("", "CLEAR THE DNS MEMORY", flush, "helps when a website moved or won't load")]


# ═══════════════════════════════════════ check a file ═══════════════════════════════════════

HIDDEN = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200e\u200f"
HARMLESS = "pdf docx? xlsx? pptx? rtf txt csv jpe?g png gif heic webp mp3 mp4 mov avi wav zip rar 7z"
DOUBLE = re.compile(r"\.(" + "|".join(HARMLESS.split()) + r")[\s_]*\.(" + "|".join(sorted(RUNS)) + r")$", re.I)
CLAIMED = {}  # ending: the groups that use it
for _group, _ends in [(m[3], m[4]) for m in MAGIC] + [(m[1], m[2]) for m in ISO.values()] + [("doc", m[1]) for m in OFFICE.values()] + [("image", "webp"), ("media", "wav avi mp4 m4v mov mp3")]:
    for _e in _ends.split():
        CLAIMED.setdefault(_e, set()).add(_group)
GROUPS = {"image": "a picture", "doc": "a document", "media": "sound or video", "archive": "an archive"}


def disguise(name, kind, group, ends):
    """[(level, sentence)] about a name that says something else than the content. level: bad or odd"""
    out, ext = [], Path(name).suffix.lower().lstrip(".")
    if any(ch in HIDDEN for ch in name):
        out.append(("bad", "The name has invisible characters in it, a trick to hide the real ending."))
    two = DOUBLE.search(name)
    if two:
        out.append(("bad", f"The name has two endings. The last one counts, so it isn't a .{two[1].lower()} but a program (.{ext})."))
    elif re.search(r"\s{5,}\.\w+$", name):
        out.append(("bad", "The name has a long gap before the real ending, so you'd miss it."))
    claims = CLAIMED.get(ext, set()) & set(GROUPS)
    if ext and ext not in ends.split() and claims and group != "other":
        what = GROUPS[sorted(claims)[0]]
        if group == "program":
            out.append(("bad", f"It's named like {what}, but it's really a program ({kind})."))
        elif ends or group == "text" and ext not in ("ai", "doc", "db", "msg"):
            out.append(("odd", f"The ending .{ext} says {what}, but the content is: {kind}."))
    return out


def parse_codesign(text, verified, apple):
    """What codesign -dv said, plus whether the check passed and whether Apple vouches for the maker."""
    if "not signed at all" in text:
        return {"state": "none", "who": ""}
    who = next(iter(re.findall(r"(?m)^Authority=(.+)$", text)), "")
    if verified is False:
        return {"state": "changed", "who": ""}
    if not who or re.search(r"(?m)^Signature=adhoc", text):
        return {"state": "none" if "Signature=adhoc" in text else "unknown", "who": ""}
    if not apple:
        return {"state": "own", "who": show(who)}
    maker = re.match(r"(?:Developer ID Application|Developer ID Installer|Apple Development|Apple Distribution|3rd Party Mac Developer \w+|Mac Developer): (.+?)(?: \([A-Z0-9]{10}\))?$", who)
    return {"state": "known", "who": show(maker[1]) if maker else "the App Store" if "Application Signing" in who else "Apple"}


def parse_authenticode(text):
    """Status as a number, because the words differ per language: 0 good, 2 not signed, 3 changed, 4 not trusted."""
    x = next(iter(json_rows(text)), {})
    m = re.search(r'(?:^|,\s*)(?:CN|O)=("(?:[^"]|"")*"|[^,]+)', x.get("Signer") or "")
    who = show(m[1].strip('"').replace('""', '"')) if m else ""
    if x.get("Status") == 0 and not who:  # good, but from nobody: the check itself didn't work
        return {"state": "unknown", "who": ""}
    return {"state": {0: "known", 2: "none", 3: "changed", 4: "own"}.get(x.get("Status"), "own" if who else "unknown"), "who": who}


def signature(path):
    if WINDOWS:
        return parse_authenticode(power("$s=Get-AuthenticodeSignature -LiteralPath $env:WRA1TH_FILE;ConvertTo-Json -Compress -InputObject ([pscustomobject]@{Status=$(if($s){[int]$s.Status}else{-1});Signer=[string]$s.SignerCertificate.Subject})", {"WRA1TH_FILE": str(path)}, 60))
    path = str(path)
    if path.lower().endswith(".pkg"):
        code, text = call(["/usr/sbin/pkgutil", "--check-signature", path], 60)
        m = re.search(r"(?m)^\s*1\. (?:Developer ID Installer: )?(.+?)(?: \([A-Z0-9]{10}\))?$", text)
        good = bool(re.search(r"issued by Apple|signed by a certificate trusted|signed Apple Software", text))
        return {"state": ("known" if good else "own") if code == 0 and m else "none" if "no signature" in text else "unknown", "who": show(m[1]) if m else ""}
    text = call(["/usr/bin/codesign", "-dv", "--verbose=2", path], 30)[1]
    code = call(["/usr/bin/codesign", "--verify", path], 90)[0] if "not signed at all" not in text else 1
    return parse_codesign(text, None if code is None else code == 0, code == 0 and call(["/usr/bin/codesign", "--verify", "-R=anchor apple generic", path], 90)[0] == 0)


def parse_zone(text):
    """The note Windows glues to a download: which site it came from."""
    get = lambda k: next(iter(re.findall(rf"(?mi)^{k}=(.+?)\s*$", text)), "")
    where = {"0": "this computer", "1": "the local network", "2": "a trusted site", "3": "the internet", "4": "a site Windows distrusts"}.get(get("ZoneId"), "")
    return [(a, show(v)) for a, v in (("Downloaded from", get("HostUrl")), ("Found on page", get("ReferrerUrl")), ("Came from", where)) if v and v != "about:internet"]


def came_from(path):
    if WINDOWS:
        try:
            with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as f:
                return parse_zone(f.read(20000))
        except OSError:
            return []
    from readers.inspect_files import origin
    return [(a, show(v)) for a, v in origin(path)]


def only_in_cloud(st):
    return bool(getattr(st, "st_file_attributes", 0) & CLOUD or getattr(st, "st_flags", 0) & 0x40000000)


def look_at(path):
    """Everything about one file. It's only read, never opened or started."""
    path = Path(path)
    st = path.stat()
    out = {"path": path, "name": path.name, "size": st.st_size, "warn": [], "sha": "", "sig": None, "from": came_from(path), "born": getattr(st, "st_birthtime", st.st_ctime if WINDOWS else None), "changed": st.st_mtime, "cloud": False, "app": False}
    main = path
    if path.is_dir():
        with open(path / "Contents" / "Info.plist", "rb") as f:
            main = path / "Contents" / "MacOS" / os.path.basename(str(plistlib.load(f).get("CFBundleExecutable") or path.stem))
        out.update(app=True, size=sum(f.lstat().st_size for f in path.rglob("*") if not f.is_symlink() and f.is_file()), type="Mac app", group="program", program=True)
        out["warn"] = disguise(path.name, "Mac app", "program", "app")
    elif only_in_cloud(os.stat(path)):
        return {**out, "cloud": True, "type": "", "group": "other", "program": False}
    else:
        with open(path, "rb") as f:  # says no here when it can't be read
            first, names = f.read(8192), None
        if first[:4] == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(path) as z:
                    names = z.namelist()
            except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
                pass
        kind, group, ends = identify(first, names)
        ext = path.suffix.lower().lstrip(".")
        out.update(type=kind, group=group, program=group == "program" or ext in RUNS and group in ("text", "other", "doc", "archive"))
        out["warn"] = disguise(path.name, kind, group, ends)
        if any(n.lower().endswith("vbaproject.bin") for n in names or ()):
            out["warn"].append(("odd", "The document has small programs inside (macros). Don't allow them unless you know the sender."))
    if main.stat().st_size <= MAX_HASH:
        out["sha"] = sha256(main)
    if out["program"]:
        out["sig"] = signature(path) if WINDOWS or out["type"] != "Windows program" else {"state": "windows", "who": ""}
    return out


def sign_words(sig):
    return {"known": f"{sig['who']}, and it's unchanged since", "own": f"“{sig['who']}”, but nobody trustworthy confirms that name", "none": "nobody", "changed": "changed after it was signed",
            "unknown": "couldn't be checked", "windows": "only a Windows computer can check that"}[sig["state"]]


def verdict(f):
    """One honest sentence. It never says a file is safe, because nobody can know that."""
    state = (f["sig"] or {}).get("state")
    if f["cloud"]:
        return "odd", "This file is only in the cloud. Open its folder and download it first, then check it again."
    if any(level == "bad" for level, _ in f["warn"]):
        return "bad", "This file pretends to be something it isn't. Don't open it."
    if state == "changed":
        return "bad", "Somebody or something changed this program after it was signed. Don't open it."
    if f["warn"]:
        return "odd", "Something doesn't add up. It can be a mistake, but be sure who sent it before you open it."
    if state == "known":
        return "fine", f"Nothing odd. You know who made it ({f['sig']['who']}), but that doesn't prove it's safe."
    if f["program"]:
        return "odd", "This is a program and nothing proves who made it. Only open it if you trust where it came from."
    return "fine", "Nothing odd, but that doesn't prove it's safe."


def parse_spctl(text):
    if re.search(r"(?m): accepted", text):
        return "macOS would open it: " + ("Apple checked it for known malware" if "Notarized" in text else "it's from Apple or the App Store" if re.search(r"source=(Apple|Mac App)", text) else "it's accepted")
    return "macOS would stop it, because it doesn't know or trust the maker" if "rejected" in text else "macOS didn't give an answer"


def file_problem(text):
    """Why a typed path can't be checked, or nothing."""
    p = Path(one_path(text)) if text else None
    if not p or not p.exists():
        return "There's no file there"
    if p.is_dir() and not (p / "Contents" / "Info.plist").is_file():
        return "That's a folder, pick a file in it"
    return None if p.is_dir() or p.is_file() else "That isn't a normal file"


class CheckFile(Once):
    def __init__(self, app, path):
        self.path, self.trust = Path(path), ""
        super().__init__(app, ["TOOLBOX", "CHECK A FILE", show(self.path.name)], self.work_on, self.draw, "Reading the file, big ones take a moment…", self.acts)

    def work_on(self, _):
        try:
            return look_at(self.path)
        except PermissionError:
            raise RuntimeError("The computer won't let WRA1TH read this file")
        except (OSError, ValueError, plistlib.InvalidFileException):
            raise RuntimeError("This file can't be read")

    def draw(self, f, w):
        row = lambda name, v: tui.fit(muted(name), 18) + v
        day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""
        level, words = verdict(f)
        out = [b(show(f["name"])) + muted(f"   {human_size(f['size'])}"), ""]
        if f["type"]:
            ext = f["path"].suffix.lower()
            out.append(row("Really is", f["type"] + muted(f"   the name says {show(ext)}" if ext else "   the name has no ending")))
        if f["sig"]:
            out.append(row("Signed by", sign_words(f["sig"]) if f["sig"]["state"] == "known" else c(sign_words(f["sig"]), T.yellow)))
        out += [row(a, v) for a, v in f["from"]] + [row("Made", day(f["born"]))] * bool(f["born"]) + [row("Last changed", day(f["changed"]))]
        out += [row("Fingerprint", f["sha"])] if f["sha"] else [] if f["cloud"] else [row("Fingerprint", muted("too big to work out quickly" if f["size"] > MAX_HASH else "couldn't be worked out"))]
        if f["app"] and f["sha"]:
            out.append(row("", muted("of the main program inside the app")))
        if self.trust:
            out.append(row("Asked macOS", self.trust))
        out.append("")
        for one, text in f["warn"]:
            out += [c(("▲ " if not i else "  ") + x, T.yellow) for i, x in enumerate(tui.wrap(text, w - 10))]
        return out + [b(x) if level == "fine" else b(c(x, T.yellow)) for x in tui.wrap(words, w - 8)]

    def acts(self, _):
        app, f = self.app, self.result

        def trust(_):
            def work():
                kind = ["-t", "install"] if f["name"].lower().endswith(".pkg") else ["-t", "exec"]
                self.trust = parse_spctl(call(["/usr/sbin/spctl", "-a", "-vv", *kind, str(self.path)], 60)[1])
                return "", ""
            job(self, work)
        known = bool(re.fullmatch(r"[0-9a-f]{64}", f["sha"]))
        return [Action("", "COPY THE FINGERPRINT", lambda _: copy(app, f["sha"]), "SHA-256, the same for every copy of this file") if known else None,
                Action("", "LOOK IT UP ON VIRUSTOTAL", lambda _: app.toast("Opened in your browser" if tui.open_path("https://www.virustotal.com/gui/file/" + f["sha"]) else "Couldn't open your browser", "info"), "a website; it only gets the fingerprint, not the file") if known else None,
                Action("", "ASK MACOS IF IT TRUSTS IT", trust, "macOS may ask Apple about the fingerprint") if not WINDOWS and (f["type"].startswith("Mac") or f["name"].lower().endswith(".pkg")) else None,
                Action("", "SHOW THE FILE", lambda _: tui.reveal(self.path) and None, "in Explorer" if WINDOWS else "in Finder"),
                Action("", "CHECK ANOTHER", lambda _: (app.pop(), pick_file(app)) and None)]

    def dropped(self, text):
        self.app.pop()
        pick_file(self.app, text)


def pick_file(app, start=""):
    app.push(ask(app, "Check a file", "Which file?", lambda v: app.push(CheckFile(app, one_path(v))), placeholder="~/Downloads/invoice.pdf", default=start, crumbs=["TOOLBOX", "CHECK A FILE"],
                 note="Drag a file here, or type where it is. It's only read, never opened or started.", validate=lambda v, _: file_problem(v)))


# ═══════════════════════════════════════ servers ═══════════════════════════════════════

HOST_OK = re.compile(r"[A-Za-z0-9_:][A-Za-z0-9._:-]{0,252}", re.ASCII)
USER_OK = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", re.ASCII)
KEY_OK = re.compile(r"[\w/~.:\\][\w ./~:\\@+-]{0,400}")


def bad_server(one):
    """What's wrong with a server, or nothing. Checked when it's typed and again right before it's used."""
    text = lambda k: str(one.get(k) or "")
    if one.get("config"):  # only its name is ever handed to ssh
        return "" if HOST_OK.fullmatch(text("name")) else "That name has characters that can cause trouble"
    if not HOST_OK.fullmatch(text("host")):
        return "That isn't an address. Use letters, numbers, dots and dashes"
    if text("user") and not USER_OK.fullmatch(text("user")):
        return "That isn't a user name. Use letters, numbers, dots and dashes"
    if text("port") and not (re.fullmatch(r"[0-9]{1,5}", text("port")) and 0 < int(text("port")) < 65536):
        return "A port is a number from 1 to 65535"
    if text("key") and not KEY_OK.fullmatch(text("key")):
        return "That place has characters that can cause trouble. Move the key to a folder with a simple name"
    return ""


def ssh_args(one):
    """The command as a list. Raises when anything in it isn't what it should be."""
    why = bad_server(one)
    if why:
        raise ValueError(why)
    if one.get("config"):  # ssh reads the rest from its own settings
        return ["ssh", one["name"]]
    port, key = str(one.get("port") or ""), str(one.get("key") or "")
    return ["ssh", *(["-p", port] if port and port != "22" else []), *(["-i", os.path.expanduser(key)] if key else []), (f"{one['user']}@" if one.get("user") else "") + one["host"]]


def ssh_line(one, windows=WINDOWS):
    args = ssh_args(one)
    if not windows:
        return " ".join(map(shlex.quote, args))
    if not all(re.fullmatch(r"[\w ./~:\\@+-]+", a) for a in args):
        raise ValueError("That place has characters that can cause trouble")
    return " ".join(f'"{a}"' if " " in a else a for a in args)


def parse_ssh_config(text, extra=lambda pattern: ""):
    """Servers from ssh's own settings. extra(pattern) gives the text of an included file."""
    blocks = [(["*"], {})]

    def read(text, deep):
        for ln in text.splitlines():
            m = re.match(r"\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.+?)\s*$", ln)
            if not m:
                continue
            key, v = m[1].lower(), m[2]
            if key == "include":
                if deep < 3:
                    for one in re.findall(r'"([^"]+)"|(\S+)', v):
                        read(extra(one[0] or one[1]), deep + 1)
            elif key == "host":
                blocks.append(([a or z for a, z in re.findall(r'"([^"]+)"|(\S+)', v)], {}))
            elif key == "match":  # only ssh itself can tell when these count
                blocks.append(([], {}))
            else:
                blocks[-1][1].setdefault(key, v.strip('"'))
    read(text, 0)
    out, done = [], set()
    for names, _ in blocks:
        for name in names:
            if name in done or re.search(r"[*?!]", name) or not HOST_OK.fullmatch(name):
                continue
            done.add(name)
            got = {}
            for pats, opts in blocks:
                if any(fnmatch.fnmatchcase(name, p) for p in pats if not p.startswith("!")) and not any(fnmatch.fnmatchcase(name, p[1:]) for p in pats if p.startswith("!")):
                    for k, v in opts.items():
                        got.setdefault(k, v)
            one = {"id": "config:" + name, "name": name, "host": got.get("hostname", name).replace("%h", name), "user": got.get("user", ""), "port": got.get("port", ""), "key": got.get("identityfile", ""), "config": True,
                   "via": any(got.get(k, "none").lower() != "none" for k in ("proxyjump", "proxycommand"))}
            out.append(one)
    return out


def config_servers():
    folder = Path.home() / ".ssh"

    def extra(pattern):
        p = os.path.expanduser(pattern)
        return "\n".join(read_small(f) for f in sorted(glob.glob(p if os.path.isabs(p) else str(folder / p)))[:50])
    return parse_ssh_config(read_small(folder / "config"), extra)


def read_small(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(1 << 20)
    except OSError:
        return ""


class Shelf:
    """Your own servers, in servers.json. There's no place for a password in it."""

    def __init__(self):
        self.path = tui.STATE_DIR / "servers.json"

    def all(self):
        rows = (tui.read_json(self.path) or {}).get("servers")
        return [x for x in rows if isinstance(x, dict) and x.get("id") and not bad_server(x)] if isinstance(rows, list) else []

    def write(self, rows):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name("servers.json.tmp")
        terminals.write(tmp, json.dumps({"servers": [{k: x.get(k, "") for k in ("id", "name", "host", "user", "port", "key")} for x in rows]}, indent=1, ensure_ascii=False), 0o600)
        os.replace(tmp, self.path)

    def put(self, one):
        why = bad_server(one)
        if why:
            raise ValueError(why)
        one = {**one, "id": one.get("id") or f"{time.time_ns():x}"}
        rows = self.all()
        self.write([one if x["id"] == one["id"] else x for x in rows] + ([] if any(x["id"] == one["id"] for x in rows) else [one]))

    def drop(self, one):
        self.write([x for x in self.all() if x["id"] != one["id"]])


def split_host(text):
    """user@host as people write it"""
    user, at, host = text.rpartition("@")
    return (user, host) if at else ("", text)


class Servers(ListScreen):
    NEW = {"id": "+new", "name": "+ New server", "host": ""}

    def __init__(self, app):
        self.shelf, self.seen = Shelf(), {}
        mine = lambda s: s is not self.NEW
        super().__init__(app, ["TOOLBOX", "SERVERS"], [
            Col("NAME", lambda s: show(s["name"]) if mine(s) else accent(s["name"]), 24), Col("ADDRESS", lambda s: muted(show((f"{s['user']}@" if s.get("user") else "") + s["host"]) + (f" port {s['port']}" if s.get("port") and str(s["port"]) != "22" else "")) if mine(s) else ""),
            Col("FROM", lambda s: muted("ssh's settings" if s.get("config") else "saved here") if mine(s) else "", 15), Col("ANSWERS", lambda s: self.seen.get(s["id"], ""), 26)],
            self.rows, ident=lambda s: s["id"], on_open=lambda s: self.connect(s) if mine(s) else self.edit({}), side=lambda s: self.manage(s) if mine(s) else self.edit({}),
            extra_keys={"tab": lambda s: self.manage(s) if s and mine(s) else None}, hints=[("tab", "change")],
            summary=lambda _: [muted("Click a server to connect in a fresh terminal window. The ··· at the end changes or tests it.")])

    def rows(self):
        return sorted(self.shelf.all(), key=lambda s: show(s["name"]).lower()) + config_servers() + [self.NEW]

    def connect(self, s):
        app = self.app
        if not tui.which("ssh"):
            app.toast("ssh isn't installed. Add “OpenSSH Client” in Windows Settings, under optional features" if WINDOWS else "ssh isn't on this computer", "err")
            return
        try:
            good, why = terminals.launch(ssh_line(s), f"SSH {s['host'] if not s.get('config') else s['name']}")
        except ValueError as e:
            good, why = False, str(e)
        app.toast(f"Connecting to {show(s['name'])} in a new window" if good else why or "That didn't work", "ok" if good else "err")

    def test(self, s):
        if s.get("via"):
            self.app.toast("This one goes through another computer, so it can only be tested by connecting", "info")
            return

        def work():
            port = int(s["port"]) if str(s.get("port") or "").isdigit() else 22
            took, says = knock(s["host"], port)
            self.seen[s["id"]] = muted("no") if took is None else accent("yes") + muted(f", in {took * 1000:.0f} ms") if says.startswith("SSH-") else c("yes, but not like ssh", T.yellow)
            if took is None:
                return f"{show(s['name'])} doesn't answer on port {port}. It can be off, or behind a firewall", "err"
            return (f"{show(s['name'])} answers, ready to connect", "ok") if says.startswith("SSH-") else (f"Something answers on port {port}, but it doesn't sound like an ssh server", "info")
        job(self, work)

    def edit(self, one):
        app = self.app

        def whole(v, a):
            user, host = split_host(v)
            return bad_server({"host": host, "user": user}) if v else "Type an address first"

        def done(flow, a):
            app.pop()
            host = split_host(a["at"])[1]
            try:
                self.shelf.put({"id": one.get("id"), "host": host, "user": a["user"], "port": a["port"], "key": a["key"], "name": a["name"] or host})
                app.toast("Saved")
            except (ValueError, OSError) as e:
                app.toast(show(e), "err")
            self.reload()

        def key(v, _):
            return bad_server({"host": "x", "key": v}) or (None if not v or os.path.isfile(os.path.expanduser(v)) else "There's no file there")
        app.push(Flow(app, show(one["name"]) if one else "New server", [
            Step("text", "at", "Which computer?", placeholder="192.168.1.20 or server.example.com", default=one.get("host", ""), validate=whole),
            Step("text", "user", "Your user name there? (you can leave this empty)", default=lambda a: split_host(a.get("at", ""))[0] or one.get("user", ""), placeholder="admin", validate=lambda v, _: bad_server({"host": "x", "user": v}) or None),
            Step("text", "port", "Which port? (you can leave this empty)", default=str(one.get("port") or ""), placeholder="22", validate=lambda v, _: bad_server({"host": "x", "port": v}) or None),
            Step("text", "key", "Where is the key file? (you can leave this empty)", default=one.get("key", ""), placeholder="~/.ssh/id_ed25519", note="Only its place is saved. Passwords are never saved, ssh asks for them itself.", validate=key),
            Step("text", "name", "What do you want to call it?", default=lambda a: one.get("name") or split_host(a.get("at", ""))[1])], done, self.crumbs + ["EDIT" if one else "NEW"]))

    def manage(self, s):
        app, own = self.app, not s.get("config")
        try:
            line = ssh_line(s)
        except ValueError as e:
            app.toast(str(e), "err")
            return
        drop = lambda _: app.push(confirm(app, "Servers", f"Remove “{show(s['name'])}” from the list?", lambda: (self.shelf.drop(s), app.pop_to(self), self.reload()), default=False, crumbs=self.crumbs, note="Only this line goes. The server itself isn't touched."))
        app.push(ActionScreen(app, self.crumbs + [show(s["name"])], [b(show(s["name"])), accent("$ ") + line, muted("saved here" if own else "from ssh's own settings file, which WRA1TH only reads")], [
            Action("", "CONNECT", lambda _: self.connect(s), "in a fresh terminal window"), Action("", "TEST IT", lambda _: (self.test(s), "pop")[1], f"knocks once on port {s.get('port') or 22} of that computer"),
            Action("", "COPY THE COMMAND", lambda _: copy(app, line)), Action("", "EDIT", lambda _: (app.pop(), self.edit(dict(s))) and None) if own else None,
            Action("", "REMOVE", drop, danger=True) if own else None], parent=self, it=s))


# ═══════════════════════════════════════ the menu ═══════════════════════════════════════

def locker(app):
    from vault import LockScreen
    return LockScreen(app)


class ToolboxScreen(MenuScreen):
    """The front door to the everyday tools."""

    def __init__(self, app):
        rows = [("lock", "LOCK FILES", "with a password, or find out who has one open", lambda: app.push(locker(app))),
                ("ports", "PORTS", "which program uses a port, and stop it", lambda: app.push(Ports(app))),
                ("programs", "RUNNING PROGRAMS", "what makes the computer slow", lambda: app.push(Programs(app))),
                ("disk", "WHAT FILLS THE DISK", "the biggest folders and files", lambda: app.push(Disk(app))),
                ("network", "NETWORK", "your addresses, what's broken, and how fast it is", lambda: app.push(Network(app))),
                ("check", "CHECK A FILE", "what it really is and who made it", lambda: pick_file(app)),
                ("servers", "SERVERS", "connect with one click", lambda: app.push(Servers(app)))]
        super().__init__(app, ["TOOLBOX"], [item(k, "", name, hint, go=go) for k, name, hint, go in rows], lambda it: it["go"](), question="")

    def dropped(self, text):
        pick_file(self.app, text)
