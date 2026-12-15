#!/usr/bin/python3
"""forensic: see what happened on a PC, in a browser, on a disk or a network. Reads evidence, never changes it."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
from types import SimpleNamespace
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import system
import tui
from banner import ROWS, Banner
from readers import case as C, disk, memory, page, scanfile
from readers.common import Problem, SQLITE_MAGIC, db_tables, head, walk, windows_root
from readers.recover import new_folder
from tui import (Action, App, Body, Col, DashScreen, ListScreen, Menu, Screen, T, Terminal, accent, ago_long, ask, b, bad, c, choose, chrome, confirm, faint, fit, footer,
                 human_size, item, move_to_trash, muted, ok, open_path, plural, reveal, rule, section, short, vlen)

VERSION = "1.0.0"
REPO = "blanco16management-svg/forensic"
USAGE = """
  forensic                    open the menu
  forensic scan               scan and save everything in one file
  forensic open FILE          read a scan (.forensic file)
  forensic update             get the newest version

  forensic scan FOLDER        scan a drive, folder or copied file
  forensic TOOL FILE          run one tool, like: forensic history ~/Downloads/History
  forensic tools              list the tools
"""


def number(n):
    return f"[{n:02d}]"


def numbered(items):
    """Gives each choice its number, like [01]."""
    n = 0
    for it in items:
        if it["kind"] == "item":
            n += 1
            it["icon"] = number(n)
    return items


# ═══════════════════════════════════════ finding evidence ═══════════════════════════════════════

NAMES = {"history", "places.sqlite", "history.db", "system", "software", "sam", "ntuser.dat", "amcache.hve", "$mft", "mft", "$j", "activitiescache.db", "setupapi.dev.log"}
ENDS = (".evtx", ".pcap", ".pcapng", ".mem", ".vmem", ".dmp", ".lime", ".dd", ".e01", ".raw", ".vhd", ".vmdk", ".001", ".pf", ".hve")
BROWSER_TABLES = ({"urls", "visits"}, {"moz_places"}, {"history_items"})


def what_is(f):
    """A short description when a file is evidence, otherwise an empty string."""
    low, h = f.name.lower(), head(f, 1024)
    if h[:16] == SQLITE_MAGIC:
        return "Browser history" if any(t <= db_tables(f) for t in BROWSER_TABLES) else "Windows Timeline" if low == "activitiescache.db" else ""
    if h[:4] == b"regf":
        return "Windows registry"
    if h[:8] == b"ElfFile\0":
        return "Windows event log"
    if C.is_capture(f):
        return "Network recording"
    if h[:4] == b"FILE" and low.lstrip("$") == "mft":
        return "File table of a disk"
    if h[4:8] == b"SCCA" or h[:4] == b"MAM\x04":
        return "Prefetch"
    if low.endswith((".mem", ".vmem", ".lime", ".dmp", ".raw")) and memory.is_memory(f):
        return "Memory dump"
    if low.endswith(ENDS) and disk.is_image(f):
        return "Disk image"
    return "USB installation log" if low == "setupapi.dev.log" else ""


def candidates(app):
    """Everything that can be picked: drives, what was used before, and evidence lying around in the usual folders."""
    rows = system.drives()
    for p in app.state.get("evidence", []):
        if os.path.exists(p) and all(str(r["path"]) != p for r in rows):
            rows.append({"path": p, "name": Path(p).name or p, "what": "Used before", "where": short(Path(p).parent)})
    seen, groups = {str(r["path"]) for r in rows}, {}
    for folder in ("Downloads", "Desktop", "Documents"):
        for f in walk(Path.home() / folder, limit=15000, depth=3):
            low = f.name.lower()
            if scanfile.is_scan(f):
                groups.setdefault((f.parent, "Forensic scan"), []).append(f)
            elif (low in NAMES or low.endswith(ENDS)) and str(f) not in seen:
                what = what_is(f)
                if what:
                    groups.setdefault((f.parent, what), []).append(f)
    for (folder, what), files in groups.items():
        if len(files) > 4:  # a folder full of logs is one piece of evidence
            rows.append({"path": folder, "name": folder.name + "/", "what": f"{plural(len(files), 'file')}, {what.lower()}", "where": short(folder.parent)})
        else:
            rows += [{"path": f, "name": f.name, "what": what, "where": short(f.parent)} for f in files]
    return rows


def unquote(text):
    """A path as typed, or as Terminal writes it when a file is dragged in."""
    text = text.strip()
    if os.path.exists(os.path.expanduser(text)):
        return [os.path.expanduser(text)]
    if system.WINDOWS:
        return [os.path.expanduser(a or b_) for a, b_ in re.findall(r'"([^"]+)"|(\S+)', text)]
    try:
        return [os.path.expanduser(x) for x in shlex.split(text)]
    except ValueError:
        return [os.path.expanduser(text.strip("'\""))]


# ═══════════════════════════════════════ screens ═══════════════════════════════════════

class Home(Screen):
    def __init__(self, app):
        super().__init__(app)
        self.banner = Banner(still=bool(app.state.get("still")))
        self.menu = None
        self.build()

    def build(self):
        app = self.app
        sel = self.menu.current["key"] if self.menu and self.menu.current else None
        what = "everything important on this PC, saved in one file" if system.WINDOWS else "a drive, folder or file: everything important, saved in one file"
        self.menu = Menu(numbered([item("scan", "", "SCAN", what, go=lambda: start_scan(app)),
                                   item("open", "", "OPEN A SCAN", "read a scan from this or another computer", go=lambda: app.push(OpenList(app))),
                                   item("info", "", "INFO", "every command, copied with one click", go=lambda: app.push(InfoScreen(app))),
                                   item("more", "", "MORE", "single tools, saved pages, setup", go=lambda: app.push(more_screen(app)))]), sel, on_pick=lambda it: it["go"]())

    def on_show(self):
        self.banner.still = bool(self.app.state.get("still"))
        self.build()

    def animating(self):
        return self.banner.moving()

    def render(self, w, h):
        body = Body(self.app, top=1)
        for ln in self.banner.lines(w - 1) if w >= 76 and h >= 22 else ["", "   " + accent("▌") + b("F O R E N S I C")]:
            body.add(ln)
        body.add()
        word = " READY TO SCAN "
        body.add("    " + accent("///") + b(word) + accent("///") + " " + faint("─" * max(0, min(w - 8, 72) - len(word) - 7)))
        body.add("    " + c("■ ", T.accent) + muted("only reads, never changes anything") + "   " + c("■ ", T.accent) + muted("nothing leaves this computer"))
        body.add()
        self.menu.render(body, w, h - 4 - len(body))
        rows = h - 3
        lines = list(body[:rows]) + [""] * max(0, rows - len(body))
        return [""] + lines + [rule(w), footer(self.app, w, [("↑↓", "move"), ("enter", "start"), ("q", "quit")], h - 1)]

    def key(self, k):
        self.banner.skip()
        if k in ("q", "esc"):
            self.app.quit()
        elif k in ("/", "~", "'", '"'):  # a file dragged onto the window starts like this
            self.app.push(type_path(self.app, k))
        elif k not in ("left", "h", "backspace"):
            self.menu.key(k)


    def dropped(self, text):
        self.app.push(type_path(self.app, text))


def type_path(app, start=""):
    def check(v, _):
        missing = [p for p in unquote(v) if not os.path.exists(p)]
        return None if unquote(v) and not missing else f"{missing[0] if missing else 'That'} isn't there"
    return ask(app, "Load evidence", "Drag a file, folder or drive here, or type where it is", lambda v: load(app, unquote(v)), placeholder="~/Downloads/History", default=start, validate=check, crumbs=["LOAD EVIDENCE"])


class LoadScreen(ListScreen):
    def __init__(self, app, scan=False):
        if scan:
            app.after_load = lambda screen: screen.start("scan") if any(t.scan and t.id in screen.case.found for t in C.TOOLS) else None
        other = {"path": None, "name": "Drag something here, or type a path…", "what": "", "where": ""}
        super().__init__(app, ["SCAN" if scan else "LOAD EVIDENCE"], [Col("NAME", lambda r: r["name"] if r["path"] else accent(r["name"])), Col("WHAT IT IS", lambda r: muted(r["what"]), 30), Col("WHERE", lambda r: muted(r["where"]), 26)],
                         lambda: [other] + candidates(app), ident=lambda r: str(r["path"]), on_open=lambda r: load(app, [r["path"]]) if r["path"] else app.push(type_path(app)), loading="Looking for drives and evidence in Downloads, Desktop and Documents…")

    def dropped(self, text):
        self.app.push(type_path(self.app, text))

    def key(self, k):
        if k in ("/", "~", "'", '"') and not self.q:
            self.app.push(type_path(self.app, k))
        else:
            super().key(k)


class Work(Screen):
    """Runs something in the background and shows how far it is."""

    def __init__(self, app, crumbs, title, job, done):
        super().__init__(app)
        self.crumbs, self.title, self.done = crumbs, title, done
        self.at, self.text, self.result, self.error, self.over = 0.0, "Starting…", None, None, False
        self.began = time.time()

        def go():
            try:
                self.result = job(self.step)
            except Problem as e:
                self.error = str(e)
            except Exception as e:
                log = tui.STATE_DIR / "crash.log"
                log.write_text(traceback.format_exc(), encoding="utf-8")
                self.error = f"Something unexpected went wrong ({type(e).__name__}). The details are in {short(log)}"
            self.over, app.dirty = True, True
        threading.Thread(target=go, daemon=True).start()

    def step(self, x, text=""):
        if x is not None:
            self.at = max(self.at, min(x, 1.0))
        self.text = text or self.text

    def animating(self):
        return not self.over

    def tick(self):
        if self.over and not self.error and self.app.stack[-1] is self:
            self.app.stack.pop()
            self.done(self.result)
            self.app.dirty = True

    def render(self, w, h):
        body = Body(self.app)
        body.add("   " + accent("/// ") + b(self.title) + accent(" ///"))
        body.add()
        if self.error:
            for ln in tui.wrap(self.error, min(w - 8, 90)):
                body.add("   " + c(ln, T.yellow))
            body.add()
            body.add("   " + muted("Press ← to go back."))
        else:
            n = max(10, min(w - 16, 70))
            full = int(self.at * n)
            edge = "▓▒░"[int(time.time() * 12) % 3] if full < n else ""
            body.add("   " + c("█" * full, T.accent) + c(edge, T.accent) + faint("░" * max(0, n - full - len(edge))) + f"  {self.at * 100:3.0f}%")
            body.add()
            body.add("   " + self.text)
            sec = int(time.time() - self.began)
            body.add("   " + muted(f"{sec // 60}:{sec % 60:02d}"))
        return chrome(self.app, w, h, self.crumbs, body, [("←", "back" if self.error else "cancel")])

    def key(self, k):
        if k in ("left", "esc", "q", "backspace", "enter", "ctrl-c"):
            self.app.pop()


def load(app, paths):
    paths = [str(p) for p in paths]
    if len(paths) == 1 and scanfile.is_scan(paths[0]):
        app.after_load = None
        open_scan(app, paths[0])
        return

    def done(case):
        seen = [p for p in app.state.get("evidence", []) if p not in paths]
        if len(paths) == 1 and not system.is_device(paths[0]):
            app.state.set("evidence", [str(Path(paths[0]).resolve())] + [p for p in seen if p != str(Path(paths[0]).resolve())][:7])
        while len(app.stack) > 1:
            app.stack.pop()
        app.push(CaseScreen(app, case))
        if app.after_load:
            go, app.after_load = app.after_load, None
            go(app.stack[-1])
    app.push(Work(app, ["LOAD EVIDENCE"], "ACQUIRING TARGET", lambda step: C.Case(paths, step), done))


class CaseScreen(Screen):
    """The loaded evidence, and the tools that have something to work with."""

    def __init__(self, app, case):
        super().__init__(app)
        self.case, self.results, self.menu, self.saved = case, {}, None, None
        self.build()

    def build(self):
        case, items, n = self.case, [], 0
        sel = self.menu.current["key"] if self.menu and self.menu.current else None
        scan = [t for t in C.TOOLS if t.scan and t.id in case.found]
        if len(scan) > 1:
            items.append(item("scan", "", "FULL SCAN", f"all {len(scan)} timeline tools at once, with connections between them", badge=self.badge("scan", ""), color=T.accent))
        for t in C.TOOLS:
            if t.id in case.found:
                if not n or items[-1].get("group") != t.group:
                    items.append(section(t.group.upper()))
                items.append(item(t.id, "", t.name.upper(), t.desc, badge=self.badge(t.id, case.found[t.id]), group=t.group))
                n += 1
        self.menu = Menu(numbered(items), sel, on_pick=lambda it: self.open(it["key"]))

    def badge(self, tool, text):
        r = self.results.get(tool)
        return (accent("✓ ") + b(f"{len(r.events):,} {r.unit}") if r else muted(text)) + " "

    def on_show(self):
        self.build()

    def open(self, tool):
        if tool in self.results:
            self.app.push(ResultScreen(self.app, self, tool, self.results[tool]))
        else:
            self.start(tool)

    def start(self, tool):
        """Ask what has to be asked first, then go."""
        app, case = self.app, self.case
        uses = {tool} if tool != "scan" else {t.id for t in C.TOOLS if t.scan and t.id in case.found}
        need = [n for t, n, have in (("deleted", "The Sleuth Kit", disk.ready()), ("memory", "Volatility", memory.ready())) if t in uses and not have]
        if need and tool != "scan" and not (tool == "deleted" and case.found[tool] == "file table"):
            app.push(confirm(app, need[0], f"This tool needs {need[0]}, which is free. Open Setup to install it?", lambda: app.push(setup_screen(app))))
            return
        if "deleted" in uses and case.sudo:
            if app.external("sudo -v", "Reading the whole drive needs your Mac password", pause=False) != 0:
                app.toast("The drive wasn't unlocked", "err")
                return
        if "memory" in uses and memory.ready() and not memory.known_windows():
            def go(online):
                self.run(tool, {"memory": {"offline": not online}} if tool == "scan" else {"offline": not online})
            app.push(choose(app, "Memory dump", "Volatility needs a description of this exact Windows version. Get it from Microsoft?",
                            [(True, "Yes, download it", "a few MB; only the version's code number is sent"), (False, "No, stay offline", "works only if the description is here already")], go, crumbs=["MEMORY DUMP"]))
            return
        self.run(tool, {})

    def run(self, tool, more):
        app, case = self.app, self.case
        name = "FULL SCAN" if tool == "scan" else C.BY_ID[tool].name.upper()

        def job(step):
            r = case.scan(lambda x, t="": step(x * 0.95 if x else x, t), **more) if tool == "scan" else case.run(tool, lambda x, t="": step(x * 0.95 if x else x, t), **more)
            step(0.96, "Building the page…")
            r.page = page.save(r, case.name)
            if tool == "scan":
                step(0.98, "Saving the scan…")
                self.saved = keep(case, r)
            return r

        def done(r):
            self.results[tool] = r
            if tool == "scan":
                self.results.update({t.id: part for t, part in r.parts})
                if self.saved:
                    app.push(ScanDone(app, self, r))
                    return
            if not os.environ.get("FORENSIC_QUIET"):
                open_path(r.page)
            app.push(ResultScreen(app, self, tool, r))
        app.push(Work(app, [case.name, name], name, job, done))

    def render(self, w, h):
        case, body = self.case, Body(self.app)
        body.add("   " + accent("TARGET  ") + b(case.name) + muted("   " + case.kind + (f", {case.note}" if case.note else "")))
        body.add("   " + accent("/// ") + "SIGNAL ACQUIRED" + accent(" ///") + muted(f"  {plural(len(case.found), 'tool')} can read this"))
        body.add()
        idle = [t.name for t in C.TOOLS if t.id not in case.found]
        self.menu.render(body, w, h - 6 - len(body) - (2 if idle and h > 30 else 0))
        if idle and h - 6 - len(body) >= 2:
            body.add()
            body.add("   " + faint(fit("Nothing here for: " + ", ".join(idle), w - 6, pad=False)))
        return chrome(self.app, w, h, [case.name], body, [("↑↓", "move"), ("→", "run"), ("←", "other evidence"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


class ResultScreen(Screen):
    def __init__(self, app, parent, tool, r):
        super().__init__(app)
        self.parent, self.tool, self.r = parent, tool, r
        acts = [item("open", "", "OPEN THE PAGE", "everything it found, in your browser", go=self.show)]
        if r.recover and r.recover.items:
            good = sum(1 for i in r.recover.items if i["good"])
            acts.append(item("save", "", "SAVE FILES", f"{good:,} can be saved to Downloads", go=lambda: app.push(recover_screen(app, parent.case, r))))
        if isinstance(parent, CaseScreen):
            acts.append(item("again", "", "RUN AGAIN", "", go=self.again))
        self.menu = Menu(numbered(acts), on_pick=lambda it: it["go"]())

    def show(self):
        r = self.r
        if not getattr(r, "page", None) or not os.path.exists(r.page):
            r.page = page.save(r, self.parent.case.name)
        open_path(r.page)

    def again(self):
        self.app.stack.pop()
        self.parent.start(self.tool)

    def render(self, w, h):
        r, body = self.r, Body(self.app)
        body.add("   " + accent("/// ") + b(f"{len(r.events):,} {r.unit.upper()}") + accent(" ///") + muted("  opened in your browser" if getattr(r, "page", None) else ""))
        body.add()
        room = h - 6 - len(body) - len(self.menu.items) - 2
        looks = [("   " + c("▲ ", T.yellow) + fit(n["title"], 46) + muted(f"{len(n['events']):,}" if n["events"] else "")) for n in r.notes]
        used = Counter(e["k"] for e in r.events).most_common()
        top = max((n for _, n in used), default=1)
        kinds = ["   " + fit(r.kinds[k]["label"], 32) + c("█" * max(1, round(n / top * 24)), T.accent if not r.kinds[k]["dim"] else T.faint) + muted(f" {n:,}") for k, n in used]
        facts = ["   " + fit(muted(a), 32) + fit(v, max(10, w - 38), pad=False) for a, v in r.facts]
        warn = ["   " + c("! ", T.yellow) + muted(x) for x in r.warnings]
        share = max(3, room // 2 - 1)
        blocks = [("WORTH A CLOSER LOOK", looks[:share]), ("WHAT IT FOUND", kinds), ("FACTS", facts), ("NOTE", warn)]
        for title, lines in blocks:
            if lines and room >= 3:
                take = lines[:room - 2]
                body.add("   " + b(muted(title)))
                for ln in take:
                    body.add(fit(ln, w - 2, pad=False))
                body.add()
                room -= len(take) + 2
        self.menu.render(body, w, h - 6 - len(body))
        return chrome(self.app, w, h, [self.parent.case.name, r.title.upper()], body, [("↑↓", "move"), ("→", "do it"), ("←", "back to the tools"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


# ═══════════════════════════════════════ scan and open ═══════════════════════════════════════

def start_scan(app):
    if not system.WINDOWS:
        app.push(LoadScreen(app, scan=True))
    elif system.is_admin():
        scan_this(app)
    else:
        def go(full):
            if not full:
                scan_this(app)
            elif system.restart_as_admin(["scan"]):
                app.quit()
            else:
                app.toast("Windows didn't give permission", "err")
        app.push(choose(app, "Scan", "How much should it read?", [(True, "Everything", "Windows asks for permission, then a new window opens"), (False, "Without permission", "skips started programs and Windows' own logs")], go, crumbs=["SCAN"]))


def scan_this(app):
    app.after_load = lambda screen: screen.start("scan")
    load(app, [system.this_pc()])


def keep(case, r):
    """Every scan ends up as one file on the desktop."""
    live = len(case.paths) == 1 and system.is_live(case.paths[0])
    name = system.computer() if live else case.name
    stem = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", f"Forensic {name} {time.strftime('%Y-%m-%d %H.%M')}")
    path, n = system.desktop() / (stem + scanfile.EXT), 2
    while path.exists():
        path, n = path.with_name(f"{stem} ({n}){scanfile.EXT}"), n + 1
    return scanfile.save(path, {"scan": r, **{t.id: part for t, part in r.parts}}, {"name": name, "kind": "This PC" if live else case.kind, "note": case.note})


class ScanDone(Screen):
    def __init__(self, app, parent, r):
        super().__init__(app)
        self.parent, self.r, self.path = parent, r, parent.saved
        items = [item("read", "", "READ IT", "opens in your browser", go=lambda: open_path(r.page))]
        items += [item(str(p), "", f"COPY TO {name.upper()}", "to take it to another computer", go=lambda p=p: self.copy(p)) for p, name in system.sticks()]
        items += [item("show", "", "SHOW THE FILE", "", go=lambda: reveal(self.path)), item("tools", "", "RESULTS PER TOOL", plural(len(r.parts), "tool"), go=app.pop), item("home", "", "DONE", "", go=app.home)]
        self.menu = Menu(numbered(items), on_pick=lambda it: it["go"]())

    def copy(self, to):
        try:
            shutil.copyfile(self.path, Path(to) / self.path.name)
            self.app.toast(f"Copied to {to}")
        except OSError as e:
            self.app.toast(f"Couldn't copy it: {e.strerror or e}", "err")

    def render(self, w, h):
        body = Body(self.app)
        body.add("   " + accent("/// ") + b("SCAN COMPLETE") + accent(" ///") + muted(f"  {len(self.r.events):,} events from {plural(len(self.r.parts), 'tool')}"))
        body.add()
        body.add("   " + muted("Everything is in this one file:"))
        body.add("   " + b(short(self.path)) + muted(f"  {human_size(self.path.stat().st_size) if self.path.exists() else ''}"))
        body.add("   " + muted("To read it on another computer: type forensic there and drag the file in."))
        body.add()
        self.menu.render(body, w, h - 6 - len(body) - min(8, len(self.r.warnings) + 2))
        if self.r.warnings:
            body.add()
            for x in self.r.warnings[:max(0, h - 7 - len(body))]:
                body.add("   " + c("! ", T.yellow) + muted(fit(x, w - 8, pad=False)))
        return chrome(self.app, w, h, [self.parent.case.name, "SCAN"], body, [("↑↓", "move"), ("enter", "do it"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


def scans():
    out, seen = [], set()
    for folder, depth in [(system.desktop(), 2), (Path.home() / "Downloads", 3), (Path.home() / "Documents", 3)] + [(p, 1) for p, _ in system.sticks()]:
        for f in walk(folder, limit=15000, depth=depth):
            if scanfile.is_scan(f) and str(f) not in seen:
                seen.add(str(f))
                out.append(f)
    return sorted(out, key=lambda f: -f.stat().st_mtime)


class OpenList(ListScreen):
    def __init__(self, app):
        super().__init__(app, ["OPEN A SCAN"], [Col("SCAN", lambda f: f.stem if f else accent("Drag a file here, or type a path…")), Col("MADE", lambda f: muted(ago_long(f.stat().st_mtime)) if f else "", 18), Col("WHERE", lambda f: muted(short(f.parent)) if f else "", 30)],
                         lambda: [None] + scans(), ident=str, on_open=lambda f: open_scan(app, f) if f else app.push(type_path(app)), loading="Looking for scans…")

    def dropped(self, text):
        self.app.push(type_path(self.app, text))

    def key(self, k):
        if k in ("/", "~", "'", '"') and not self.q:
            self.app.push(type_path(self.app, k))
        else:
            super().key(k)


def open_scan(app, path):
    def job(step):
        step(0.2, "Reading the scan…")
        about, results = scanfile.read(path, {t.id for t in C.TOOLS} | {"scan"})
        step(0.6, "Building the page…")
        first = results.get("scan") or next(iter(results.values()))
        first.page = page.save(first, about["name"])
        return about, results, first

    def done(got):
        about, results, first = got
        app.home()
        app.push(ReadScreen(app, about, results))
        if not os.environ.get("FORENSIC_QUIET"):
            open_path(first.page)
    app.push(Work(app, ["OPEN A SCAN"], "OPENING", job, done))


class ReadScreen(Screen):
    """A scan from a file: everything at once, or tool by tool."""

    def __init__(self, app, about, results):
        super().__init__(app)
        self.about, self.case = about, SimpleNamespace(name=about["name"] or "Scan")
        items = [item("scan", "", "EVERYTHING", "the whole timeline, in your browser", badge=muted(f"{len(results['scan'].events):,} events "), go=lambda: self.open("scan"))] if "scan" in results else []
        items += [item(t.id, "", t.name.upper(), t.desc, badge=muted(f"{len(results[t.id].events):,} {results[t.id].unit} "), go=lambda t=t: self.open(t.id)) for t in C.TOOLS if t.id in results]
        self.results, self.menu = results, Menu(numbered(items), on_pick=lambda it: it["go"]())

    def open(self, tool):
        self.app.push(ResultScreen(self.app, self, tool, self.results[tool]))

    def render(self, w, h):
        body, a = Body(self.app), self.about
        body.add("   " + accent("TARGET  ") + b(self.case.name) + muted("   " + ", ".join(x for x in (a["kind"], a["note"]) if x)))
        body.add("   " + accent("/// ") + "SIGNAL ACQUIRED" + accent(" ///") + muted(f"  scanned {time.strftime('%d %b %Y, %H:%M', time.localtime(max(0, min(a['made'], 4102444800))))}"))
        body.add()
        self.menu.render(body, w, h - 6 - len(body))
        return chrome(self.app, w, h, [self.case.name], body, [("↑↓", "move"), ("→", "open"), ("←", "back"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


RAW = f"https://raw.githubusercontent.com/{REPO}/main/install"
COMMANDS = [
    ("INSTALL ON ANOTHER COMPUTER", [
        ("Windows PowerShell", f'curl.exe -fsSL {RAW}.cmd -o "$env:TEMP\\f.cmd"; & "$env:TEMP\\f.cmd"'),
        ("Windows cmd", f'curl -fsSL {RAW}.cmd -o "%TEMP%\\f.cmd" && "%TEMP%\\f.cmd"'),
        ("Mac Terminal", f"curl -fsSL {RAW}.sh | sh")]),
    ("COMMANDS", [
        ("Open the menu", "forensic"), ("Scan, save in one file", "forensic scan"), ("Read a scan", "forensic open FILE"), ("Scan a drive or folder", "forensic scan FOLDER"),
        ("Only browser history", "forensic history FILE"), ("List all tools", "forensic tools"), ("Get the newest version", "forensic update")]),
]


class InfoScreen(Screen):
    """Every command. Enter or a click copies it."""

    def __init__(self, app):
        super().__init__(app)
        items = []
        for title, rows in COMMANDS:
            items.append(section(title))
            items += [item(cmd, "", name, cmd) for name, cmd in rows]
        self.menu = Menu(numbered(items), on_pick=lambda it: self.copy(it["key"]))

    def copy(self, cmd):
        if tui.copy_text(cmd):
            self.app.toast("Copied: " + fit(cmd, 40, pad=False))
        else:
            self.app.toast("Couldn't copy it", "err")

    def render(self, w, h):
        body = Body(self.app)
        body.add("   " + accent("/// ") + b("CLICK TO COPY") + accent(" ///") + muted("  then paste it in the other window"))
        body.add()
        self.menu.render(body, w, h - 6 - len(body))
        return chrome(self.app, w, h, ["INFO"], body, [("↑↓", "move"), ("enter", "copy"), ("←", "back"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


def more_screen(app):
    pages = page.saved()
    items = [item("load", "", "SINGLE TOOLS", "load a file, folder or drive and pick a tool", go=lambda: app.push(LoadScreen(app))),
             item("tools", "", "WHAT THE TOOLS FIND", plural(len(C.TOOLS), "tool"), go=lambda: app.push(tools_screen(app))),
             item("pages", "", "SAVED PAGES", plural(len(pages), "page") if pages else "nothing saved yet", go=lambda: app.push(pages_screen(app))),
             item("setup", "", "SETUP", "updates, helper programs, animation", go=lambda: app.push(setup_screen(app)))]
    return tui.MenuScreen(app, ["MORE"], numbered(items), lambda it: it["go"](), question="")


def update_command():
    """None when this copy wasn't put here by the installer."""
    if not (HERE / ".installed").exists():
        return None
    raw = f"https://raw.githubusercontent.com/{REPO}/main/install"
    return f'curl -fsSL {raw}.cmd -o "%TEMP%\\forensic-install.cmd" && "%TEMP%\\forensic-install.cmd" --quiet' if system.WINDOWS else f"curl -fsSL {raw}.sh | sh -s -- --quiet"


def update():
    cmd = update_command()
    if not cmd:
        print("  This copy wasn't installed with the installer, so there's nothing to update.")
        return 1
    return subprocess.call(cmd, shell=True)


def plain(paths, tool):
    """Without a menu: for scripts, and when the output goes to a file."""
    def step(x, text=""):
        if text and text != step.last:
            print(f"  {text}", flush=True)
            step.last = text
    step.last = ""
    try:
        if len(paths) == 1 and scanfile.is_scan(paths[0]):
            about, results = scanfile.read(paths[0], {t.id for t in C.TOOLS} | {"scan"})
            r = results.get("scan") or next(iter(results.values()))
            print(f"\n  {about['name']}: " + ", ".join(f"{C.BY_ID[t].name} {len(x.events):,}" for t, x in results.items() if t != "scan"))
            name = about["name"]
        else:
            case = C.Case(paths, step)
            if tool not in (None, "scan") and tool not in case.found:
                raise Problem(f"Nothing here for {C.BY_ID[tool].name}.")
            r, name = case.scan(step) if tool in (None, "scan") else case.run(tool, step), case.name
        print(f"\n  {len(r.events):,} {r.unit}")
        for n in r.notes:
            print(f"  ! {n['title']}" + (f" ({len(n['events']):,})" if n["events"] else ""))
        for x in r.warnings:
            print(f"  - {x}")
        if getattr(r, "parts", None):
            print(f"\n  Saved: {keep(case, r)}")
        print(f"  Page:  {page.save(r, name)}")
        return 0
    except Problem as e:
        print(f"\n  {e}")
        return 1


def recover_screen(app, case, r):
    def save(chosen):
        folder = new_folder(f"from {case.name}".replace("/", "-"))

        def done(res):
            good, failed = res
            app.toast(f"{plural(len(good), 'file')} saved" + (f", {len(failed)} couldn't be" if failed else ""), "ok" if good else "err")
            if good and not os.environ.get("FORENSIC_QUIET"):
                reveal(good[0])
        app.push(Work(app, [case.name, "SAVE FILES"], "SAVING FILES", lambda step: r.recover.write(chosen, folder, step), done))
    return ListScreen(app, [case.name, "SAVE FILES"], [Col("NAME", lambda i: i["name"]), Col("SIZE", lambda i: muted(human_size(i["size"])), 10, ">"), Col("STATE", lambda i: i["state"] if i["good"] else c(i["state"], T.yellow), 18), Col("WAS IN", lambda i: muted(i["path"]))],
                      lambda: r.recover.items, ident=id, checkable=True, bulk=("save", save), extra_keys={"ctrl-a": lambda _: None},
                      summary=lambda items: [muted("Tick files with space, then press enter. They go to a new folder in Downloads.")])


def tools_screen(app):
    def lines(w):
        out, group = [], None
        for t in C.TOOLS:
            if t.group != group:
                group = t.group
                out += ([""] if out else []) + [b(accent(group.upper()))]
            out.append(fit(b(t.name), 20) + muted(t.desc))
        return out + ["", b(accent("FULL SCAN")), muted("Runs the timeline tools together and looks for connections, like a program that was"), muted("downloaded, started and then deleted.")]
    return tui.Pager(app, ["THE TOOLS"], lines)


def pages_screen(app):
    def bulk(items):
        good, why = move_to_trash(items)
        app.toast(f"Moved {plural(len(items), 'page')} to the Trash" if good else why or "That didn't work", "ok" if good else "err")
        return "reload"

    def drop(p):
        if p:
            app.push(confirm(app, "Saved pages", f"Move “{p.stem}” to the Trash?", lambda: (bulk([p]), screen.reload()), crumbs=["SAVED PAGES"]))
    screen = ListScreen(app, ["SAVED PAGES"], [Col("PAGE", lambda p: p.stem), Col("SIZE", lambda p: muted(human_size(p.stat().st_size)), 10, ">"), Col("MADE", lambda p: muted(ago_long(p.stat().st_mtime)), 18)],
                        page.saved, ident=str, on_open=open_path, extra_keys={"delete": drop}, hints=[("del", "trash")], empty="Nothing saved yet. Every tool saves its page here, where only you can read it.")
    return screen


def setup_screen(app):
    def lines(w):
        out = [b("HELPER PROGRAMS"), ""]
        for name, yes, why in (("The Sleuth Kit", disk.ready(), "deleted files on drives and disk images"), ("Volatility", memory.ready(), "memory dumps")):
            out.append((ok if yes else bad)(fit(name, 18) + muted(("ready, for " if yes else "missing, needed for ") + why)))
        n = page.saved()
        return out + ["", b("YOUR DATA"), "", muted(f"{plural(len(n), 'saved page')}, {human_size(sum(p.stat().st_size for p in n))}, in {short(page.OUT)}"), muted("Evidence is only ever read. Nothing is sent anywhere.")]

    def install(cmd, title):
        def go(_):
            app.external(cmd, title)
            return "reload"
        return go

    def still(_):
        app.state.set("still", not app.state.get("still"))
        return "stay"
    vol = memory.HOME / "volatility"
    if system.WINDOWS:
        kit = memory.HOME / "sleuthkit"
        get_kit = f'mkdir "{kit}" 2>nul & curl -fL https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.12.1/sleuthkit-4.12.1-win32.zip -o "%TEMP%\\tsk.zip" && tar -xf "%TEMP%\\tsk.zip" -C "{kit}"'
        get_vol = f'"{sys.executable}" -m venv "{vol}" && "{vol}\\Scripts\\python" -m pip install volatility3'
    else:
        get_kit, get_vol = "brew install sleuthkit", f"/usr/bin/python3 -m venv {shlex.quote(str(vol))} && {shlex.quote(str(vol))}/bin/pip install volatility3"
    newer = update_command()
    return DashScreen(app, ["SETUP"], lines, actions=lambda: [
        Action("[↓]", "UPDATE FORENSIC", lambda _: (app.external(newer, "Updating"), app.quit()), "then start it again") if newer else None,
        None if disk.ready() else Action("[+]", "INSTALL THE SLEUTH KIT", install(get_kit, "Installing The Sleuth Kit"), "to find deleted files on drives"),
        None if memory.ready() else Action("[+]", "INSTALL VOLATILITY", install(get_vol, "Installing Volatility"), "to read memory dumps"),
        Action("[~]", "TURN THE ANIMATION " + ("ON" if app.state.get("still") else "OFF"), still, "the glitch in the banner")])


class StatusBar:
    """The line at the very bottom on Windows: what it's doing, which PC, which rights, free space, time."""

    BACK, HOT = tui.rgb("3a0810"), tui.rgb("c40d27")

    def __init__(self, app):
        self.app, self.name = app, system.computer()
        self.rights = "ADMINISTRATOR" if system.is_admin() else "NO ADMIN RIGHTS"
        self.disk = system.this_pc() or Path("/")

    def __call__(self, w):
        top = self.app.stack[-1]
        busy = isinstance(top, Work) and not top.over
        if busy:
            n = int(top.at * 12)
            sec = int(time.time() - top.began)
            state = f" {top.title} {top.at * 100:3.0f}% {'█' * n}{'░' * (12 - n)} {sec // 60}:{sec % 60:02d} "
            codes = f"\x1b]0;Forensic: {top.at * 100:.0f}%\x07\x1b]9;4;1;{int(top.at * 100)}\x07"
        else:
            state = " PROBLEM " if isinstance(top, Work) and top.error else " SCAN COMPLETE " if isinstance(top, ScanDone) else " READY "
            codes = "\x1b]0;Forensic\x07\x1b]9;4;0;0\x07"
        try:
            free = f"{human_size(shutil.disk_usage(self.disk).free)} free"
        except OSError:
            free = ""
        left, right = [self.name, self.rights], [x for x in (free, time.strftime("%H:%M")) if x]
        while left and len(state) + sum(len(x) + 3 for x in left + right) + 2 > w:  # narrow window
            left.pop(0)
        a, z = "".join(f" {x} │" for x in left), "│".join(f" {x} " for x in right)
        gap = " " * max(0, w - len(state) - len(a) - len(z))
        return tui.bg(self.HOT) + tui.fg((255, 255, 255)) + state + tui.bg(self.BACK) + tui.fg(tui.INK) + a + gap + z, codes


# ═══════════════════════════════════════ start ═══════════════════════════════════════

def find_tool(word):
    word = word.lower().strip()
    if word in ("scan", "full", "fullscan"):
        return "scan"
    for test in (lambda t: word == t.id, lambda t: word in t.words.split() or word in t.name.lower().split(), lambda t: len(word) > 2 and (t.id.startswith(word) or any(x.startswith(word) for x in (t.words + " " + t.name.lower()).split()))):
        hit = next((t.id for t in C.TOOLS if test(t)), None)
        if hit:
            return hit
    return None


def main(argv):
    if argv and argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    if argv and argv[0] in ("-v", "--version", "version"):
        print(VERSION)
        return 0
    if argv and argv[0] in ("tools", "list"):
        for t in C.TOOLS:
            print(f"  {t.id:<10} {t.name:<18} {t.desc}")
        return 0
    if argv and argv[0] == "update":
        return update()
    if argv and argv[0] == "open":
        argv = argv[1:]
    tui.STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(tui.STATE_DIR, 0o700)
    app = App()
    app.after_load = None
    if system.WINDOWS or os.environ.get("FORENSIC_BAR"):
        app.status_bar = StatusBar(app)
    paths = [a for a in argv if os.path.exists(os.path.expanduser(a))]
    words = [a for a in argv if a not in paths]
    tool = find_tool(words[0]) if words else None
    if words and (not tool or len(words) > 1):
        print(f"\n  There's no file or tool called “{words[-1] if tool else words[0]}”.\n{USAGE}")
        return 1
    if tool == "scan" and not paths and system.WINDOWS:
        paths = [str(system.this_pc())]
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return plain([os.path.expanduser(p) for p in paths], tool) if paths else print(USAGE) or 0
    if tool:
        def go(screen):
            if tool in screen.case.found or tool == "scan" and any(t.scan and t.id in screen.case.found for t in C.TOOLS):
                screen.start(tool)
            else:
                app.toast(f"Nothing here for {C.BY_ID[tool].name}", "err")
        app.after_load = go
    if paths:
        app.later.append(lambda: load(app, [os.path.expanduser(p) for p in paths]))
    elif tool:
        app.later.append(lambda: app.push(LoadScreen(app, scan=tool == "scan")))

    def bail(*_):
        raise SystemExit(1)
    signal.signal(signal.SIGTERM, bail)
    if not system.WINDOWS:
        signal.signal(signal.SIGHUP, bail)
    try:
        with (tui.WinTerminal if system.WINDOWS else Terminal)() as term:
            app.run(term, [Home(app)])
    except Exception:
        log = tui.STATE_DIR / "crash.log"
        log.write_text(traceback.format_exc(), encoding="utf-8")
        print(f"Forensic hit a snag and closed. Details: {short(log)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
