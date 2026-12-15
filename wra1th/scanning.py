"""Everything around a scan: finding evidence, showing the scan while it runs, what it found, and opening scans again."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import threading
import time
import traceback
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import system
import tui
from banner import noise
from readers import case as C, disk, jsonfiles, memory, pack, page, scanfile
from readers.common import Problem, SQLITE_MAGIC, db_tables, head, walk
from readers.fullscan import SLOW
from readers.recover import new_folder
from tui import Body, Col, ListScreen, Menu, Screen, T, accent, ago_long, ask, b, c, choose, chrome, confirm, faint, fit, human_size, item, muted, open_path, plural, reveal, section, short, spinner

quiet = lambda: bool(os.environ.get("WRA1TH_QUIET"))  # for tests: don't open the browser
LEVELS = {"high": ("important", 3), "medium": ("to check", 2), "low": ("small", 1)}


def bars(level):
    """▌▌▌ like the bars on a phone: how much a finding matters."""
    n = LEVELS[level][1]
    return c("▌" * n, {3: T.accent, 2: T.yellow, 1: T.muted}[n]) + faint("▌" * (3 - n))


# ═══════════════════════════════════════ finding evidence ═══════════════════════════════════════

NAMES = {"history", "places.sqlite", "history.db", "system", "software", "sam", "ntuser.dat", "amcache.hve", "$mft", "mft", "$j", "activitiescache.db", "setupapi.dev.log"}
ENDS = (".evtx", ".pcap", ".pcapng", ".mem", ".vmem", ".dmp", ".lime", ".dd", ".e01", ".raw", ".vhd", ".vmdk", ".001", ".pf", ".hve")
BROWSER_TABLES = ({"urls", "visits"}, {"moz_places"}, {"history_items"})


def what_is(f):
    """A short description when a file is evidence, otherwise an empty string."""
    low, h = f.name.lower(), head(f, 1024)
    if low.endswith(jsonfiles.ENDS):
        return {"history": "Browser history", "known": "Saved list"}.get(jsonfiles.what(f), "")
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
                groups.setdefault((f.parent, "Saved scan"), []).append(f)
            elif (low in NAMES or low.endswith(ENDS + jsonfiles.ENDS)) and str(f) not in seen:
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


def type_path(app, start="", then=None):
    def check(v, _):
        missing = [p for p in unquote(v) if not os.path.exists(p)]
        return None if unquote(v) and not missing else f"{missing[0] if missing else 'That'} isn't there"
    return ask(app, "What should I read?", "Drag a file, folder or drive here, or type where it is", lambda v: load(app, unquote(v), then), placeholder="~/Downloads/History", default=start, validate=check, crumbs=["OPEN"])


def drop_in(app, text, then=None):
    """A file dragged onto the window opens straight away. Anything that isn't there becomes a question."""
    paths = unquote(text)
    if paths and all(os.path.exists(p) for p in paths):
        load(app, paths, then)
    else:
        app.push(type_path(app, text, then))


class Picker(ListScreen):
    """A list where you can also drag a file onto the window, or start typing a path."""
    then = None

    def dropped(self, text):
        drop_in(self.app, text, self.then)

    def key(self, k):
        if k in ("/", "~", "'", '"') and not self.q:
            self.app.push(type_path(self.app, k, self.then))
        else:
            super().key(k)


class PickEvidence(Picker):
    def __init__(self, app, title, then=None):
        self.then = then
        other = {"path": None, "name": "Drag something here, or type a path…", "what": "", "where": ""}
        super().__init__(app, [title], [Col("NAME", lambda r: r["name"] if r["path"] else accent(r["name"])), Col("WHAT IT IS", lambda r: muted(r["what"]), 30), Col("WHERE", lambda r: muted(r["where"]), 26)],
                         lambda: [other] + candidates(app), ident=lambda r: str(r["path"]), on_open=lambda r: load(app, [r["path"]], then) if r["path"] else app.push(type_path(app, "", then)), loading="Looking for drives and evidence in Downloads, Desktop and Documents…")


# ═══════════════════════════════════════ working ═══════════════════════════════════════

class Stopped(BaseException):
    """The person left while something was running. Not an Exception, so no tool mistakes it for a broken file."""


def paint(at, n):
    """A progress bar whose front edge dissolves into smoke, like the banner."""
    full, t, out, last = at * n, time.time(), [], None
    for i in range(n):
        gone = (full - i) / 7
        x = gone - noise(i * 0.7, t * 2.4) * 0.9 if at < 1 else 1
        ch = "█" if x > 0.55 else "▓" if x > 0.35 else "▒" if x > 0.12 else "░" if x > -0.12 else " "
        near = max(0.0, 1 - abs((t * 0.55 % 1.5) * n - i) / 6) if at < 1 else 0  # a light runs along it
        col = tui.mix(tui.mix(tui.rgb("7d0a1b"), T.accent, min(1, (i + 1) / max(full, 1))), tui.rgb("ffffff") if T.dark else tui.rgb("3a0810"), near * 0.55)
        if ch == " ":
            ch, col = "·", T.faint
        if col != last:
            out.append(tui.fg(col))
            last = col
        out.append(ch)
    return "".join(out) + tui.FG_OFF


def clock(sec):
    return f"{int(sec) // 60}:{int(sec) % 60:02d}"


class Work(Screen):
    """Runs something in the background and shows how far it is."""
    careful = False  # True: one stray key doesn't stop it

    def __init__(self, app, crumbs, title, job, done):
        super().__init__(app)
        self.crumbs, self.title, self.done = crumbs, title, done
        self.at, self.text, self.result, self.error, self.over, self.left, self.asked = 0.0, "Starting…", None, None, False, False, 0
        self.began = time.time()

        def go():
            try:
                self.result = job(self.step)
                if self.left:
                    return
            except Stopped:
                return
            except Problem as e:
                self.error = str(e)
            except Exception as e:
                log = tui.STATE_DIR / "crash.log"
                log.write_text(traceback.format_exc(), encoding="utf-8")
                self.error = f"Something unexpected went wrong ({type(e).__name__}). The details are in {short(log)}"
            self.over, app.dirty = True, True
        threading.Thread(target=go, daemon=True).start()

    def step(self, x, text=""):
        if self.left:
            raise Stopped
        if x is not None:
            self.at = max(self.at, min(x, 1.0))
        self.text = text or self.text

    def on_leave(self):
        self.left = True

    def animating(self):
        return not self.over

    def tick(self):
        if self.over and not self.error and self.app.stack[-1] is self:
            self.app.stack.pop()
            self.done(self.result)
            self.app.dirty = True

    def progress(self, body, w):
        n = max(10, min(w - 20, 92))
        body.add("   " + paint(self.at, n) + b(f"  {self.at * 100:3.0f}%"))
        body.add()

    def trouble(self, body, w):
        for ln in tui.wrap(self.error, min(w - 8, 90)):
            body.add("   " + c(ln, T.yellow))
        body.add()
        body.add("   " + muted("Press ← to go back."))

    def render(self, w, h):
        body = Body(self.app)
        body.add("   " + b(self.title) + muted("   " + clock(time.time() - self.began)))
        body.add()
        if self.error:
            self.trouble(body, w)
        else:
            self.progress(body, w)
            body.add("   " + muted(fit(self.text, w - 8, pad=False)))
        return chrome(self.app, w, h, self.crumbs, body, [("←", "back" if self.error else "stop")])

    def key(self, k):
        if k in ("left", "esc", "q", "backspace", "enter", "ctrl-c"):
            if self.careful and not self.over and time.time() - self.asked > 4:
                if k != "enter":
                    self.asked = time.time()
                    self.app.toast("Press ← once more to stop the scan", "info")
                return
            self.app.pop()


class LiveScan(Work):
    """The scan while it runs: every tool with what it has found so far."""
    careful = True

    def __init__(self, app, source, days=None, more=None):
        self.name = source.name if isinstance(source, C.Case) else system.computer()
        self.tools, self.finds, self.total, self.seen, self.days = [], [], 0, 0.0, days
        title = "QUICK SCAN" if days else "SCANNING"
        super().__init__(app, [title.replace("SCANNING", "SCAN"), self.name], f"{title}  {self.name}", lambda step: self.job(step, source, more or {}), self.finish)

    def job(self, step, source, more):
        case = source if isinstance(source, C.Case) else C.Case(source, lambda x, t="": step((x or 0) * .06, t or "Looking through the drive…"))
        self.tools = [[t, "waiting", ""] for t in C.TOOLS if t.scan and t.id in case.found and not (self.days and t.id in SLOW)]
        r = case.scan(lambda x, t="": step(.06 + (x or 0) * .86, t), days=self.days, watch=self.watch, **more)
        step(.93, "Weighing what matters…")
        about = about_of(case, self.days)
        pack.of(r)
        step(.96, "Building the page…")
        r.page = page.save(r, about["name"], about)
        step(.98, "Saving the scan…")
        path = keep(case, r, about)
        step(1, "Done")
        return case, r, about, path

    def watch(self, tool, state, what):
        if self.left:
            raise Stopped
        row = next((x for x in self.tools if x[0] is tool), None)
        if not row:
            return
        row[1] = state
        if state == "done":
            self.total += len(what.events)
            row[2] = f"{len(what.events):,} {what.unit}"
            self.finds += [(n["title"], len(n["events"])) for n in what.notes]
        elif state in ("empty", "failed"):
            row[2] = "nothing here" if state == "empty" else "couldn't finish"

    def finish(self, got):
        case, r, about, path = got
        self.app.push(Results(self.app, about, {"scan": r, **{t.id: part for t, part in r.parts}}, path, case, fresh=time.time() - self.began))

    def render(self, w, h):
        self.seen += (self.total - self.seen) * .18  # the number runs up instead of jumping
        body = Body(self.app)
        body.add("   " + b(self.title) + muted("   " + clock(time.time() - self.began)) + (muted("   ") + accent(f"{round(self.seen):,}") + muted(" events") if self.total else ""))
        body.add()
        if self.error:
            self.trouble(body, w)
            return chrome(self.app, w, h, self.crumbs, body, [("←", "back")])
        self.progress(body, w)
        room = h - 6 - len(body) - 2
        wide = w >= 104 and self.finds
        lw = 56 if wide else w - 6
        left = []
        for t, state, text in self.tools:
            mark = {"waiting": faint("·"), "working": accent(spinner()), "done": accent("✓"), "empty": faint("–"), "failed": c("!", T.yellow)}[state]
            if state == "working":
                text = re.sub(r"^.*?: ", "", self.text, count=1) if self.text.startswith(t.name) else "working…"
            name = b(fit(t.name, 20)) if state == "working" else fit(t.name, 20) if state == "done" else faint(fit(t.name, 20))
            left.append(f"{mark} {name} " + (fit(text, lw - 24, pad=False) if state == "done" else muted(fit(text, lw - 24, pad=False))))
        if len(left) > room:  # a low window: keep the one that's busy in view
            at = next((i for i, x in enumerate(self.tools) if x[1] == "working"), len(left) - 1)
            start = max(0, min(at - room // 2, len(left) - room))
            left = left[start:start + room]
        right = [b(muted("WORTH A LOOK"))] + [accent("▌ ") + fit(title, w - lw - 18, pad=False) + (muted(f"  {n:,}") if n else "") for title, n in self.finds][-(room - 1):]
        for i in range(max(len(left), min(room, len(right)) if wide else 0)):
            a, z = left[i] if i < len(left) else "", right[i] if wide and i < len(right) else ""
            body.add("   " + (fit(a, lw) + "    " + z if wide else a))
        if not wide and self.finds and h - 6 - len(body) >= 4:
            body.add()
            for title, n in self.finds[-(h - 6 - len(body)):]:
                body.add("   " + accent("▌ ") + fit(title, w - 18, pad=False) + (muted(f"  {n:,}") if n else ""))
        if not self.tools:
            body.add("   " + accent(spinner()) + " " + muted(self.text))
        return chrome(self.app, w, h, self.crumbs, body, [("←", "stop")])


# ═══════════════════════════════════════ starting a scan ═══════════════════════════════════════

def load(app, paths, then=None):
    """Open evidence: a saved scan is shown, anything else becomes a case with tools. then(case screen) goes on from there."""
    paths = [str(p) for p in paths]
    if len(paths) == 1 and scanfile.is_scan(paths[0]):
        open_scan(app, paths[0])
        return

    def done(case):
        mine = [str(Path(p).resolve()) if not system.is_device(p) else p for p in paths]
        if len(mine) == 1 and not system.is_device(mine[0]):
            app.state.set("evidence", mine + [p for p in app.state.get("evidence", []) if p not in mine][:7])
        while len(app.stack) > 1:
            app.stack.pop()
        app.push(CaseScreen(app, case))
        if then:
            then(app.stack[-1])
    app.push(Work(app, ["OPEN"], "READING", lambda step: C.Case(paths, step), done))


def can_scan(case):
    return any(t.scan and t.id in case.found for t in C.TOOLS)


def scan_first(screen):
    if can_scan(screen.case):
        screen.start("scan")


def start_scan(app, days=None):
    """This PC on Windows, a drive or file everywhere else. Asks nothing: Windows only wants to know about permission."""
    if not system.WINDOWS:
        app.push(PickEvidence(app, "SCAN", scan_first))
        return
    if not system.is_admin() and not quiet():
        if system.restart_as_admin(["scan"] + (["--quick"] if days else [])):
            app.handed_over = True
            app.quit()
            return
        app.toast("Without permission: started programs and Windows' own logs are skipped", "info")
    app.push(LiveScan(app, [system.this_pc()], days))


def about_of(case, days=None):
    live = len(case.paths) == 1 and system.is_live(case.paths[0])
    return {"name": system.computer() if live else case.name, "kind": ("This PC" if live else case.kind) + (f", the last {days} days" if days else ""), "note": case.note, "made": int(time.time())}


def keep(case, r, about):
    """Every scan ends up as one file on the desktop."""
    stem = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", f"WRA1TH {about['name']} {time.strftime('%Y-%m-%d %H.%M')}")
    path, n = system.desktop() / (stem + scanfile.EXT), 2
    while path.exists():
        path, n = path.with_name(f"{stem} ({n}){scanfile.EXT}"), n + 1
    return scanfile.save(path, {"scan": r, **{t.id: part for t, part in r.parts}}, about)


# ═══════════════════════════════════════ what a scan found ═══════════════════════════════════════

def save_json(app, results, about, what=""):
    """Everything in one JSON file in Downloads, next to the ones that are there already."""
    name = " ".join(x for x in ("WRA1TH", re.sub(r"(?i)(\.(json|jsonl|ndjson))+$", "", about.get("name") or "scan"), what) if x)
    stem = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", name)[:150].strip()
    where, n = Path.home() / "Downloads" / f"{stem}.json", 2
    while where.exists():
        where, n = where.with_name(f"{stem} {n}.json"), n + 1

    def job(step):
        step(0.1, "Writing every event…")
        where.parent.mkdir(parents=True, exist_ok=True)
        return scanfile.save_json(where, results, about)

    def done(path):
        app.toast(f"Saved in Downloads: “{path.name}”")
        if not quiet():
            reveal(path)
    app.push(Work(app, [about.get("name") or "SCAN", "JSON"], "SAVING", job, done))


class Results(Screen):
    """After a scan, and when a saved one is opened: how it looks, and what you can do with it."""

    def __init__(self, app, about, results, path=None, case=None, fresh=0):
        super().__init__(app)
        self.about, self.results, self.path, self.case, self.fresh = about, results, path, case, fresh
        self.main = results.get("scan") or next(iter(results.values()))
        self.data = pack.of(self.main)
        self.menu = None
        self.build()

    def build(self):
        from ask_ai import CopyScreen
        app, n = self.app, len(self.data["findings"])
        items = [item("read", "", "READ IT", "in your browser, the important things first", go=self.read),
                 item("copy", "", "COPY FOR AI", "with a ready question, or only the data", go=lambda: app.push(CopyScreen(app, self.main, self.about)))]
        if n:
            items.append(item("finds", "", "FINDINGS", f"{plural(n, 'thing')} that stood out, and why", go=lambda: app.push(Findings(app, self))))
        if len(self.results) > 1:
            items.append(item("tools", "", "TOOL BY TOOL", plural(len(self.results) - 1, "tool"), go=lambda: app.push(ToolList(app, self))))
        items.append(item("csv", "", "SAVE AS SPREADSHEETS", "every event, one file per area, in Downloads", go=self.sheets))
        items.append(item("json", "", "SAVE AS JSON", "everything in one file, for other programs, in Downloads", go=lambda: save_json(app, self.results, self.about)))
        if self.path:
            items += [item(str(p), "", f"COPY TO {name.upper()}", "to take it to another computer", go=lambda p=p: self.carry(p)) for p, name in system.sticks()]
            items.append(item("show", "", "SHOW THE FILE", short(self.path), go=lambda: reveal(self.path)))
        items.append(item("home", "", "DONE", "", go=app.home))
        self.menu = Menu(items, self.menu and self.menu.current["key"], on_pick=lambda it: it["go"]())

    def on_show(self):
        self.build()

    def read(self):
        r = self.main
        if not getattr(r, "page", None) or not os.path.exists(r.page):
            r.page = page.save(r, self.about["name"], self.about)
        if not quiet():
            open_path(r.page)
        self.app.toast("Opened in your browser")

    def sheets(self):
        name = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", f"WRA1TH {self.about['name']} spreadsheets")
        where, n = Path.home() / "Downloads" / name, 2
        while where.exists():
            where, n = where.with_name(f"{name} {n}"), n + 1

        def done(files):
            self.app.toast(f"{plural(len(files), 'file')} in Downloads, in “{where.name}”")
            if not quiet():
                open_path(where)
        self.app.push(Work(self.app, [self.about["name"], "SPREADSHEETS"], "SAVING", lambda step: pack.folder(self.data, where, self.about), done))

    def carry(self, to):
        def job(step):
            step(0.1, "Copying…")
            shutil.copyfile(self.path, Path(to) / Path(self.path).name)
        self.app.push(Work(self.app, [self.about["name"]], f"COPYING TO {to}", job, lambda _: self.app.toast(f"Copied to {to}")))

    def render(self, w, h):
        body, a, d = Body(self.app), self.about, self.data
        body.add("   " + b(a["name"] or "Scan") + muted("   " + "  ·  ".join(x for x in (a.get("kind"), a.get("note"), time.strftime("%d %b %Y, %H:%M", time.localtime(max(0, min(a.get("made") or 0, 4102444800)))) if a.get("made") else "") if x)))
        body.add()
        found = Counter(f["level"] for f in d["findings"])
        words = "   ".join(b(str(found[k])) + " " + muted(LEVELS[k][0]) for k in LEVELS if found[k])
        body.add("   " + b(accent(d["scoreWords"])) + "   " + words + muted(("   " if words else "") + f"{len(self.main.events):,} events" + (f" in {clock(self.fresh)}" if self.fresh else "")))
        low = h - 6 - len(body) - len(self.menu.items) - 3
        take = d["findings"][:max(0, min(low - 1, 8))]
        if take:
            body.add()
            for f in take:
                tw = min(40, w // 2 - 8)
                body.add("   " + bars(f["level"]) + " " + fit(f["title"], tw) + " " + muted(fit(", ".join(f["names"]), max(8, w - tw - 33), pad=True)) + " " + faint(f["proof"]), click=lambda f=f: self.app.push(finding(self.app, self, f)))
            more = len(d["findings"]) - len(take)
            if more > 0 and h - 6 - len(body) - len(self.menu.items) >= 2:
                body.add("       " + faint(f"and {more} more"))
        warn = self.main.warnings
        body.add()
        spare = h - 6 - len(body) - len(self.menu.items)
        self.menu.render(body, w, h - 6 - len(body))
        if warn and spare >= 3:
            body.add()
            for x in warn[:spare - 1]:
                body.add("   " + c("! ", T.yellow) + muted(fit(x, w - 8, pad=False)))
        return chrome(self.app, w, h, ["RESULTS" if self.fresh else "SCAN"], body, [("↑↓", "move"), ("enter", "do it"), ("←", "home"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.home()


def finding(app, screen, f):
    data = screen.data

    def lines(w):
        out = [bars(f["level"]) + "  " + b(f["title"]) + muted(f"   {LEVELS[f['level']][0]}" + (f"  ·  {f['proof'].lower()}" if f["proof"] else "")), ""]
        for a, v in (("WHY IT MATTERS", f["why"]), ("IT CAN BE HARMLESS", f["innocent"]), ("CHECK NEXT", f["next"])):
            if v:
                out += [b(muted(a)), *tui.wrap(v, min(w, 92)), ""]
        out.append(b(muted(plural(len(f["events"]), "EVENT").upper())))
        for i in list(reversed(f["events"]))[:400]:
            e = pack.full(data["events"][i])
            out.append(muted(fit(time.strftime("%d %b %Y %H:%M", time.localtime(e[0] / 1e6)) if e[0] and 0 < e[0] < 4e15 else "no time", 19)) + fit(e[2] or "", min(44, w // 2)) + " " + muted(e[3] or e[6] or ""))
        return out
    return tui.Pager(app, ["FINDINGS", f["title"]], lines)


class Findings(ListScreen):
    def __init__(self, app, screen):
        day = lambda f: time.strftime("%d %b %Y", time.localtime(f["last"] / 1e6)) if f["last"] and 0 < f["last"] < 4e15 else ""
        super().__init__(app, ["FINDINGS"], [Col("", lambda f: bars(f["level"]), 3), Col("WHAT", lambda f: f["title"]), Col("WHERE", lambda f: muted(", ".join(f["names"]))), Col("PROOF", lambda f: muted(f["proof"]), 16), Col("LAST", lambda f: muted(day(f)), 12)],
                         lambda: screen.data["findings"], ident=lambda f: f["id"], on_open=lambda f: app.push(finding(app, screen, f)),
                         summary=lambda _: [muted("They show where to look first. None of them proves that somebody did something wrong.")])


class ToolList(Screen):
    def __init__(self, app, screen):
        super().__init__(app)
        self.screen = screen
        self.case = screen.case or SimpleNamespace(name=screen.about["name"] or "Scan")
        self.menu = Menu([item(t.id, "", t.name.upper(), t.desc, badge=muted(f"{len(screen.results[t.id].events):,} {screen.results[t.id].unit} "), go=lambda t=t: self.app.push(ToolResult(self.app, self, t.id, screen.results[t.id])))
                          for t in C.TOOLS if t.id in screen.results], on_pick=lambda it: it["go"]())
        self.about = screen.about

    def render(self, w, h):
        body = Body(self.app)
        self.menu.render(body, w, h - 6)
        return chrome(self.app, w, h, [self.about["name"], "TOOL BY TOOL"], body, [("↑↓", "move"), ("→", "open"), ("←", "back"), ("q", "quit")])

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


class OpenList(Picker):
    """The scans on this computer. then(path) gets the one that's picked; without it, the scan opens."""

    def __init__(self, app, pick=None):
        go = pick or (lambda f: open_scan(app, f))
        super().__init__(app, ["OPEN A SCAN" if not pick else "WHICH SCAN?"], [Col("SCAN", lambda f: f.stem if f else accent("Drag a file here, or type a path…")), Col("MADE", lambda f: muted(ago_long(f.stat().st_mtime)) if f else "", 18), Col("SIZE", lambda f: muted(human_size(f.stat().st_size)) if f else "", 9, ">"), Col("WHERE", lambda f: muted(short(f.parent)) if f else "", 26)],
                         lambda: ([] if pick else [None]) + scans(), ident=str, on_open=lambda f: go(f) if f else app.push(type_path(app)), loading="Looking for scans…", empty="No scans on this computer yet. Choose SCAN first.")


def read_scan(path, step=lambda *_: None):
    step(0.2, "Reading the scan…")
    about, results = scanfile.read(path, {t.id for t in C.TOOLS} | {"scan"})
    return about, results, results.get("scan") or next(iter(results.values()))


def open_scan(app, path):
    def job(step):
        about, results, first = read_scan(path, step)
        step(0.6, "Building the page…")
        first.page = page.save(first, about["name"], about)
        return about, results, first

    def done(got):
        about, results, first = got
        app.home()
        app.push(Results(app, about, results, Path(path)))
        if not quiet():
            open_path(first.page)
    app.push(Work(app, ["OPEN A SCAN"], "OPENING", job, done))


# ═══════════════════════════════════════ single tools ═══════════════════════════════════════

class CaseScreen(Screen):
    """The loaded evidence, and the tools that have something to work with."""

    def __init__(self, app, case):
        super().__init__(app)
        self.case, self.results, self.menu, self.about = case, {}, None, about_of(case)
        self.build()

    def build(self):
        case, items, n = self.case, [], 0
        sel = self.menu.current["key"] if self.menu and self.menu.current else None
        scan = [t for t in C.TOOLS if t.scan and t.id in case.found]
        if len(scan) > 1:
            items.append(item("scan", "", "FULL SCAN", f"all {len(scan)} timeline tools at once, with connections between them"))
        for t in C.TOOLS:
            if t.id in case.found:
                if not n or items[-1].get("group") != t.group:
                    items.append(section(t.group.upper()))
                items.append(item(t.id, "", t.name.upper(), t.desc, badge=self.badge(t.id, case.found[t.id]), group=t.group))
                n += 1
        self.menu = Menu(items, sel, on_pick=lambda it: self.open(it["key"]))

    def badge(self, tool, text):
        r = self.results.get(tool)
        return (accent("✓ ") + b(f"{len(r.events):,} {r.unit}") if r else muted(text)) + " "

    def on_show(self):
        self.build()

    def open(self, tool):
        if tool in self.results:
            self.app.push(ToolResult(self.app, self, tool, self.results[tool]))
        else:
            self.start(tool)

    def start(self, tool, days=None):
        """Ask what has to be asked first, then go."""
        app, case = self.app, self.case
        uses = {tool} if tool != "scan" else {t.id for t in C.TOOLS if t.scan and t.id in case.found and not (days and t.id in SLOW)}
        need = [n for t, n, have in (("deleted", "The Sleuth Kit", disk.ready()), ("memory", "Volatility", memory.ready())) if t in uses and not have]
        if need and tool != "scan" and not (tool == "deleted" and case.found[tool] == "file table"):
            from main import setup_screen
            app.push(confirm(app, need[0], f"This tool needs {need[0]}, which is free. Open Settings to install it?", lambda: app.push(setup_screen(app))))
            return
        if "deleted" in uses and case.sudo:
            if app.external("sudo -v", "Reading the whole drive needs your Mac password", pause=False) != 0:
                app.toast("The drive wasn't unlocked", "err")
                return
        if "memory" in uses and memory.ready() and not memory.known_windows():
            def go(online):
                self.run(tool, {"memory": {"offline": not online}} if tool == "scan" else {"offline": not online}, days)
            app.push(choose(app, "Memory dump", "Volatility needs a description of this exact Windows version. Get it from Microsoft?",
                            [(True, "Yes, download it", "a few MB; only the version's code number is sent"), (False, "No, stay offline", "works only if the description is here already")], go, crumbs=["MEMORY DUMP"]))
            return
        self.run(tool, {}, days)

    def run(self, tool, more, days=None):
        app, case = self.app, self.case
        if tool == "scan":
            app.push(LiveScan(app, case, days, more))
            return
        name = C.BY_ID[tool].name.upper()

        def job(step):
            r = case.run(tool, lambda x, t="": step(x * 0.95 if x else x, t), **more)
            step(0.96, "Building the page…")
            r.page = page.save(r, case.name, self.about)
            return r

        def done(r):
            self.results[tool] = r
            if not quiet():
                open_path(r.page)
            app.push(ToolResult(app, self, tool, r))
        app.push(Work(app, [case.name, name], name, job, done))

    def render(self, w, h):
        case, body = self.case, Body(self.app)
        body.add("   " + b(case.name) + muted("   " + case.kind + (f", {case.note}" if case.note else "") + f"  ·  {plural(len(case.found), 'tool')} can read this"))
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


class ToolResult(Screen):
    """What one tool found."""

    def __init__(self, app, parent, tool, r):
        super().__init__(app)
        from ask_ai import CopyScreen
        self.parent, self.tool, self.r = parent, tool, r
        acts = [item("open", "", "READ IT", "everything it found, in your browser", go=self.show), item("copy", "", "COPY FOR AI", "with a ready question, or only the data", go=lambda: app.push(CopyScreen(app, r, parent.about)))]
        if getattr(r, "recover", None) and r.recover.items:
            good = sum(1 for i in r.recover.items if i["good"])
            acts.append(item("save", "", "SAVE FILES", f"{good:,} can be saved to Downloads", go=lambda: app.push(recover_screen(app, parent.case, r))))
        acts.append(item("json", "", "SAVE AS JSON", "everything it found, for other programs, in Downloads", go=lambda: save_json(app, {tool: r}, parent.about, r.title)))
        if isinstance(parent, CaseScreen):
            acts.append(item("again", "", "RUN AGAIN", "", go=self.again))
        self.menu = Menu(acts, on_pick=lambda it: it["go"]())

    def show(self):
        r = self.r
        if not getattr(r, "page", None) or not os.path.exists(r.page):
            r.page = page.save(r, self.parent.case.name, self.parent.about)
        open_path(r.page)

    def again(self):
        self.app.stack.pop()
        self.parent.start(self.tool)

    def render(self, w, h):
        r, body = self.r, Body(self.app)
        body.add("   " + accent(b(f"{len(r.events):,}")) + b(f" {r.unit}"))
        body.add()
        room = h - 6 - len(body) - len(self.menu.items) - 2
        looks = [("   " + accent("▌ ") + fit(n["title"], 46) + muted(f"{len(n['events']):,}" if n["events"] else "")) for n in r.notes]
        used = Counter(e["k"] for e in r.events).most_common()
        top = max((n for _, n in used), default=1)
        kinds = ["   " + fit(r.kinds[k]["label"], 32) + c("█" * max(1, round(n / top * 24)), T.accent if not r.kinds[k]["dim"] else T.faint) + muted(f" {n:,}") for k, n in used]
        facts = ["   " + fit(muted(a), 32) + fit(v, max(10, w - 38), pad=False) for a, v in r.facts]
        warn = ["   " + c("! ", T.yellow) + muted(x) for x in r.warnings]
        share = max(3, room // 2 - 1)
        for title, lines in (("WORTH A LOOK", looks[:share]), ("WHAT IT FOUND", kinds), ("FACTS", facts), ("NOTE", warn)):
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


def recover_screen(app, case, r):
    def save(chosen):
        folder = new_folder(f"from {case.name}".replace("/", "-"))

        def done(res):
            good, failed = res
            app.toast(f"{plural(len(good), 'file')} saved" + (f", {len(failed)} couldn't be" if failed else ""), "ok" if good else "err")
            if good and not quiet():
                reveal(good[0])
        app.push(Work(app, [case.name, "SAVE FILES"], "SAVING FILES", lambda step: r.recover.write(chosen, folder, step), done))
    return ListScreen(app, [case.name, "SAVE FILES"], [Col("NAME", lambda i: i["name"]), Col("SIZE", lambda i: muted(human_size(i["size"])), 10, ">"), Col("STATE", lambda i: i["state"] if i["good"] else c(i["state"], T.yellow), 18), Col("WAS IN", lambda i: muted(i["path"]))],
                      lambda: r.recover.items, ident=id, checkable=True, bulk=("save", save), extra_keys={"ctrl-a": lambda _: None},
                      summary=lambda items: [muted("Tick files with space, then press enter. They go to a new folder in Downloads.")])
