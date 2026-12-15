#!/usr/bin/python3
"""wra1th: see what happened on a PC, in a browser, on a disk or a network, and keep your commands and Docker one click away."""
from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
if (HERE / ".once").exists():  # a copy that removes itself keeps its own things in its own folder
    os.environ.setdefault("WRA1TH_HOME", str(HERE.parent / "data"))

import scanning
import system
import tui
from banner import Banner
from commands import CommandsScreen, Store, blanks, fill
from docker_tool import DockerScreen
from readers import case as C, disk, memory, page, scanfile
from readers.common import Problem
from scanning import drop_in, LiveScan, OpenList, PickEvidence, Results, Work, load, start_scan, type_path
from ask_ai import Prompts
from tui import (Action, App, Body, Col, DashScreen, ListScreen, Menu, Screen, Terminal, accent, ago_long, b, bad, confirm, chrome, fit, footer,
                 human_size, item, move_to_trash, muted, ok, open_path, plural, rule, short)

VERSION = "2.1.1"
REPO = "blanco16management-svg/wra1th"
OLD_HOMES = [Path.home() / ".config" / n for n in ("wraith", "forensic")]  # where this program kept its things under its old names, newest first
USAGE = """
  Just type  wra1th  and pick what you want with the arrows and enter.

  Shortcuts, typed exactly like this:

  wra1th lock        lock a file or folder: pick it from a list
  wra1th unlock      open something you locked
  wra1th scan        scan this PC
  wra1th toolbox     ports, programs, disk, network, servers
  wra1th commands    your saved commands
  wra1th docker      manage Docker
  wra1th update      get the newest version
  wra1th uninstall   take WRA1TH off this computer

  wra1th help more   everything else
"""
MORE = """
  wra1th scan --quick             only the last 7 days
  wra1th scan "D:\\"              a drive, folder or copied file
  wra1th open "my scan.wra1th"    read a scan
  wra1th run backup               run the saved command called backup here
  wra1th lock "photo.jpg"         lock this one straight away
  wra1th unlock "photo.jpg.wlock"
  wra1th history "History"        one tool on one file
  wra1th tools                    the names of those tools
"""


# ═══════════════════════════════════════ the start screen ═══════════════════════════════════════

class Home(Screen):
    def __init__(self, app, stats=""):
        super().__init__(app)
        self.banner, self.stats, self.menu = Banner(still=bool(app.state.get("still"))), stats, None
        self.build()

    def build(self):
        app = self.app
        rows = ([("scan", "SCAN THIS PC", "everything, one file", lambda: start_scan(app)), ("quick", "QUICK SCAN", "the last 7 days", lambda: start_scan(app, 7))] if system.WINDOWS else
                [("scan", "SCAN", "a drive, folder or file from a PC", lambda: start_scan(app))])
        rows += [("open", "OPEN A SCAN", "from this or another computer", lambda: app.push(OpenList(app))),
                 ("toolbox", "TOOLBOX", "lock files, ports, programs, disk, network, servers", lambda: app.push(toolbox(app))),
                 ("commands", "COMMANDS", "your own, one click runs them in a fresh window", lambda: app.push(CommandsScreen(app))),
                 ("docker", "DOCKER", "start, stop, logs and cleaning up", lambda: app.push(DockerScreen(app))),
                 ("prompts", "AI PROMPTS", "questions to ask about a scan", lambda: app.push(Prompts(app))),
                 ("other", "OTHER COMPUTERS", "copy the line that starts WRA1TH there", lambda: app.push(GetScreen(app))),
                 ("more", "MORE", "single tools, saved pages, settings", lambda: app.push(more_screen(app)))]
        self.menu = Menu([item(k, "", name, hint, go=go) for k, name, hint, go in rows], self.menu and self.menu.current["key"], on_pick=lambda it: it["go"]())

    def on_show(self):
        self.banner.still = bool(self.app.state.get("still"))
        self.build()

    def animating(self):
        return self.banner.moving()

    def line(self):
        """The download in numbers when it just came in, otherwise this computer in short."""
        if self.stats:
            return accent("▼ ") + muted(self.stats)
        return muted(f"v{VERSION}  ·  a scan only reads  ·  and stays on this computer")

    def render(self, w, h):
        body, n = Body(self.app, top=1), len(self.menu.items)
        big = w >= 72 and h >= n + 14
        for ln in self.banner.lines(w - 1) if big else ["", "    " + accent("░▒▓") + b("WRA1TH")]:
            body.add(ln)
        if not big or h > n + 15:
            body.add()
        body.add("    " + self.line())
        body.add()
        self.menu.render(body, w, h - 3 - len(body))
        rows = h - 3
        return [""] + list(body[:rows]) + [""] * max(0, rows - len(body)) + [rule(w), footer(self.app, w, [("↑↓", "select"), ("enter", "start"), ("q", "quit")], h - 1)]

    def key(self, k):
        self.banner.skip()
        if k in ("q", "esc"):
            self.app.quit()
        elif k in ("/", "~", "'", '"'):  # a file dragged onto the window starts like this
            self.app.push(type_path(self.app, k))
        elif k not in ("left", "h", "backspace"):
            self.menu.key(k)

    def dropped(self, text):
        if text.strip("'\" ").lower().endswith(".wlock"):
            import vault
            vault.drop(self.app, text)
        else:
            drop_in(self.app, text)


def toolbox(app):
    from toolbox import ToolboxScreen
    return ToolboxScreen(app)


# ═══════════════════════════════════════ on another computer ═══════════════════════════════════════

RAW = f"https://raw.githubusercontent.com/{REPO}/main/install"
LINES = [("WINDOWS", "in PowerShell, or Terminal on Windows 11", f"irm {RAW}.ps1 | iex"),
         ("WINDOWS COMMAND PROMPT", "in the old black window (cmd)", f'powershell -ExecutionPolicy Bypass -c "irm {RAW}.ps1 | iex"'),
         ("MAC", "in Terminal", f"curl -fsSL {RAW}.sh | sh")]


class GetScreen(Screen):
    """The one line that starts WRA1TH on another computer. Enter or a click copies it."""

    def __init__(self, app):
        super().__init__(app)
        self.menu = Menu([item(cmd, "", name, hint) for name, hint, cmd in LINES], on_pick=lambda it: self.copy(it["key"]))

    def copy(self, cmd):
        good = tui.copy_text(cmd)
        self.app.toast("Copied, now paste it on the other computer" if good else "Couldn't copy it", "ok" if good else "err")

    def render(self, w, h):
        body = Body(self.app)
        body.add("   " + muted("Pick the other computer to copy its line. Paste it there and press enter."))
        body.add()
        self.menu.render(body, w, h - 6 - len(body))
        body.add()
        for ln in tui.wrap(self.menu.current["key"], w - 8):
            body.add("   " + accent("▌ ") + ln)
        body.add()
        body.add("   " + muted("On Windows it asks whether to run once and disappear, or to stay."))
        return chrome(self.app, w, h, ["OTHER COMPUTERS"], body, [("↑↓", "move"), ("enter", "copy"), ("←", "back"), ("q", "quit")])

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


# ═══════════════════════════════════════ more ═══════════════════════════════════════

def more_screen(app):
    pages = page.saved()
    items = [item("load", "", "SINGLE TOOLS", "load a file, folder or drive and pick a tool", go=lambda: app.push(PickEvidence(app, "SINGLE TOOLS"))),
             item("tools", "", "WHAT THE TOOLS FIND", plural(len(C.TOOLS), "tool"), go=lambda: app.push(tools_screen(app))),
             item("pages", "", "SAVED PAGES", plural(len(pages), "page") if pages else "nothing saved yet", go=lambda: app.push(pages_screen(app))),
             item("setup", "", "SETTINGS", "updates, helper programs, animation", go=lambda: app.push(setup_screen(app)))]
    return tui.MenuScreen(app, ["MORE"], items, lambda it: it["go"](), question="")


def tools_screen(app):
    def lines(w):
        out, group = [], None
        for t in C.TOOLS:
            if t.group != group:
                group = t.group
                out += ([""] if out else []) + [b(accent(group.upper()))]
            out.append(fit(b(t.name), 20) + muted(t.desc))
        return out + ["", b(accent("FULL SCAN")), muted("Runs the timeline tools together, looks for connections, like a program that was"), muted("downloaded, started and then deleted, and points out what deserves a look first.")]
    return tui.Pager(app, ["THE TOOLS"], lines)


def pages_screen(app):
    def drop(p):
        if p:
            def go():
                good, why = move_to_trash([p])
                app.toast("Moved to the Trash" if good else why or "That didn't work", "ok" if good else "err")
                screen.reload()
            app.push(confirm(app, "Saved pages", f"Move “{p.stem}” to the Trash?", go, crumbs=["SAVED PAGES"]))
    screen = ListScreen(app, ["SAVED PAGES"], [Col("PAGE", lambda p: p.stem), Col("SIZE", lambda p: muted(human_size(p.stat().st_size)), 10, ">"), Col("MADE", lambda p: muted(ago_long(p.stat().st_mtime)), 18)],
                        page.saved, ident=str, on_open=lambda p: open_path(p) and None, extra_keys={"delete": drop}, hints=[("del", "trash")], empty="Nothing saved yet. Every tool saves its page here, where only you can read it.")
    return screen


def setup_screen(app):
    def lines(w):
        out = [b(f"WRA1TH {VERSION}"), "", b(muted("HELPER PROGRAMS"))]
        for name, yes, why in (("The Sleuth Kit", disk.ready(), "deleted files on drives and disk images"), ("Volatility", memory.ready(), "memory dumps")):
            out.append((ok if yes else bad)(fit(name, 18) + muted(("ready, for " if yes else "missing, needed for ") + why)))
        n = page.saved()
        return out + ["", b(muted("YOUR DATA")), f"{plural(len(n), 'saved page')}, {human_size(sum(p.stat().st_size for p in n))}" + muted(f"  in {short(page.OUT)}"), muted("Evidence is only ever read. Nothing is sent anywhere.")]

    def install(cmd, title):
        def go(_):
            app.external(cmd, title)
            return "reload"
        return go

    def flip(key):
        def go(_):
            app.state.set(key, not app.state.get(key))
            return "stay"
        return go

    def gone(_):
        app.push(confirm(app, "Settings", "Take WRA1TH off this computer?", lambda: (app.later_exit(uninstall), app.quit()), default=False, note="Your scans on the desktop stay. Saved commands, prompts and pages stay too, in " + short(tui.STATE_DIR) + "."))
    vol = memory.HOME / "volatility"
    if system.WINDOWS:
        kit = memory.HOME / "sleuthkit"
        get_kit = f'mkdir "{kit}" 2>nul & curl -fL https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.12.1/sleuthkit-4.12.1-win32.zip -o "%TEMP%\\tsk.zip" && tar -xf "%TEMP%\\tsk.zip" -C "{kit}"'
        get_vol = f'"{sys.executable}" -m venv "{vol}" && "{vol}\\Scripts\\python" -m pip install volatility3'
    else:
        get_kit, get_vol = "brew install sleuthkit", f"/usr/bin/python3 -m venv {shlex.quote(str(vol))} && {shlex.quote(str(vol))}/bin/pip install volatility3"
    newer = update_command()
    return DashScreen(app, ["SETTINGS"], lines, actions=lambda: [
        Action("", "UPDATE", lambda _: (app.external(newer, "Updating"), app.quit()) and None, "then start it again") if newer else None,
        None if disk.ready() else Action("", "INSTALL THE SLEUTH KIT", install(get_kit, "Installing The Sleuth Kit"), "to find deleted files on drives"),
        None if memory.ready() else Action("", "INSTALL VOLATILITY", install(get_vol, "Installing Volatility"), "to read memory dumps"),
        Action("", "TURN THE ANIMATION " + ("ON" if app.state.get("still") else "OFF"), flip("still"), "the smoke in the banner"),
        Action("", "OPEN IN " + ("ITS OWN WINDOW" if app.state.get("same_window") else "THE SAME WINDOW"), flip("same_window"), "its own window is see-through" if app.state.get("same_window") else "instead of a window of its own") if system.WINDOWS else None,
        Action("", "UNINSTALL", gone, "take WRA1TH off this computer", danger=True) if newer else None])


# ═══════════════════════════════════════ installing and leaving ═══════════════════════════════════════

def update_command():
    """None when this copy wasn't put here by the installer."""
    if not (HERE / ".installed").exists():
        return None
    return f'powershell -NoProfile -ExecutionPolicy Bypass -Command "$env:WRA1TH_MODE=\'update\'; irm {RAW}.ps1 | iex"' if system.WINDOWS else f"curl -fsSL {RAW}.sh | sh -s -- --quiet"


def update():
    cmd = update_command()
    if not cmd:
        print("  This copy wasn't installed with the installer, so there's nothing to update.")
        return 1
    return subprocess.call(cmd, shell=True)


def uninstall():
    """Takes away the program. What you made with it (scans, commands, prompts) stays."""
    if not (HERE / ".installed").exists():
        print("  This copy wasn't installed with the installer. Delete its folder to get rid of it: " + short(HERE))
        return 1
    names = ("wra1th",)
    if system.WINDOWS:
        system.remove_profile()
        starts = [Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WindowsApps" / f"{n}.cmd" for n in names]
        drop = "".join(f' & del /q "{f}"' for f in starts if f.is_file() and "wra1th" in f.read_text(errors="replace"))  # a moment later, because one of them is running this
        subprocess.Popen(f'cmd /d /c "ping -n 3 127.0.0.1 >nul{drop} & rd /s /q "{HERE.parent}""', cwd=os.environ.get("SystemRoot", "C:\\"), creationflags=0x08000000, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        for n in names:
            f = Path.home() / ".local" / "bin" / n
            if f.is_file() and "wra1th" in f.read_text(errors="replace"):
                f.unlink()
        shutil.rmtree(HERE, ignore_errors=True)
    print(f"  WRA1TH is gone. Your scans stay where they are, and your commands and prompts are in {short(tui.STATE_DIR)}.")
    return 0


def move_in():
    """The first start under the new name: take along the settings, commands, servers, prompts and pages from the old one."""
    tui.STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(tui.STATE_DIR, 0o700)
    old = next((d for d in OLD_HOMES if d.is_dir()), None)
    if (tui.STATE_DIR / "state.json").exists() or os.environ.get("WRA1TH_HOME") or not old:
        return
    try:
        for f in [*old.glob("*.json"), *(old / "pages").glob("*.html"), *(old / "prompts").glob("*.txt")]:
            to = tui.STATE_DIR / f.relative_to(old)
            to.parent.mkdir(mode=0o700, exist_ok=True)
            if not to.exists():
                shutil.copy2(f, to)
    except OSError:
        pass


# ═══════════════════════════════════════ the bottom line ═══════════════════════════════════════

class StatusBar:
    """The line at the very bottom: what it's doing, which computer, which rights, free space, time. Nothing is painted behind it."""

    def __init__(self, app):
        self.app, self.name = app, system.computer()
        self.rights = "" if not system.WINDOWS else "administrator" if system.is_admin() else "no admin rights"
        self.disk = system.this_pc() or Path("/")

    def __call__(self, w):
        top = self.app.stack[-1]
        busy = isinstance(top, Work) and not top.over
        if busy:
            n = int(top.at * 12)
            state = f" {top.at * 100:3.0f}% {'█' * n}{'░' * (12 - n)} {scanning.clock(time.time() - top.began)} "
            title, done = f"WRA1TH {top.at * 100:.0f}%", f"1;{int(top.at * 100)}"
        else:
            state = " PROBLEM " if isinstance(top, Work) and top.error else " SCAN COMPLETE " if isinstance(top, Results) and top.fresh else " READY "
            title, done = "WRA1TH", "0;0"
        codes = f"\x1b]0;{title}\x07" + (f"\x1b]9;4;{done}\x07" if system.WINDOWS else "")  # the window title, and the bar on the taskbar icon
        try:
            free = f"{human_size(shutil.disk_usage(self.disk).free)} free"
        except OSError:
            free = ""
        once = "runs once, then removes itself" if system.ONCE else ""
        left, right = [x for x in (self.name, self.rights, once) if x], [x for x in (free, time.strftime("%H:%M")) if x]
        while left and len(state) + sum(len(x) + 4 for x in left + right) > w - 2:  # narrow window
            left.pop()
        a, z = "".join(f"  {x} " for x in left), "".join(f" {x} " for x in right)
        gap = " " * max(0, w - len(state) - len(a) - len(z) - 1)
        return tui.b(tui.accent(state)) + muted(a + gap + z), codes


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


def plain(paths, tool, days=None):
    """Without a menu: for scripts, and when the output goes to a file."""
    def step(x, text=""):
        if text and text != step.last:
            print(f"  {text}", flush=True)
            step.last = text
    step.last = ""
    try:
        if len(paths) == 1 and scanfile.is_scan(paths[0]):
            about, results, r = scanning.read_scan(paths[0])
            print(f"\n  {about['name']}: " + ", ".join(f"{C.BY_ID[t].name} {len(x.events):,}" for t, x in results.items() if t != "scan"))
        else:
            case = C.Case(paths, step)
            if tool not in (None, "scan") and tool not in case.found:
                raise Problem(f"Nothing here for {C.BY_ID[tool].name}.")
            r, about = case.scan(step, days=days) if tool in (None, "scan") else case.run(tool, step), scanning.about_of(case, days)
        data = scanning.pack.of(r)
        print(f"\n  {len(r.events):,} {r.unit}" + (f". {data['scoreWords']}" if data["findings"] else ""))
        for f in data["findings"]:
            print(f"  {f['level'].upper():<7} {f['title']}" + (f": {', '.join(f['names'])}" if f["names"] else ""))
        for x in r.warnings:
            print(f"  - {x}")
        if getattr(r, "parts", None):
            print(f"\n  Saved: {scanning.keep(case, r, about)}")
        print(f"  Page:  {page.save(r, about['name'], about)}")
        return 0
    except Problem as e:
        print(f"\n  {e}")
        return 1


def run_saved(word):
    """wra1th run NAME: here in this window, for when you're typing anyway."""
    one = Store().find(word) if word else None
    if not one:
        names = [x["name"] for x in Store().sorted()]
        print("  " + (f"There's no saved command called “{word}”." if word else "Which one?") + ("\n" + "\n".join(f"    {n}" for n in names) if names else "\n  You have no saved commands yet. Type wra1th and choose COMMANDS."))
        return 1
    try:
        cmd = fill(one["cmd"], {w: input(f"  {w[:1].upper() + w[1:]}: ").strip() for w in blanks(one["cmd"])})
        if one.get("ask") and input(f"  {cmd}\n  Run it? y/n ").strip().lower() not in ("y", "yes"):
            return 1
    except (EOFError, KeyboardInterrupt):
        print()
        return 1
    where = os.path.expanduser(one.get("folder") or "~")
    if not os.path.isdir(where):
        print(f"  The folder {where} isn't there any more.")
        return 1
    Store().ran(one)
    if system.WINDOWS:
        return subprocess.call(["powershell", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command", cmd], cwd=where) if one.get("shell") == "powershell" else subprocess.call(cmd, shell=True, cwd=where)
    shell = os.environ.get("SHELL", "/bin/zsh")
    return subprocess.call([shell if os.path.exists(shell) else "/bin/zsh", "-ic", cmd], cwd=where)


def main(argv):
    argv, stats = list(argv), os.environ.pop("WRA1TH_STATS", "")
    here = "--here" in argv or bool(os.environ.get("WRA1TH_HERE"))
    for a in [a for a in argv if a == "--here" or a.startswith(("--stats=", "--at="))]:
        argv.remove(a)
        if a.startswith("--at=") and os.path.isdir(a[5:]):  # the folder it was started from: a new window begins somewhere else
            os.chdir(a[5:])
        stats = a[8:] if a.startswith("--stats=") else stats
    first = argv[0] if argv else ""
    if first in ("-h", "--help", "help"):
        return print(MORE if "more" in argv else USAGE) or 0
    if first in ("-v", "--version", "version"):
        return print(VERSION) or 0
    if first in ("tools", "list"):
        for t in C.TOOLS:
            print(f"  {t.id:<12} {t.name:<20} {t.desc}")
        return 0
    if first == "update":
        return update()
    move_in()
    if first == "run":
        return run_saved(" ".join(argv[1:]))
    if first == "uninstall":
        if sys.stdin.isatty() and input("  Take WRA1TH off this computer? Your scans, commands and prompts stay. y/n ").strip().lower() not in ("y", "yes"):
            return 1
        return uninstall()
    days = 7 if "--quick" in argv else None
    words = [a for a in argv if a != "--quick"]
    if first == "open":
        words = words[1:]
    locking = words[0] if words and words[0] in ("lock", "unlock") else "unlock" if len(words) == 1 and words[0].lower().endswith(".wlock") else ""
    if locking:
        rest = [a for a in words if a != locking]
        import vault
        there = len(rest) == 1 and os.path.exists(os.path.expanduser(rest[0]))
        start, words = os.path.abspath(os.path.expanduser(rest[0])) if there else "", [locking]
    screens = {"lock": lambda app: vault.start_lock(app, start), "unlock": lambda app: vault.start_unlock(app, start), "commands": CommandsScreen, "docker": DockerScreen, "prompts": Prompts, "toolbox": toolbox}
    paths = [os.path.expanduser(a) for a in words if os.path.exists(os.path.expanduser(a))]
    words = [a for a in words if not os.path.exists(os.path.expanduser(a))]
    if locking:
        paths, words = [], [locking]
    show = screens.get(words[0]) if len(words) == 1 and not paths else None
    tool = None if show else find_tool(words[0]) if words else None
    if not show and words and (not tool or len(words) > 1):
        print(f"\n  There's no file or tool called “{words[-1] if tool else words[0]}”.\n{USAGE}")
        return 1
    live = tool == "scan" and not paths and system.WINDOWS
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        paths = [str(system.this_pc())] if live else paths
        return plain(paths, tool, days) if paths else print(USAGE) or 0

    app = App()
    app.handed_over, after = False, []
    app.later_exit = after.append
    if system.WINDOWS and not here and not app.state.get("same_window") and not os.environ.get("WRA1TH_QUIET") and system.own_window([f"--at={os.getcwd()}", *argv] + ([f"--stats={stats}"] if stats else [])):
        return 0
    app.status_bar = StatusBar(app)
    if locking:
        app.later.append(lambda: show(app))
    elif show:
        app.later.append(lambda: app.push(show(app)))
    elif live:
        app.later.append(lambda: start_scan(app, days) if not system.is_admin() else app.push(LiveScan(app, [system.this_pc()], days)))
    elif paths or tool:
        def go(screen):
            if tool == "scan" and scanning.can_scan(screen.case) or tool in screen.case.found:
                screen.start(tool, days)
            else:
                app.toast(f"Nothing here for {C.BY_ID[tool].name}" if tool != "scan" else "There's nothing here for a timeline", "err")
        then = go if tool else None
        app.later.append(lambda: load(app, paths, then) if paths else app.push(PickEvidence(app, "SCAN" if tool == "scan" else C.BY_ID[tool].name.upper(), then)))

    def bail(*_):
        raise SystemExit(1)
    signal.signal(signal.SIGTERM, bail)
    system.stay()
    if system.WINDOWS:
        import winterm
        winterm.on_close(system.leave)
        system.glass(True)
    else:
        signal.signal(signal.SIGHUP, bail)
    try:
        with (tui.WinTerminal if system.WINDOWS else Terminal)() as term:
            app.run(term, [Home(app, stats)])
    except Exception:
        log = tui.STATE_DIR / "crash.log"
        log.write_text(traceback.format_exc(), encoding="utf-8")
        print(f"WRA1TH hit a snag and closed. Details: {short(log)}")
        return 1
    finally:
        if system.WINDOWS:
            system.glass(False)
        if not app.handed_over:  # otherwise the new window still needs the folder
            system.leave()
    for fn in after:
        fn()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
