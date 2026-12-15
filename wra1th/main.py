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

import cli
import scanning
import system
import tui
from banner import Banner
from commands import CommandsScreen
from docker_tool import DockerScreen
from installed import LINES, VERSION, move_in, uninstall, update_command
from readers import case as C, disk, memory, page
from scanning import drop_in, LiveScan, OpenList, PickEvidence, Results, Work, load, start_scan, type_path
from ask_ai import Prompts
from tui import (Action, App, Body, Col, DashScreen, ListScreen, Menu, Screen, Terminal, accent, ago_long, b, bad, confirm, chrome, fit, footer,
                 human_size, item, move_to_trash, muted, ok, open_path, plural, rule, short)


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
        self.menu = Menu([item(k, "", f"{n}  {name}", hint, go=go) for n, (k, name, hint, go) in enumerate(rows, 1)], self.menu and self.menu.current["key"], on_pick=lambda it: it["go"]())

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
        return [""] + list(body[:rows]) + [""] * max(0, rows - len(body)) + [rule(w), footer(self.app, w, [("1-9", "pick"), ("↑↓", "select"), ("enter", "start"), ("q", "quit")], h - 1)]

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
        body.add("   " + muted("Running it once removes everything again when you close it. Only your scan stays."))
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
        Action("", "UPDATE", lambda _: (app.external(subprocess.list2cmdline(newer) if system.WINDOWS else shlex.join(newer), "Updating"), app.quit()) and None, "then start it again") if newer else None,
        None if disk.ready() else Action("", "INSTALL THE SLEUTH KIT", install(get_kit, "Installing The Sleuth Kit"), "to find deleted files on drives"),
        None if memory.ready() else Action("", "INSTALL VOLATILITY", install(get_vol, "Installing Volatility"), "to read memory dumps"),
        Action("", "TURN THE ANIMATION " + ("ON" if app.state.get("still") else "OFF"), flip("still"), "the smoke in the banner"),
        Action("", "OPEN IN " + ("THE SAME WINDOW" if app.state.get("own_window") else "ITS OWN WINDOW"), flip("own_window"), "instead of a window of its own" if app.state.get("own_window") else "its own window is see-through") if system.WINDOWS else None,
        Action("", "UNINSTALL", gone, "take WRA1TH off this computer", danger=True) if newer else None])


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

SCREENS = {"commands": CommandsScreen, "docker": DockerScreen, "prompts": Prompts, "toolbox": toolbox, "scans": OpenList}


def main(argv):
    """Words are commands (cli.py). Nothing at all opens the big menu, in the window you're in. The plain one with numbers (easy.py) is for when that can't run."""
    argv, stats = list(argv), os.environ.pop("WRA1TH_STATS", "")
    here = "--here" in argv or bool(os.environ.get("WRA1TH_HERE"))
    for a in [a for a in argv if a == "--here" or a.startswith(("--stats=", "--at="))]:
        argv.remove(a)
        if a.startswith("--at=") and os.path.isdir(a[5:]):  # the folder it was started from: a new window begins somewhere else
            os.chdir(a[5:])
        stats = a[8:] if a.startswith("--stats=") else stats
    move_in()
    first = argv[0].lower() if argv else "menu"
    if first not in ("easy", "menu"):
        return cli.main(argv)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        alone = system.WINDOWS and not argv and not sys.stdin.isatty() and not sys.stdout.isatty() and not os.environ.get("WRA1TH_QUIET")
        if alone and system.take_console():
            cli.SCREEN = True
        elif alone and (system.own_window([f"--at={os.getcwd()}", "menu"]) or system.new_window(["menu"])):
            print("  WRA1TH opens in a window of its own, because this one can only show text.")
            return 0
        else:
            return cli.main(["help"])
    if first == "easy":
        import easy
        cli.ready()
        system.stay()
        if system.WINDOWS:
            import winterm
            winterm.on_close(lambda: system.leave(True))
        try:
            return easy.menu()
        finally:
            system.leave()
    try:
        return arrows(argv[1:], here, stats)
    except tui.NoScreen:  # this window can't draw the big menu
        return main(["easy"])


def arrows(words, here=False, stats=""):
    """The big menu. With a word it opens there: wra1th menu toolbox, wra1th menu lock, wra1th menu scan."""
    days = 7 if "--quick" in words else None
    words = [a for a in words if a != "--quick"]
    paths = [os.path.expanduser(a) for a in words if os.path.exists(os.path.expanduser(a))]
    words = [a for a in words if not os.path.exists(os.path.expanduser(a))]
    locking = words[0] if words and words[0] in ("lock", "unlock") else ""
    show = SCREENS.get(words[0]) if words and not locking else None
    tool = "scan" if words and words[0] == "scan" else cli.find_tool(words[0]) if words and not show and not locking else None
    if words and not (locking or show or tool):
        return cli.main(["help", words[0]])
    if locking:
        import vault
        start = os.path.abspath(paths[0]) if paths else ""
        show = lambda app: (vault.start_lock if locking == "lock" else vault.start_unlock)(app, start)
    live = tool == "scan" and not paths and system.WINDOWS

    app = App()
    app.handed_over, after = False, []
    app.later_exit = after.append
    if system.WINDOWS and not here and app.state.get("own_window") and not os.environ.get("WRA1TH_QUIET") and system.own_window([f"--at={os.getcwd()}", "menu", *words, *paths] + (["--quick"] if days else []) + ([f"--stats={stats}"] if stats else [])):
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
        winterm.on_close(lambda: system.leave(True))
        if here:  # only a window of our own, never the one you were working in
            system.glass(True)
    else:
        signal.signal(signal.SIGHUP, bail)
    try:
        with (tui.WinTerminal if system.WINDOWS else Terminal)() as term:
            app.run(term, [Home(app, stats)])
    except tui.NoScreen:
        app.handed_over = True  # the plain menu goes on from here
        raise
    except Exception:
        log = tui.STATE_DIR / "crash.log"
        log.write_text(traceback.format_exc(), encoding="utf-8")
        print(f"WRA1TH hit a snag and closed. Details: {short(log)}")
        return 1
    finally:
        if system.WINDOWS and here:
            system.glass(False)
        if not app.handed_over:  # otherwise the new window still needs the folder
            system.leave()
    for fn in after:
        fn()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
