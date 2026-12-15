"""Saved commands: one click runs them in a fresh terminal window."""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

import terminals
import tui
from system import WINDOWS
from tui import Action, Col, Flow, ListScreen, ActionScreen, Step, accent, ago_long, b, confirm, fit, muted, short, yesno

BLANK = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")  # {{something}} is asked for every time
RISKY = re.compile(r"(?i)\brm\s+-\w*[rf]|\bdel\s+/|\brmdir\s+/s|\bformat\s+[a-z]:|\bmkfs|\bdd\s+if=|\bprune\b|\bdrop\s+(table|database)|--force\b|\breset\s+--hard|\bshutdown\b")
STARTERS = ([("See what uses my network", "netstat -ano", "Checks", "cmd"), ("My network addresses", "ipconfig /all", "Checks", "cmd"), ("Check Windows files", "sfc /scannow", "Repair", "cmd"), ("Update all programs", "winget upgrade --all", "Updates", "powershell")]
            if WINDOWS else
            [("See what uses my network", "lsof -i -P -n | grep ESTABLISHED", "Checks", ""), ("What's filling my disk", "du -sh ~/* 2>/dev/null | sort -h", "Checks", ""), ("My network addresses", "ifconfig | grep 'inet '", "Checks", ""), ("Update Homebrew programs", "brew update && brew upgrade", "Updates", "")])


class Store:
    def __init__(self):
        self.path = tui.STATE_DIR / "commands.json"

    def all(self):
        data = tui.read_json(self.path) or {}
        return [x for x in data.get("commands", []) if isinstance(x, dict) and x.get("cmd") and x.get("name")]

    def write(self, rows):
        import json
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name("commands.json.tmp")
        terminals.write(tmp, json.dumps({"commands": rows}, indent=1, ensure_ascii=False), 0o600)
        os.replace(tmp, self.path)

    def put(self, one):
        rows = self.all()
        one.setdefault("id", f"{time.time_ns():x}")
        at = next((i for i, x in enumerate(rows) if x.get("id") == one["id"]), None)
        if at is None:
            rows.append(one)
        else:
            rows[at] = one
        self.write(rows)

    def drop(self, one):
        self.write([x for x in self.all() if x.get("id") != one.get("id")])

    def ran(self, one):
        self.put({**one, "runs": int(one.get("runs") or 0) + 1, "last": int(time.time())})

    def sorted(self):
        return sorted(self.all(), key=lambda x: (not x.get("pin"), (x.get("group") or "~").lower(), x["name"].lower()))

    def find(self, word):
        word = word.lower().strip()
        rows = self.all()
        return next((x for x in rows if x["name"].lower() == word), None) or next((x for x in rows if word in x["name"].lower()), None)


def blanks(cmd):
    return list(dict.fromkeys(BLANK.findall(cmd)))


def fill(cmd, answers):
    return BLANK.sub(lambda m: answers.get(m[1], ""), cmd)


def start(app, store, one, after=None):
    """Ask what has to be filled in, then open the window."""
    def go(cmd):
        good, why = terminals.launch(cmd, one["name"], one.get("folder"), one.get("shell", ""), bool(one.get("admin")))
        if good:
            store.ran(one)
        app.toast(f"“{one['name']}” runs in a new window" if good else why or "That didn't work", "ok" if good else "err")
        if after:
            after()

    need = blanks(one["cmd"])
    risky = one.get("ask")
    if not need and not risky:
        go(one["cmd"])
        return
    steps = [Step("text", w, w[:1].upper() + w[1:], placeholder="type here", validate=lambda v, _: None if v else "Fill this in, or press esc") for w in need]
    if risky:
        steps.append(Step("confirm", "\0ok", lambda a: f"Run it?   {fit(fill(one['cmd'], a), 80, pad=False)}", default=False, show=yesno))

    def done(flow, a):
        app.pop()
        if a.get("\0ok", True):
            go(fill(one["cmd"], a))
    app.push(Flow(app, one["name"], steps, done, ["COMMANDS", one["name"]]))


def edit(app, store, one, after):
    """The questions for a new command, or the same ones with the old answers filled in."""
    new = not one.get("id")
    groups = sorted({x["group"] for x in store.all() if x.get("group")})
    steps = [
        Step("text", "cmd", "What should it run?", placeholder="ping 1.1.1.1", default=one.get("cmd", ""), validate=lambda v, _: None if v else "Type a command first",
             note="Write {{something}} for a part you want to fill in each time, like: ping {{address}}"),
        Step("text", "name", "What do you want to call it?", placeholder="a short name", default=one.get("name", ""), validate=lambda v, _: None if v else "Give it a name"),
        Step("text", "folder", "Which folder should it start in?", default=one.get("folder") or "~", validate=lambda v, _: None if Path(os.path.expanduser(v or "~")).is_dir() else "That folder isn't there"),
        Step("text", "group", "Group (you can leave this empty)", placeholder=", ".join(groups[:4]) or "like Work, Servers or Games", default=one.get("group", "")),
    ]
    if WINDOWS:
        steps.append(Step("select", "shell", "Which shell?", options=[("cmd", "Command Prompt", ""), ("powershell", "PowerShell", "")], default=one.get("shell") or "cmd"))
        steps.append(Step("confirm", "admin", "Run it as administrator?", default=bool(one.get("admin")), show=yesno))
    steps.append(Step("confirm", "ask", "Ask “are you sure?” before it runs?", default=lambda a: False, show=yesno, note="Good for commands that delete or change things."))

    def done(flow, a):
        app.pop()
        store.put({**one, **a})
        app.toast("Saved" if not new else f"“{a['name']}” is ready, click it to run")
        after()
    steps[-1].default = bool(one.get("ask") or RISKY.search(one.get("cmd", "")))
    app.push(Flow(app, "New command" if new else one["name"], steps, done, ["COMMANDS", "NEW" if new else "EDIT"]))


def history():
    """What you typed lately, newest first, without repeats and without anything that looks like a password."""
    files = [Path.home() / ".zsh_history", Path.home() / ".bash_history"]
    if WINDOWS:
        files = [Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"]
    seen, out = set(), []
    for f in files:
        try:
            raw = f.read_bytes()[-400000:]
        except OSError:
            continue
        for ln in reversed(raw.decode("utf-8", "replace").splitlines()):
            ln = re.sub(r"^: \d+:\d+;", "", ln).strip()
            if len(ln) > 3 and ln not in seen and not ln.endswith("\\") and not re.search(r"(?i)passw|token|secret|api.?key|bearer|sk-\w{8}", ln):
                seen.add(ln)
                out.append(ln)
    return out[:800]


class CommandsScreen(ListScreen):
    NEW, PAST, PACK = {"id": "+new", "name": "＋ New command", "cmd": ""}, {"id": "+past", "name": "＋ Pick from what I typed before", "cmd": ""}, {"id": "+pack", "name": "＋ Add a few useful ones", "cmd": ""}

    def __init__(self, app):
        self.store = Store()
        self.NEW["name"], self.PAST["name"], self.PACK["name"] = "+ New command", "+ Pick from what I typed before", "+ Add a few useful ones"
        mine = lambda x: not x["id"].startswith("+")
        super().__init__(app, ["COMMANDS"], [
            Col("NAME", lambda x: ((accent("★ ") if x.get("pin") else "") + x["name"]) if mine(x) else accent(x["name"]), 34),
            Col("RUNS", lambda x: muted(x["cmd"].replace("\n", " ; "))),
            Col("GROUP", lambda x: muted(x.get("group", "")), 12),
            Col("LAST RUN", lambda x: muted(ago_long(x["last"]) if x.get("last") else "never" if mine(x) else ""), 20)],
            self.rows, ident=lambda x: x["id"], on_open=self.go, side=lambda x: self.manage(x) if mine(x) else self.go(x),
            extra_keys={"tab": lambda x: self.manage(x) if x and mine(x) else None}, hints=[("tab", "change")],
            summary=lambda _: [muted("Click a command and it runs in a fresh terminal window. The ··· at the end changes it.")])

    def rows(self):
        mine = self.store.sorted()
        return mine + [self.NEW, self.PAST] + ([] if mine else [self.PACK])

    def go(self, x):
        if x is self.NEW:
            edit(self.app, self.store, {}, self.reload)
        elif x is self.PAST:
            self.app.push(ListScreen(self.app, ["COMMANDS", "TYPED BEFORE"], [Col("COMMAND", lambda s: s)], history, ident=str, empty="No history found.",
                                     on_open=lambda s: (self.app.pop(), edit(self.app, self.store, {"cmd": s, "name": " ".join(s.split()[:3])}, self.reload)) and None))
        elif x is self.PACK:
            for name, cmd, group, shell in STARTERS:
                self.store.put({"name": name, "cmd": cmd, "group": group, "shell": shell, "folder": "~", "id": f"{time.time_ns():x}{len(name)}"})
            self.reload()
        else:
            start(self.app, self.store, x, self.reload)

    def manage(self, x):
        app, store = self.app, self.store

        def copy(_):
            app.toast("Copied" if tui.copy_text(x["cmd"]) else "Couldn't copy it")

        def twin(_):
            store.put({**{k: v for k, v in x.items() if k not in ("id", "runs", "last")}, "name": x["name"] + " 2"})
            return "reload"

        def pin(_):
            store.put({**x, "pin": not x.get("pin")})
            return "reload"

        def drop(_):
            app.push(confirm(app, "Commands", f"Remove “{x['name']}” from the list?", lambda: (store.drop(x), app.pop_to(self), self.reload()), default=False))
        card = [b(x["name"]), accent("$ ") + x["cmd"].replace("\n", " ; "), muted(f"in {short(os.path.expanduser(x.get('folder') or '~'))}" + (f"  ·  run {tui.plural(int(x.get('runs') or 0), 'time')}" if x.get("runs") else ""))]
        app.push(ActionScreen(app, ["COMMANDS", x["name"]], card, [
            Action("", "RUN", lambda _: (app.pop(), start(app, store, x, self.reload)) and None, "in a fresh terminal window"),
            Action("", "EDIT", lambda _: (app.pop(), edit(app, store, dict(x), self.reload)) and None), Action("", "COPY THE COMMAND", copy),
            Action("", "REMOVE FROM THE TOP" if x.get("pin") else "KEEP AT THE TOP", pin), Action("", "DUPLICATE", twin), Action("", "REMOVE", drop, danger=True)], parent=self, it=x))
