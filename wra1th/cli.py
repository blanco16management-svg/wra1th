"""Everything by typing, without the menu: every command prints its answer right where you typed it."""
from __future__ import annotations

import difflib
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import system
import tui
from readers.common import Problem
from system import WINDOWS
from tui import accent, b, bad, c, fit, human_size, muted, ok, plural, short, strip_ansi, vlen

SCREEN = sys.stdout.isatty()  # otherwise the answer goes to a file or another command: no colours, nothing cut off
PLAIN = str.maketrans({"…": "...", "“": '"', "”": '"', "’": "'", "‘": "'", "—": "-", "–": "-", "·": "-", "•": "-", "▲": "!", "✓": "+", "✗": "x"})
MANY = 30  # how many to show when nobody says
HINTS = True  # what to type next. The number menu turns it off and offers choices instead


# ═══════════════════════════════════════ saying and asking ═══════════════════════════════════════

def ready():
    """Colours in the old Windows window, and letters PowerShell understands when the answer goes on to something else."""
    if not WINDOWS:
        return
    import atexit
    import ctypes
    k = ctypes.windll.kernel32
    if SCREEN:
        h, mode = ctypes.c_void_p(k.GetStdHandle(-11 & 0xFFFFFFFF)), ctypes.c_ulong()
        if k.GetConsoleMode(h, ctypes.byref(mode)) and not mode.value & 4:
            k.SetConsoleMode(h, mode.value | 4)
            atexit.register(k.SetConsoleMode, h, mode.value)
        return
    page = k.GetConsoleOutputCP()
    try:
        sys.stdout.reconfigure(encoding=f"cp{page}" if page and page != 65001 else "utf-8", errors="replace")
    except LookupError:
        pass


def say(text=""):
    print(text if SCREEN else strip_ansi(text).translate(PLAIN))


def wide():
    return max(50, shutil.get_terminal_size((100, 30)).columns) if SCREEN else 10 ** 6


def ask(question):
    if not sys.stdin.isatty():
        raise Problem("This has to ask you something, so type it in PowerShell or a terminal window itself.")
    return input(f"  {question} ").strip()


def sure(question, o):
    return o.yes or ask(question + " y/n").lower() in ("y", "yes", "j", "ja")


class Progress:
    """One line that keeps changing while something takes a while, and is gone afterwards."""

    def __init__(self):
        self.on, self.last = SCREEN and sys.stderr.isatty(), 0.0

    def __call__(self, part, text=""):
        if self.on and time.time() - self.last > 0.08:
            self.last = time.time()
            sys.stderr.write("\r\x1b[K" + fit(f"  {accent(f'{(part or 0) * 100:3.0f}%')}  {text}", wide() - 2, pad=False))
            sys.stderr.flush()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.on:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()


def table(cols, rows):
    """cols: (title, widest it may be, what to show). The last one gets the room that's left, and is cut off instead of wrapped."""
    cells = [[str(show(r) or "") for _, _, show in cols] for r in rows]
    widths = [min(most if SCREEN else 10 ** 6, max([len(title)] + [vlen(x[i]) for x in cells])) for i, (title, most, _) in enumerate(cols)]
    widths[-1] = max(8, min(widths[-1], wide() - 3 - sum(w + 2 for w in widths[:-1])))
    line = lambda x: "  " + "  ".join(fit(v, w) for v, w in zip(x, widths)).rstrip()
    say(line([muted(title) for title, _, _ in cols]))
    for x in cells:
        say(line(x))


# ═══════════════════════════════════════ options ═══════════════════════════════════════

TAKES = {"last": int, "days": int, "find": str, "out": str, "for": str}
SWITCHES = {"all", "full", "json", "csv", "page", "quick", "yes", "force"}


def options(argv):
    """(words, options). PowerShell people write -Json and -Last 50, others --json and --last=50: both are fine."""
    words, o, rest = [], SimpleNamespace(**{k: None for k in TAKES}, **{k: False for k in SWITCHES}), list(argv)
    while rest:
        a = rest.pop(0)
        m = re.fullmatch(r"(--?)([A-Za-z]+)(?:[=:](.*))?", a, re.S)
        if not m or os.path.exists(a):
            words.append(a)
            continue
        name = {"y": "yes", "o": "out", "q": "quick", "f": "find", "n": "last"}.get(m[2].lower(), m[2].lower())
        if name in SWITCHES:
            setattr(o, name, True)
        elif name in TAKES:
            value = m[3] if m[3] is not None else rest.pop(0) if rest else ""
            try:
                setattr(o, name, TAKES[name](value))
            except ValueError:
                raise Problem(f"{a} needs a number, like {a} 50.")
            if value == "":
                raise Problem(f"{a} needs something after it.")
        else:
            raise Problem(f"I don't know {a}." + maybe(name, SWITCHES | set(TAKES), "--") + " Type  wra1th help  to see what there is.")
    if o.out and not (o.json or o.csv or o.out.lower().endswith(".wra1th")):
        if re.search(r"\.(csv|xlsx?)$", o.out, re.I):
            raise Problem("For spreadsheets, type --csv instead of --out.")
        o.json = True
    if o.quick:
        o.days = o.days or 7
    return words, o


def maybe(word, known, before=""):
    near = difflib.get_close_matches(word.lower(), sorted(known), 4, 0.6)
    near.sort(key=lambda n: sorted(n) != sorted(word.lower()))  # two letters swapped is the most common mistake
    return f" Did you mean  {before}{near[0]}?" if near else ""


def split(words):
    """What was typed after a command: (files and folders, words to look for)"""
    import toolbox as X
    paths, look = [], []
    for w in words:
        p = X.one_path(w)
        if p and (system.is_device(p) or os.path.exists(p)):
            paths.append(os.path.abspath(p) if not system.is_device(p) else p)
        elif re.search(r"^~|^\.{1,2}[\\/]|^[A-Za-z]:[\\/]|^/|\\|\.(json|jsonl|ndjson|db|sqlite|wra1th|wraith|forensic|wlock|evtx|pcap|pcapng|csv|txt|zip|exe|jpe?g|png|pdf|lnk|pf)$", w, re.I):
            raise Problem(f"“{w}” isn't there. You're in {short(os.getcwd())}.")
        else:
            look.append(w)
    return paths, " ".join(look)


def one_file(words, example):
    paths, look = split(words)
    if len(paths) != 1 or look:
        raise Problem(f"Give one file or folder, like this:  wra1th {example}" if not look else f"“{look}” isn't there. You're in {short(os.getcwd())}.")
    return paths[0]


# ═══════════════════════════════════════ saving ═══════════════════════════════════════

def place(name):
    """A free name in the folder you're in, or on the desktop when that folder isn't yours (PowerShell as administrator starts in System32)."""
    import vault
    here = os.getcwd()
    theirs = WINDOWS and here.lower().startswith(os.environ.get("SystemRoot", "C:\\Windows").lower())
    where = system.desktop() if theirs or not os.access(here, os.W_OK) else Path(here)
    return vault.free_name(where / re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "-", name))


def target(o, name):
    if not o.out:
        return place(name)
    path = Path(os.path.expanduser(o.out))
    if os.path.lexists(path):
        raise Problem(f"“{path.name}” already exists, and nothing gets overwritten. Choose another name.")
    if not path.parent.is_dir():
        raise Problem(f"The folder {short(path.parent)} isn't there.")
    return path


def json_out(data, o, name):
    """Into a file. When the answer goes on to another command, straight to that one."""
    if not SCREEN and not o.out:
        print(json.dumps(data, ensure_ascii=WINDOWS, indent=1))  # only plain letters, because PowerShell may read it in an old code page
        return 0
    path = target(o, f"WRA1TH {name} {time.strftime('%Y-%m-%d')}.json")
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as e:
        raise Problem(f"Couldn't save {path.name}: {e.strerror or e}")
    say(ok(f"Saved: {short(path)}"))
    return 0


def listed(rows, cols, o, name, keys, empty, head=""):
    """A list as a table, or as JSON with only the useful things in it."""
    if o.json:
        return json_out([{k: r.get(k) for k in keys} for r in rows], o, name)
    if head:
        say(head)
    if not rows:
        say("  " + empty)
        return 0
    table(cols, rows)
    return 0


# ═══════════════════════════════════════ what happened on a PC ═══════════════════════════════════════

WHOLE = {"browsers", "programs", "opened", "usb", "logins", "overview", "startup", "antivirus", "typed", "connections", "recycle"}  # these take a whole Windows drive as it is


_known = {}


def evidence(paths, tool, o):
    """(result, about, every result) for one tool, from this PC, files, or a saved scan. Remembered, so the menu can search in it right after."""
    key = (tuple((p, os.stat(p).st_mtime_ns if not system.is_device(p) else 0) for p in paths), tool, None if tool else o.days)
    if key not in _known:
        _known.clear()
        _known[key] = gather(paths, tool, o)
    return _known[key]


def gather(paths, tool, o):
    import scanning
    from readers import case as C, fullscan, scanfile
    if len(paths) == 1 and scanfile.is_scan(paths[0]):
        about, results, main = scanning.read_scan(paths[0])
        if tool and tool not in results:
            raise Problem(f"That scan has nothing from {C.BY_ID[tool].name}. It has: " + ", ".join(C.BY_ID[t].id for t in results if t != "scan") + ".")
        return results[tool] if tool else main, about, results
    if not paths and not WINDOWS:
        raise Problem(f"Which file or folder? For example:  wra1th {tool or 'scan'} History")
    with Progress() as step:
        step(0, "Looking…")
        if not paths and tool in WHOLE:
            r = C.load(tool).run([system.this_pc()], step)
            about = {"name": system.computer(), "kind": "This PC", "note": "", "made": int(time.time())}
        else:
            case = C.Case(paths or [system.this_pc()], step, want={tool} if tool else {t.id for t in C.TOOLS if t.scan and not (o.days and t.id in fullscan.SLOW)})
            if tool and tool not in case.found:
                raise Problem(f"There's nothing for {C.BY_ID[tool].name} in there. Try:  " + ", ".join(f"wra1th {t}" for t in list(case.found)[:6]))
            r = case.run(tool, step) if tool else case.scan(step, days=o.days)
            about = scanning.about_of(case, None if tool else o.days)
    return r, about, {tool or "scan": r, **{t.id: x for t, x in getattr(r, "parts", None) or []}}


def picked(data, find, days):
    """Numbers of the events that match every word, newest last, the ones without a time first."""
    words, since = [w.lower() for w in find.split()], (time.time() - days * 86400) * 10 ** 6 if days else None
    out = []
    for i, e in enumerate(data["events"]):
        if since and (not e[0] or e[0] < since):
            continue
        if words:
            text = " ".join(str(x) for x in (*e[2:7], *(e[7] if len(e) > 7 and e[7] else [])[1::2], data["kinds"][e[1]]["label"]) if x).lower()
            if not all(w in text for w in words):
                continue
        out.append(i)
    return [i for i in out if data["events"][i][0] is None] + [i for i in out if data["events"][i][0] is not None]


def narrow(doc, keep):
    """The JSON with only these events. Numbers that point at events get the new ones."""
    for one in doc["results"]:
        new = {old: n for n, old in enumerate(sorted(keep))}
        one["events"] = [{k: new.get(v) if k == "parent" else v for k, v in e.items() if k != "parent" or v in new} for i, e in enumerate(one["events"]) if i in new]
        for note in one.get("notes", []):
            note["events"] = [new[i] for i in note.get("events", []) if i in new]
        one["notes"] = [n for n in one.get("notes", []) if n["events"]]
    return doc


def when(t, full=False):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S" if full else "%Y-%m-%d %H:%M", time.localtime(t / 1e6)) if t is not None else ""
    except (ValueError, OverflowError, OSError):
        return ""


def look(tool, words, o):
    """wra1th history, wra1th usb, wra1th logins…: one tool, on this PC, a file, a folder or a saved scan."""
    import toolbox as X
    import scanning
    from readers import case as C, page, scanfile
    paths, find = split(words)
    find = " ".join(x for x in (find, o.find) if x)
    r, about, _ = evidence(paths, tool, o)
    data = r.export()
    keep = picked(data, find, o.days)
    name = C.BY_ID[tool].words.split()[0] if tool == "browsers" else tool
    if o.json:
        doc = scanfile.to_json({tool: r}, about)
        return json_out(narrow(doc, set(keep)) if find or o.days else doc, o, name)
    if o.csv:
        where = target(o, f"WRA1TH {about['name']} {name}")
        scanning.pack.folder(scanning.pack.of(r), where, about)
        say(ok(f"Saved as spreadsheets: {short(where)}"))
        return 0
    if o.page:
        return open_page(page.save(r, about["name"], about))
    total = len(data["events"])
    if not total:
        say(f"\n  Nothing to show. {r.title}: nothing in {X.show(about['name'])}.")
        for x in data["warnings"][:6]:
            say("  " + c("! ", tui.T.yellow) + muted(X.show(x)))
        return 1
    say()
    say("  " + b(f"{len(keep):,}") + (muted(f" of {total:,}") if len(keep) != total else "") + b(f" {r.unit}") + muted(f"   {r.title}, {X.show(about['name'])}" + (f", with “{X.show(find)}”" if find else "") + (f", the last {o.days} days" if o.days else "")))
    loud = [i for i in keep if not data["kinds"][data["events"][i][1]].get("dim")]
    quiet = 0 if o.all or find or not loud else len(keep) - len(loud)
    shown = keep if not quiet else loud
    cut = 0 if o.all else max(0, len(shown) - (o.last or MANY))
    shown = shown[cut:]
    if shown:
        say()
    if o.full:
        for i in shown:
            details(data, i)
    elif shown:
        e = data["events"]
        at = lambda i, n: X.show(e[i][n]) if len(e[i]) > n and e[i][n] else ""
        table([("WHEN", 16, lambda i: muted(when(e[i][0]) or "no time")), ("WHAT", 18, lambda i: accent(X.show(data["kinds"][e[i][1]]["label"]))), ("NAME", max(24, wide() // 2 - 22), lambda i: at(i, 2)), ("WHERE", 999, lambda i: muted(at(i, 3) or at(i, 6)))], shown)
    notes = [n for n in data["notes"] if n["events"]] if not find else []
    if notes:
        say()
        say("  " + b("Worth a look"))
        for n in notes[:8]:
            say("  " + fit(f"{accent('▲')} {X.show(n['title'])} {muted('(' + format(len(n['events']), ',') + ')')}", wide() - 4, pad=False))
    for x in data["warnings"][:6]:
        say("  " + c("! ", tui.T.yellow) + muted(X.show(x)))
    hints = ([f"{cut:,} older ones aren't shown: add --all, or --last 100"] if cut else []) + ([f"{quiet:,} small ones (reloads and such) are left out: add --all"] if quiet else []) + \
        ([f"Search: wra1th {name} {quoted(paths)}WORD"] if not find and total > MANY else []) + (["Nothing like that in there"] if find and not keep else [])
    if hints and SCREEN and HINTS:
        say()
        for h in hints:
            say("  " + muted(h))
    return 0 if keep or not find else 1


def quoted(paths):
    """The first one, ready to type again: as short as it gets from the folder you're in."""
    if not paths:
        return ""
    path = str(paths[0])
    try:
        near = os.path.relpath(path)
    except ValueError:  # on another drive
        near = ".."
    return f'"{path if near.startswith("..") else near}" '


def details(data, i):
    import toolbox as X
    e = list(data["events"][i]) + [None] * 13
    pairs = [(data["labels"][f[j]], f[j + 1]) for f in (e[7] or [], e[8] or []) for j in range(0, len(f) - 1, 2)]
    say("  " + b(X.show(e[2]) or "no name") + muted(f"   {data['kinds'][e[1]]['label']}"))
    for name, v in [("When", when(e[0], True) or "no time"), ("", e[3]), ("Address", e[6]), *pairs]:
        if v:
            say("    " + fit(muted(X.show(name)), 20) + X.show(v))
    if e[12]:
        say("    " + X.show(e[12])[:2000])
    say()


def open_page(path):
    if not os.environ.get("WRA1TH_QUIET"):
        tui.open_path(path)
    say(ok("Opened in your browser") + muted(f"   {short(path)}"))
    return 0


def summary(r, about, results, path=None):
    import scanning
    import toolbox as X
    from readers import case as C
    data = scanning.pack.of(r)
    say()
    say("  " + b(X.show(about["name"])) + muted(f"   {len(data['events']):,} {r.unit}" + (f"   {about['kind']}" if about.get("kind") else "")))
    parts = [f"{C.BY_ID[t].name} {len(x.events):,}" for t, x in results.items() if t != "scan" and t in C.BY_ID]
    for ln in tui.wrap(", ".join(parts), min(wide() - 4, 110)) if len(parts) > 1 else []:
        say("  " + muted(ln))
    say()
    found = data["findings"]
    say("  " + b(accent(data["scoreWords"])) + muted("   These are hints where to look first, not proof." if found else ""))
    if found:
        table([("", 8, lambda f: {"high": lambda t: b(accent(t)), "medium": lambda t: c(t, tui.T.yellow), "low": muted}[f["level"]](f["level"])), ("WHAT", 46, lambda f: X.show(f["title"])), ("WHERE", 999, lambda f: muted(X.show(", ".join(f["names"]))))], found[:MANY])
    for x in r.warnings[:8]:
        say("  " + c("! ", tui.T.yellow) + muted(X.show(x)))
    if path:
        name = quoted([str(path)])
        if SCREEN and HINTS:
            say()
            for cmd, words in ((f"wra1th open {name}--page", "read it in your browser"), (f"wra1th history {name}WORD", "search one part of it"), (f"wra1th ai {name}", "copy it for ChatGPT or Claude")):
                say("  " + fit(cmd, min(64, wide() - 34)) + "  " + muted(words))


def scan(words, o):
    import scanning
    paths, find = split(words)
    if find:
        raise Problem(f"“{find}” isn't a file or folder. To search, scan first and then type:  wra1th history {find}")
    from readers import scanfile
    to = target(o, "") if o.out else None  # a name that's taken is said now, not after the whole scan
    r, about, results = evidence(paths, None, o)
    path = None
    if (to or getattr(r, "parts", None)) and not o.json:  # a new scan, not a saved one that was opened again
        path = scanfile.save(to, results, about) if to else scanning.keep(SimpleNamespace(), r, about)
    if o.json:
        return json_out(scanfile.to_json(results, about), o, "scan")
    summary(r, about, results, path or (paths[0] if paths else None))
    if path:
        say()
        say(ok(f"Saved: {path}"))
    if WINDOWS and not paths and not system.is_admin():
        say(muted("  Started programs and Windows' own logs are only in it when PowerShell runs as administrator."))
    return 0


def open_one(words, o):
    """A saved scan or any other file: what is it, and what can you do with it. Without a name: the scans on this computer."""
    import scanning
    from readers import case as C, page, scanfile
    if not words:
        rows = scanning.scans()
        listed([{"n": i + 1, "name": p.name, "made": when(p.stat().st_mtime * 1e6), "path": str(p)} for i, p in enumerate(rows)],
               [("", 3, lambda x: accent(str(x["n"]))), ("SCAN", 60, lambda x: x["name"]), ("MADE", 16, lambda x: muted(x["made"])), ("WHERE", 999, lambda x: muted(short(os.path.dirname(x["path"]))))], o, "scans", ("name", "made", "path"), "No scans on this computer yet. Make one with:  wra1th scan")
        if rows and SCREEN and not o.json:
            say(muted("\n  Open one with its number:  wra1th open 1"))
        return 0
    if words[0].isdigit() and not os.path.exists(words[0]):
        rows = scanning.scans()
        if not 0 < int(words[0]) <= len(rows):
            raise Problem(f"There's no number {words[0]}. Type  wra1th open  to see the list.")
        words = [str(rows[int(words[0]) - 1]), *words[1:]]
    if len(words) > 1 and not os.path.exists(words[1]) and find_tool(words[1]):
        return look(find_tool(words[1]), [words[0], *words[2:]], o)
    path = one_file(words, 'open "my scan.wra1th"')
    if path.lower().endswith(".wlock"):
        return unlock([path], o)
    if scanfile.is_scan(path):
        r, about, results = evidence([path], None, o)
        if o.json:
            return json_out(scanfile.to_json(results, about), o, "scan")
        if o.page:
            return open_page(page.save(r, about["name"], about))
        summary(r, about, results, path)
        return 0
    if holds(path):
        return look(find_tool(holds(path)), [path], o)
    with Progress() as step:
        step(0, "Looking…")
        case = C.Case([path], step)
    say()
    say("  " + b(case.name) + muted(f"   {case.kind}, {case.note}" if case.note else f"   {case.kind}"))
    say()
    table([("TYPE THIS", 70, lambda t: f"wra1th {word_for(t)} {quoted([path])}".rstrip()), ("AND YOU GET", 30, lambda t: C.BY_ID[t].name), ("FROM", 999, lambda t: muted(case.found[t]))], list(case.found))
    return 0


def holds(path):
    """The command that shows what's in a JSON file, or nothing for any other file."""
    from readers import jsonfiles, scanfile
    path = path.strip("\"'")
    if not path.lower().endswith(jsonfiles.ENDS) or not os.path.isfile(path) or scanfile.is_scan(path):
        return ""
    kind = jsonfiles.what(path, True)
    return "history" if kind == "history" else "json" if kind else ""


def word_for(tool):
    return "history" if tool == "browsers" else tool


def ai(words, o):
    """Copies a scan for ChatGPT or Claude, with one of the ready questions when you name it."""
    import ask_ai
    import scanning
    paths, word = split(words)
    if not paths:
        rows = scanning.scans()
        if not rows:
            raise Problem("There's no scan to copy yet. Make one with:  wra1th scan")
        paths = [str(rows[0])]
    r, about, _ = evidence(paths, None, o)
    size, text = getattr(o, "for") or ask_ai.size_of(SimpleNamespace(state=tui.State())), ""
    if size not in scanning.pack.SIZES:
        raise Problem("--for takes " + ", ".join(scanning.pack.SIZES) + ".")
    if word:
        one = next((p for p in scanning.pack.prompts() if word.lower() in (p["id"].lower(), p["name"].lower())), None) or next((p for p in scanning.pack.prompts() if word.lower() in p["name"].lower()), None)
        if not one:
            raise Problem(f"There's no question called “{word}”. Type  wra1th prompts  to see them.")
        text = one["text"]
    out, kept, total = scanning.pack.text(scanning.pack.of(r), size, about, text)
    if not SCREEN:
        print(out)
        return 0
    if not tui.copy_text(out):
        raise Problem("Couldn't copy it.")
    say(ok(f"Copied {about['name']} for {scanning.pack.SIZES[size][0]}: " + ("everything" if kept == total else f"the {kept:,} most important of {total:,} events") + f", about {ask_ai.tokens(len(out))} tokens"))
    say(muted("  Paste it into a new chat. A scan holds private things, so only give it to an AI you trust with them."))
    return 0


def prompts(words, o):
    from readers import pack
    return listed(pack.prompts(), [("NAME", 40, lambda p: p["name"]), ("WHAT IT ASKS", 999, lambda p: muted(p["about"]))], o, "prompts", ("name", "about", "text"), "", "")


def tools(words, o):
    from readers import case as C
    listed([{**t._asdict(), "word": word_for(t.id)} for t in C.TOOLS], [("TYPE THIS", 24, lambda t: f"wra1th {t['word']}"), ("AND YOU SEE", 999, lambda t: muted(t["desc"]))], o, "tools", ("word", "name", "desc", "group"), "")
    if SCREEN and not o.json:
        say(muted("\n  On this PC, or give a file, folder or scan:  wra1th history \"History\"" if WINDOWS else "\n  Give a file, folder or scan:  wra1th history \"History\""))
    return 0


# ═══════════════════════════════════════ this computer ═══════════════════════════════════════

def ports(words, o):
    import toolbox as X
    with Progress() as step:
        step(0, "Looking for open ports…")
        rows = [r for r in X.ports() if not words or any(w.lstrip(":") == str(r["port"]) or not w.lstrip(":").isdigit() and w.lower() in r["name"].lower() for w in words)]
    listed(rows, [("PORT", 6, lambda r: b(str(r["port"]))), ("PROGRAM", 30, lambda r: r["name"]), ("NUMBER", 8, lambda r: muted(str(r["pid"]))), ("WHO CAN REACH IT", 24, lambda r: muted(r["reach"]) if r["reach"].startswith("only") else c(r["reach"], tui.T.yellow)), ("OFTEN USED FOR", 999, lambda r: muted(X.USUAL.get(r["port"], "")))],
           o, "ports", ("port", "name", "pid", "reach", "at", "path"), "Nothing uses that port." if words else "No program is waiting for connections.")
    if rows and SCREEN and HINTS and not o.json:
        say(muted(f"\n  Free a port:  wra1th stop {rows[0]['port'] if words else 3000}"))
    return 0


def running(words, o):
    import toolbox as X
    with Progress() as step:
        step(0.1, "Looking at what runs…")
        rows = X.processes()
        if WINDOWS:  # a percentage needs two looks
            began = time.time()
            time.sleep(0.8)
            rows = X.percent(X.processes(), rows, time.time() - began, os.cpu_count() or 1)
    rows = [r for r in rows if all(w.lower() in r["name"].lower() or w == str(r["pid"]) for w in words)]
    if not o.json:
        rows = sorted(rows, key=lambda p: (-(p["cpu"] or 0) // 1, -p["mem"]))[:None if o.all else o.last or 25]
    listed(rows, [("PROGRAM", 34, lambda p: p["name"]), ("NUMBER", 8, lambda p: muted(str(p["pid"]))), ("CPU", 6, lambda p: "" if p["cpu"] is None else f"{p['cpu']:.0f}%"), ("MEMORY", 9, lambda p: human_size(p["mem"], True)), ("WHERE IT IS", 999, lambda p: muted(X.show(short(p["path"]))))],
           o, "running", ("name", "pid", "cpu", "mem", "path"), "No program like that is running.")
    return 0


def stop(words, o):
    """A port (3000), a program's number, or its name."""
    import toolbox as X
    if len(words) != 1:
        raise Problem("Stop what? A port, a program or its number:  wra1th stop 3000")
    word, rows = words[0].lstrip(":"), X.processes()
    by_port = [r for r in X.ports() if str(r["port"]) == word] if word.isdigit() else []
    hits = by_port or [p for p in rows if str(p["pid"]) == word or X.base(p["name"]) == X.base(word)]
    hits = list({p["pid"]: p for p in hits}.values())
    if not hits:
        near = maybe(word, {X.base(p["name"]) for p in rows}) if not word.isdigit() else ""
        raise Problem(f"Nothing uses port {word} and no program has that number." if word.isdigit() else f"“{word}” isn't running.{near}")
    what = f"{hits[0]['name']} (number {hits[0]['pid']})" if len(hits) == 1 else f"{len(hits)} programs called {hits[0]['name']}"
    if not sure(f"Stop {what}{f', which uses port {word}' if by_port else ''}? What isn't saved in it is lost.", o):
        return 1
    worst = 0
    for p in hits:
        how, words_ = X.stop_program(p["pid"], p["name"], o.force)
        if how == "alive" and sure(f"{p['name']} ignores that. Force it to stop?", o):
            how, words_ = X.stop_program(p["pid"], p["name"], True)
        say((ok if how == "gone" else bad)(words_))
        worst |= how != "gone"
    return int(worst)


def disk(words, o):
    import toolbox as X
    root = one_file(words, "disk Downloads") if words else str(Path.home())
    if not os.path.isdir(root):
        raise Problem("That's a file. Give a folder.")
    walk = X.Scan(root).start()
    try:
        with Progress() as step:
            while not walk.done:
                step(0, f"{human_size(walk.sizes[walk.root][0])} in {walk.sizes[walk.root][1]:,} files so far…")
                time.sleep(0.05)
    finally:
        walk.stop()
    rows, big = walk.listing(walk.root), walk.biggest()
    if o.json:
        keys = ("name", "path", "dir", "size", "n")
        return json_out({"folder": walk.root, "size": walk.sizes[walk.root][0], "files": walk.sizes[walk.root][1], "inside": [{k: r[k] for k in keys} for r in rows], "biggest": [{k: r[k] for k in ("path", "size")} for r in big]}, o, "disk")
    free = shutil.disk_usage(walk.root)
    say()
    say("  " + b(short(walk.root)) + muted(f"   {human_size(walk.sizes[walk.root][0])} in {walk.sizes[walk.root][1]:,} files   the drive has {human_size(free.free)} free of {human_size(free.total)}"))
    say()
    most = None if o.all else o.last or 15
    table([("SIZE", 9, lambda r: b(human_size(r["size"] or 0))), ("INSIDE THIS FOLDER", 999, lambda r: X.show(r["name"]) + (muted(os.sep) if r["dir"] else ""))], rows[:most])
    if big:
        say()
        table([("SIZE", 9, lambda r: b(human_size(r["size"]))), ("BIGGEST FILES", 999, lambda r: muted(X.show(os.path.relpath(r["path"], walk.root))))], big[:most and min(most, 10)])
    if walk.denied:
        say(muted(f"\n  {plural(walk.denied, 'thing')} couldn't be read."))
    return 0


def printer():
    """A stand-in for a screen: what would be drawn there goes to the progress line."""
    step = Progress()

    class Lines(SimpleNamespace):
        def __setattr__(self, k, v):
            object.__setattr__(self, k, v)
            if k == "lines" and v:
                step(0, strip_ansi(v[-1]))
    return step, Lines(left=False, lines=[], proc=None, app=SimpleNamespace(dirty=False))


def network(words, o):
    import toolbox as X
    if words and words[0].lower() in ("check", "test", "online"):
        return online([], o)
    if words and words[0].lower() in ("speed", "ip"):
        return {"speed": speed, "ip": address}[words[0].lower()]([], o)
    with Progress() as step:
        step(0, "Looking at the network…")
        facts = X.network() if o.json else None
        lines = None if o.json else X.Network.look(None, wide())
    if o.json:
        return json_out(facts, o, "network")
    say()
    for ln in lines:
        say("  " + ln)
    if SCREEN:
        say(muted("\n  wra1th online   finds where the connection breaks      wra1th speed   measures it      wra1th ip   the address websites see"))
    return 0


def online(words, o):
    import toolbox as X
    step, screen = printer()
    with step:
        got = X.check_connection(screen)
    if o.json:
        return json_out({"works": got[1][0], "what": got[1][1], "try": got[1][2]}, o, "online")
    say()
    for ln in X.connection_lines(got, wide()):
        say("  " + ln)
    return 0 if got[1][0] else 1


def speed(words, o):
    import toolbox as X
    step, screen = printer()
    with step:
        step(0, "Measuring, about 20 seconds…")
        got = X.speed_test(screen)
    if o.json:
        return json_out({"download_mbit": round(got[0] / 1e6, 1), "upload_mbit": round(got[1] / 1e6, 1) or None, "delay_ms": round(got[2]) or None}, o, "speed")
    say()
    for ln in X.speed_lines(got, wide()):
        say("  " + ln)
    return 0


def address(words, o):
    import toolbox as X
    ip = X.public_address()
    if o.json:
        return json_out({"ip": ip}, o, "ip")
    say("  " + b(ip) + muted("   the address websites see, it belongs to your router or VPN") if SCREEN else ip)
    return 0


def check(words, o):
    import plistlib
    import toolbox as X
    path = one_file(words, 'check "setup.exe"')
    why = X.file_problem(path)
    if why:
        raise Problem(why + ".")
    try:
        with Progress() as step:
            step(0, "Reading the file, big ones take a moment…")
            f = X.look_at(path)
    except (OSError, ValueError, plistlib.InvalidFileException):
        raise Problem("This file can't be read.")
    if o.json:
        level, text = X.verdict(f)
        return json_out({"name": f["name"], "path": str(f["path"]), "size": f["size"], "type": f["type"], "sha256": f["sha"], "signed": X.sign_words(f["sig"]) if f["sig"] else None, "from": dict(f["from"]), "warnings": [t for _, t in f["warn"]], "verdict": level, "words": text}, o, f["name"])
    say()
    for ln in X.CheckFile.draw(SimpleNamespace(trust=""), f, min(wide(), 110)):
        say("  " + ln)
    return 0


def who(words, o):
    import vault
    path = one_file(words, 'who "report.docx"')
    with Progress() as step:
        step(0, "Looking for programs that have it open…")
        rows = vault.using(path)
    return listed(rows, [("PROGRAM", 34, lambda r: r["name"]), ("NUMBER", 8, lambda r: muted(str(r["pid"]))), ("WHERE IT IS", 999, lambda r: muted(short(r["path"])))], o, "who", ("name", "pid", "path"),
                  "No program has it open." + ("" if WINDOWS else " Programs that belong to macOS aren't shown."))


# ═══════════════════════════════════════ locking ═══════════════════════════════════════

def secret(question):
    if not sys.stdin.isatty():
        raise Problem("A password can only be typed, so do this in PowerShell or a terminal window itself.")
    return getpass.getpass(f"  {question} ")


def lock(words, o):
    import toolbox as X
    import vault
    path = one_file(words or [ask("Which file or folder? You can drag it here:")], 'lock "photo.jpg"')
    why = vault.cant_lock(path)
    if why:
        raise Problem(why + ".")
    say(muted("  Without the password nobody can open it again. Not you, not WRA1TH, nobody."))
    while True:
        word = secret("Password, at least 10 characters (press enter to get a strong one):")
        if not word:
            word = vault.strong()
            tui.copy_text(word)
            say(f"  Your password, also copied:  {b(accent(word))}")
            if not sure("Save it somewhere safe first. Did you?", SimpleNamespace(yes=False)):
                return 1
            break
        if len(word) < 10:
            say(bad("Use at least 10 characters. A few random words work well."))
        elif secret("Once more:") == word:
            break
        else:
            say(bad("That isn't the same. Try again."))
    after = {"t": "trash", "d": "delete", "k": "keep"}.get(ask(f"And the original?  t = to the {X.BIN}   d = delete for good   k = keep it  [t]").lower()[:1] or "t", "keep")
    if after == "delete" and not sure("Delete the original for good? After this the password is the only way in.", SimpleNamespace(yes=False)):
        after = "keep"
    with Progress() as step:
        out, n, size, before = vault.lock(path, word, step)
        words_ = vault.remove(path, after, before) if after != "keep" else "The original is still there, unlocked"
    state = tui.State()
    state.set("locked", [str(out)] + [p for p in state.get("locked", []) if p != str(out)][:19])
    say(ok(f"Locked: {short(out)}") + muted(f"   {plural(n, 'file')}, {human_size(size)}, opened again and compared"))
    say(f"  {words_}.")
    say(muted(f"  Open it again with:  wra1th unlock {quoted([str(out)])}"))
    return 0


def unlock(words, o):
    import vault
    path = one_file(words or [ask("Which locked file? You can drag it here:")], 'unlock "photo.jpg.wlock"')
    word = secret("The password:")
    with Progress() as step:
        out, n, missed = vault.unlock(path, word, step)
    say(ok(f"Unlocked: {short(out)}") + muted(f"   {plural(n, 'file')}. The locked one is still there too."))
    if missed:
        say(muted(f"  {plural(missed, 'link')} couldn't be made on this computer."))
    return 0


# ═══════════════════════════════════════ your own ═══════════════════════════════════════

def saved(words, o):
    """wra1th commands, and: commands add NAME "what to run", commands remove NAME"""
    from commands import Store
    store, verb = Store(), words[0].lower() if words else ""
    if verb == "add":
        if len(words) < 3:
            raise Problem('Like this:  wra1th commands add backup "robocopy C:\\Work D:\\Work /e"')
        if any(x["name"].lower() == words[1].lower() for x in store.all()):
            raise Problem(f"You already have one called “{words[1]}”.")
        store.put({"name": words[1], "cmd": " ".join(words[2:]), **({"shell": "powershell"} if WINDOWS else {})})
        say(ok(f"Saved. Run it with:  wra1th run {words[1]}"))
        return 0
    if verb in ("remove", "delete"):
        one = next((x for x in store.all() if x["name"].lower() == " ".join(words[1:]).lower()), None)
        if not one:
            raise Problem(f"You have no command called “{' '.join(words[1:])}”.")
        if not sure(f"Remove “{one['name']}”?  ({one['cmd']})", o):
            return 1
        store.drop(one)
        say(ok("Removed"))
        return 0
    rows = [x for x in store.sorted() if all(w.lower() in f"{x['name']} {x['cmd']}".lower() for w in words)]
    return listed(rows, [("NAME", 34, lambda x: x["name"]), ("WHAT IT RUNS", 999, lambda x: muted(x["cmd"]))], o, "commands", ("name", "cmd", "group", "shell"), 'Nothing saved yet. Add one:  wra1th commands add NAME "what to run"')


def run(words, o):
    """A saved command, here in this window."""
    from commands import Store, blanks, fill
    word, store = " ".join(words), Store()
    one = store.find(word) if word else None
    if not one:
        raise Problem((f"There's no saved command called “{word}”." + maybe(word, {x["name"].lower() for x in store.all()}) if word else "Which one?") + " Type  wra1th commands  to see them.")
    cmd = fill(one["cmd"], {w: ask(w[:1].upper() + w[1:] + ":") for w in blanks(one["cmd"])})
    if one.get("ask") and not sure(f"{cmd}\n  Run it?", o):
        return 1
    where = os.path.expanduser(one.get("folder") or "~")
    if not os.path.isdir(where):
        raise Problem(f"The folder {where} isn't there any more.")
    store.ran(one)
    if WINDOWS:
        return subprocess.call(["powershell", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command", cmd], cwd=where) if one.get("shell") == "powershell" else subprocess.call(cmd, shell=True, cwd=where)
    shell = os.environ.get("SHELL", "/bin/zsh")
    return subprocess.call([shell if os.path.exists(shell) else "/bin/zsh", "-ic", cmd], cwd=where)


def servers(words, o):
    """wra1th servers, and: servers add NAME user@host [port], servers remove NAME"""
    import toolbox as X
    shelf, verb = X.Shelf(), words[0].lower() if words else ""
    if verb == "add":
        if len(words) not in (3, 4):
            raise Problem("Like this:  wra1th servers add web me@example.com")
        user, host = X.split_host(words[2])
        try:
            shelf.put({"name": words[1], "host": host, "user": user, "port": words[3] if len(words) > 3 else "", "key": ""})
        except ValueError as e:
            raise Problem(f"{e}.")
        say(ok(f"Saved. Connect with:  wra1th ssh {words[1]}"))
        return 0
    if verb in ("remove", "delete"):
        one = next((x for x in shelf.all() if x["name"].lower() == " ".join(words[1:]).lower()), None)
        if not one:
            raise Problem("You have no server with that name here. The ones from ssh's own settings are in your .ssh folder.")
        if not sure(f"Remove “{X.show(one['name'])}”?", o):
            return 1
        shelf.drop(one)
        say(ok("Removed"))
        return 0
    rows = shelf.all() + X.config_servers()
    return listed(rows, [("NAME", 30, lambda s: X.show(s["name"])), ("ADDRESS", 999, lambda s: muted(X.show((f"{s['user']}@" if s.get("user") else "") + s["host"] + (f" port {s['port']}" if s.get("port") and str(s["port"]) != "22" else ""))))], o, "servers", ("name", "host", "user", "port"), "No servers yet. Add one:  wra1th servers add web me@example.com")


def ssh(words, o):
    import toolbox as X
    word, rows = " ".join(words).lower(), X.Shelf().all() + X.config_servers()
    one = next((s for s in rows if s["name"].lower() == word), None)
    if not one:
        raise Problem(("Which server?" if not word else f"There's no server called “{word}”.{maybe(word, {s['name'].lower() for s in rows})}") + " Type  wra1th servers  to see them.")
    if not tui.which("ssh"):
        raise Problem("ssh isn't installed." + (" Add “OpenSSH Client” in Windows Settings, under optional features." if WINDOWS else ""))
    return subprocess.call(X.ssh_args(one))


def docker(words, o):
    """wra1th docker, and: docker start, stop, restart or logs NAME, docker images, docker volumes"""
    import docker_tool as D
    state, why = D.engine()
    if state == "missing":
        raise Problem("Docker isn't on this computer.")
    if state == "off":
        raise Problem(f"{why}. Start Docker Desktop first." if WINDOWS else f"{why}.")
    verb, name = words[0].lower() if words else "", " ".join(words[1:])
    if verb in ("start", "stop", "restart", "logs"):
        names = [x["Names"] for x in D.rows("ps", "-a")]
        if name not in names:
            raise Problem((f"There's no container called “{name}”.{maybe(name, names)}" if name else "Which container?") + " Type  wra1th docker  to see them.")
        return subprocess.call([D.exe(), verb, *(["--tail", "200"] if verb == "logs" else []), name])
    if verb in ("images", "volumes"):
        rows = D.rows("images") if verb == "images" else D.rows("volume", "ls")
        return listed(rows, [("NAME", 60, lambda x: x.get("Repository") or x.get("Name")), ("", 999, lambda x: muted(" ".join(v for v in (x.get("Tag"), x.get("Size"), x.get("Driver")) if v and v != "N/A")))], o, verb, tuple(rows[0]) if rows else (), "None yet.")
    if verb:
        raise Problem("That one isn't here. There's start, stop, restart, logs, images and volumes; for the rest, use docker itself.")
    rows = sorted(D.rows("ps", "-a"), key=lambda x: (x["State"] != "running", x["Names"].lower()))
    return listed(rows, [("NAME", 34, lambda x: (accent if x["State"] == "running" else muted)(x["Names"])), ("STATE", 26, lambda x: muted(x["Status"])), ("OPENS AT", 16, lambda x: " ".join(f":{p}" for p in D.ports(x)[:3])), ("IMAGE", 999, lambda x: muted(x["Image"]))], o, "docker", ("Names", "State", "Status", "Image", "Ports"), "No containers yet.")


# ═══════════════════════════════════════ help ═══════════════════════════════════════

def update(words, o):
    import installed
    return installed.update()


def uninstall(words, o):
    import installed
    if sys.stdin.isatty() and not sure("Take WRA1TH off this computer? Your scans, commands and prompts stay.", o):
        return 1
    return installed.uninstall()


def version(words, o):
    import installed
    print(installed.VERSION)
    return 0


EVERY = [  # (group, name, what comes after it, what it does, function, other names)
    ("SEE WHAT HAPPENED", "history", "[FILE] [WORD]", "sites, searches and downloads" + (" on this PC" if WINDOWS else "") + ", also from JSON files", None, ()),
    ("SEE WHAT HAPPENED", "scan", "[FOLDER]", "everything on one timeline, saved as one file", scan, ("full", "fullscan")),
    ("SEE WHAT HAPPENED", "open", "[FILE]", "read a saved scan, or see what a file is good for", open_one, ("scans",)),
    ("SEE WHAT HAPPENED", "ai", "[FILE] [QUESTION]", "copy a scan for ChatGPT or Claude", ai, ("copy",)),
    ("SEE WHAT HAPPENED", "tools", "", "the other tools, like usb, programs, logins and recycle", tools, ("list",)),
    ("THIS COMPUTER", "ports", "[PORT]", "which program uses a port", ports, ("port",)),
    ("THIS COMPUTER", "running", "[NAME]", "what runs, and what slows things down", running, ("processes", "tasks", "ps", "top")),
    ("THIS COMPUTER", "stop", "PORT or NAME", "stop a program, or free a port", stop, ("kill",)),
    ("THIS COMPUTER", "disk", "[FOLDER]", "what takes up the space", disk, ("space", "size")),
    ("THIS COMPUTER", "network", "", "your addresses, router, DNS and VPN", network, ("net",)),
    ("THIS COMPUTER", "online", "", "finds where the connection breaks", online, ("ping",)),
    ("THIS COMPUTER", "speed", "", "how fast your internet is", speed, ("speedtest",)),
    ("THIS COMPUTER", "ip", "", "the address websites see", address, ("address",)),
    ("FILES", "check", "FILE", "what a file really is, and who made it", check, ("verify",)),
    ("FILES", "lock", "FILE", "seal a file or folder with a password", lock, ("encrypt",)),
    ("FILES", "unlock", "FILE", "open it again", unlock, ("decrypt",)),
    ("FILES", "who", "FILE", "which program has a file open", who, ("using",)),
    ("YOUR OWN", "commands", "", "your saved commands", saved, ("command",)),
    ("YOUR OWN", "run", "NAME", "run one of them here", run, ()),
    ("YOUR OWN", "servers", "", "your SSH servers", servers, ("server",)),
    ("YOUR OWN", "ssh", "NAME", "connect to one", ssh, ("connect",)),
    ("YOUR OWN", "docker", "", "containers, images and volumes", docker, ("containers",)),
    ("YOUR OWN", "prompts", "", "ready questions for an AI", prompts, ()),
    ("WRA1TH", "easy", "", "a plain menu where you type a number", None, ()),
    ("WRA1TH", "menu", "", "the big menu with arrows" + ("" if WINDOWS else ". Only  wra1th  does that too"), None, ()),
    ("WRA1TH", "update", "", "get the newest version", update, ("upgrade",)),
    ("WRA1TH", "uninstall", "", "take it off this computer", uninstall, ("remove",)),
    ("WRA1TH", "help", "[COMMAND]", "this, or more about one of them", None, ()),
]
DO = {"version": version, **{n: fn for _, name, _, _, fn, more in EVERY if fn for n in (name, *more)}}
EXAMPLES = {
    "history": ["wra1th history", "wra1th history youtube", 'wra1th history "history.json" youtube --days 30', "wra1th history --json"],
    "scan": ["wra1th scan", "wra1th scan --quick", 'wra1th scan "D:\\"'], "open": ["wra1th open", "wra1th open 1", 'wra1th open "my scan.wra1th" --page', 'wra1th open "my scan.wra1th" usb'],
    "ai": ["wra1th ai", 'wra1th ai "my scan.wra1th" "data theft" --for chatgpt'], "ports": ["wra1th ports", "wra1th ports 3000"], "running": ["wra1th running", "wra1th running chrome"],
    "stop": ["wra1th stop 3000", "wra1th stop chrome", "wra1th stop 3000 --yes"], "disk": ["wra1th disk", "wra1th disk Downloads"], "check": ['wra1th check "setup.exe"'], "lock": ["wra1th lock", 'wra1th lock "photo.jpg"'],
    "unlock": ['wra1th unlock "photo.jpg.wlock"'], "who": ['wra1th who "report.docx"'], "commands": ["wra1th commands", 'wra1th commands add backup "robocopy C:\\Work D:\\Work /e"', "wra1th commands remove backup"], "run": ["wra1th run backup"],
    "servers": ["wra1th servers", "wra1th servers add web me@example.com", "wra1th servers remove web"], "ssh": ["wra1th ssh web"], "docker": ["wra1th docker", "wra1th docker stop NAME", "wra1th docker logs NAME", "wra1th docker images"],
}
OPTIONS = [("--json", "save as a JSON file, or send JSON to the next command"), ("--out NAME", "the name for that file"), ("--find WORD", "only what has this word"), ("--days 7", "only the last days"), ("--last 100", "how many to show"), ("--all", "everything"), ("--full", "every detail"),
           ("--page", "open it in your browser"), ("--csv", "save as spreadsheets"), ("--yes", "don't ask, just do it")]


def help_(words, o=None):
    from readers import case as C
    word = words[0].lower() if words else ""
    name = next((n for _, n, _, _, _, more in EVERY if word == n or word in more), None) if word else None
    tool = find_tool(word) if word and (not name or name == "history") else None
    if tool or name:
        row = next((r for r in EVERY if r[1] == (name or "history")), None)
        say()
        say("  " + b(f"wra1th {word_for(tool)} [FILE] [WORD]" if tool else f"wra1th {row[1]} {row[2]}".rstrip()))
        say("  " + (C.BY_ID[tool].desc if tool else row[3][:1].upper() + row[3][1:]) + ".")
        say()
        for x in EXAMPLES.get(name or "", [f"wra1th {word_for(tool)}", f"wra1th {word_for(tool)} FILE --json"] if tool else [f"wra1th {name}"]):
            say("    " + accent(x))
        if tool:
            say()
            table([("YOU CAN ADD", 14, lambda x: x[0]), ("", 999, lambda x: muted(x[1]))], OPTIONS[:-1])
        return 0
    if word and word != "more":
        raise Problem(f"There's no command called “{word}”.{maybe(word, names())}")
    say()
    say("  " + b("Type  wra1th  and one of these.") + muted("  w1  is short for wra1th."))
    group = None
    for g, n, after, words_, _, _ in EVERY:
        if g != group:
            group = g
            say()
            say("  " + b(accent(g)))
        say("  " + fit(f"{n} {muted(after)}", 28) + muted(words_))
    say()
    say("  " + b(accent("YOU CAN ADD")))
    for n, words_ in OPTIONS:
        say("  " + fit(n, 28) + muted(words_))
    say()
    say(muted("  Examples of one command:  wra1th help history"))
    return 0


def names():
    from readers import case as C
    return set(DO) | {"history", "easy", "menu", "help"} | {t.id for t in C.TOOLS}


def find_tool(word):
    """The tool somebody means: its name, or one of the words that belong to it."""
    from readers import case as C
    word = word.lower().strip()
    for test in (lambda t: word == t.id, lambda t: word in t.words.split() or word in t.name.lower().split()):
        hit = next((t.id for t in C.TOOLS if test(t)), None)
        if hit:
            return hit
    return None


# ═══════════════════════════════════════ start ═══════════════════════════════════════

def main(argv):
    """Runs one typed command and gives the exit code."""
    import toolbox as X
    ready()
    first = argv[0].lower() if argv else "help"
    try:
        if first in ("help", "-h", "--help", "-help", "/?", "-?"):
            return help_(argv[1:])
        if first in ("-v", "--version", "-version"):
            return version([], None)
        if first == "easy" or re.fullmatch(r"[0-9]", first) and not os.path.exists(first):
            import easy
            return easy.numbers(argv[first == "easy":])
        there = os.path.exists(X.one_path(argv[0]))
        if first in DO and first in ("run", "commands", "command", "ssh", "connect"):  # what comes after these is yours, dashes and all
            rest = [a for a in argv[1:] if a not in ("--yes", "--json")]
            return DO[first](rest, SimpleNamespace(**{k: None for k in TAKES}, **{k: f"--{k}" in argv for k in SWITCHES}))
        words, o = options(argv[1:])
        if o.out and o.out.lower().endswith(".wra1th") and first != "scan":
            raise Problem("Only a scan can be a .wra1th file. Choose a name that ends with .json.")
        if first == "network" and words and split(words)[0]:  # a recording of network traffic, not this computer's network
            return look("network", words, o)
        if first in DO:
            return DO[first](words, o)
        tool = find_tool(first)
        if tool and (first in names() or not (there and not words)):  # a command wins over a file with the same name: Windows sees no difference between history and History
            return look(tool, words, o)
        if there or re.search(r"[\\/]", argv[0]):
            return open_one([argv[0], *words], o)
        split([argv[0]])  # says so when it looks like a file that isn't there
        raise Problem(f"There's no command or file called “{argv[0]}”.{maybe(first, names())} Type  wra1th help  to see what there is.")
    except (Problem, RuntimeError, ValueError) as e:
        sys.stdout.flush()
        print("\n  " + (str(e) if SCREEN else str(e).translate(PLAIN)), file=sys.stderr if not SCREEN else sys.stdout)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\n  Stopped.")
        return 130
    except BrokenPipeError:  # the next command had enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
