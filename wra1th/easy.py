"""The beginner's menu: type a number and press enter. It asks for what it needs, and shows the command so you can learn it on the way."""
from __future__ import annotations

import shlex

import cli
import system
import tui
from cli import say
from system import WINDOWS
from tui import accent, b, fit, muted

HERE = "this PC" if WINDOWS else ""
# (what it says, the command, the questions that come first). A question: (kind, words). file: a place, pc: a place or this PC, word: anything, maybe: anything or nothing
MENU = [
    ("See what happened on " + ("this PC" if WINDOWS else "a PC"), "websites, programs, USB sticks", [
        ("Websites, searches and downloads", "history", [("pc", "Which browser file or JSON file?")]),
        ("Programs that were started", "programs", [("pc", "Which folder, drive or scan?")]),
        ("USB sticks and phones that were plugged in", "usb", [("pc", "Which folder, drive or scan?")]),
        ("Scan everything and save it as one file", "scan", [("pc", "Which folder or drive?")]),
        ("Open a JSON file or a saved scan", "open", [("file", "Which file?")]),
        ("Copy the newest scan for ChatGPT or Claude", "ai", [])]),
    ("Check this computer", "what's slow, full or not working", [
        ("What slows it down?", "running", []),
        ("What fills the disk?", "disk", [("maybe", "Which folder? Press enter for all your own files")]),
        ("Does the internet work?", "online", []),
        ("How fast is the internet?", "speed", []),
        ("Which program uses a port?", "ports", [("maybe", "Which port, like 3000? Press enter for all of them")]),
        ("Stop a program or free a port", "stop", [("word", "Its name, or the port number")])]),
    ("Lock and check files", "passwords, and is this file safe", [
        ("Lock a file or folder with a password", "lock", [("file", "Which file or folder?")]),
        ("Open a locked file", "unlock", [("file", "Which locked file?")]),
        ("Check what a file really is", "check", [("file", "Which file?")]),
        ("See which program has a file open", "who", [("file", "Which file?")])]),
    ("Your own things and settings", "commands, servers, updates", [
        ("Run one of your saved commands", "run", [("pick", "commands")]),
        ("Connect to one of your servers", "ssh", [("pick", "servers")]),
        ("Docker", "docker", []),
        ("Get the newest version", "update", []),
        ("Everything you can type", "help", []),
        ("The big menu with arrows", "menu", [])]),
]
AFTER = {"history", "json", "programs", "usb"}  # these have a follow-up: search, all, save, read


class Leave(Exception):
    pass


def read(words="Type a number and press enter:"):
    try:
        return input(f"\n  {accent(words) if cli.SCREEN else words} ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise Leave


def choose(title, rows, back):
    """The number somebody picked, None to go back, or the words they typed instead."""
    while True:
        say()
        say("  " + (accent("░▒▓ ") if cli.SCREEN else "") + b(title))
        say()
        for i, (name, hint) in enumerate(rows):
            say(f"   {b(accent(str(i + 1)))}  " + fit(name, 46) + muted(hint))
        say(f"   {b(accent('0'))}  " + muted(back))
        got = read()
        if got.lower() in ("", "0", "b", "back", "q", "quit", "exit"):
            return None
        if got.isdigit():
            if int(got) <= len(rows):
                return int(got) - 1
            say(f"\n  There's no {got}. Pick a number from 0 to {len(rows)}.")
            continue
        return got


def typed(text):
    """Somebody who already knows a command can type it here too, with or without the word wra1th."""
    try:
        words = [w.strip("\"'") for w in shlex.split(text, posix=not WINDOWS)]
    except ValueError:
        words = text.split()
    words = words[1:] if words and words[0].lower() in ("wra1th", "w1") else words
    if words and words[0].lower() != "easy":
        start(words)


def ask(kind, words):
    """The answer as words for the command, or nothing to go back."""
    if kind == "pick":
        return pick(words)
    if kind == "pc":
        got = read(words + (" Press enter for this PC, or drag a file here:" if WINDOWS else " Drag it here:"))
        return [got] if got else [] if WINDOWS else None
    if kind == "file":
        got = read(words + " Drag it here and press enter:")
        return [got] if got else None
    got = read(words + ":")
    return [got] if got else [] if kind == "maybe" else None


def pick(what):
    """One of your own saved things, by number."""
    if what == "commands":
        from commands import Store
        rows = [(x["name"], x["cmd"]) for x in Store().sorted()]
        none = 'You have none yet. Save one like this:\n\n    wra1th commands add backup "what to run"'
    else:
        import toolbox as X
        rows = [(X.show(x["name"]), x["host"]) for x in X.Shelf().all() + X.config_servers()]
        none = "You have none yet. Save one like this:\n\n    wra1th servers add web me@example.com"
    if not rows:
        say(f"\n  {none}")
        return None
    got = choose("Which one?", [(n, tui.short(h)[:60]) for n, h in rows[:40]], "back")
    return None if got is None else [rows[got][0]] if isinstance(got, int) else [got]


def start(words):
    """Runs a command the same way as when you type it yourself."""
    if words[0] == "menu":
        import main
        return main.main(["menu", *words[1:]])
    return cli.main(words)


def show(words):
    return "wra1th " + " ".join(f'"{w}"' if " " in w else w for w in (x.strip("\"'") for x in words))


def more(words):
    """After a list: search in it, see everything, keep it."""
    while True:
        got = choose("What now?", [("Search in this", "only what has a word you type"), ("Show everything", ""), ("Save it as a JSON file", "to keep, or to use somewhere else"), ("Read it in your browser", "with search and a timeline")], "back to the menu")
        if got is None:
            return
        if not isinstance(got, int):
            return typed(got)
        if got == 0:
            find = read("What are you looking for?")
            extra = ["--find", find] if find else None
        else:
            extra = [["--all"], ["--json"], ["--page"]][got - 1]
        if extra:
            say()
            start(words + extra)


def numbers(words):
    """The same menu without any questions, for a window that only shows text, like PowerShell ISE:  w1 1  opens the first part,  w1 1 2  does the second thing in it."""
    def lines(title, rows, start):
        say("\n  " + b(title) + "\n")
        for i, (name, hint) in enumerate(rows, 1):
            say(f"   {b(accent(fit(f'w1 {start}{i}', 8)))}" + fit(name, 46) + muted(hint))

    def at(word, rows):
        if not word.isdigit() or not 0 < int(word) <= len(rows):
            raise cli.Problem(f"There's no {word}. Pick a number from 1 to {len(rows)}.")
        return rows[int(word) - 1]
    if not words:
        lines("WRA1TH   What do you want to do?", [(n, h) for n, h, _ in MENU], "")
        say("\n  Type one of these, like  w1 1  and press enter.")
        return 0
    name, _, rows = at(words[0], MENU)
    if len(words) == 1:
        lines(name, [(n, "") for n, _, _ in rows], words[0] + " ")
        say(f"\n  Type one of these, like  w1 {words[0]} 1  and press enter. Back to the start:  w1")
        return 0
    name, cmd, questions = at(words[1], rows)
    extra = words[2:]
    if questions and not extra:
        kind, text = questions[0]
        if kind in ("file", "word") or kind == "pc" and not WINDOWS:
            say(f"\n  {text}\n  Type it behind the numbers:  w1 {words[0]} {words[1]} " + ('"C:\\folder\\file"' if kind != "word" else "NAME"))
            return 0
        if kind == "pick":
            cmd = "commands" if text == "commands" else "servers"
    if cmd == "menu":
        raise cli.Problem("The big menu needs a normal PowerShell or cmd window. Type  w1  there.")
    if cmd == "open" and cli.holds(extra[0]):
        cmd = cli.holds(extra[0])
    return cli.main([cmd, *extra])


def menu():
    cli.MANY, cli.HINTS = 20, False
    try:
        while True:
            at = choose("WRA1TH   What do you want to do?", [(n, h) for n, h, _ in MENU], "quit")
            if at is None:
                return 0
            if not isinstance(at, int):
                typed(at)
                continue
            name, _, rows = MENU[at]
            while True:
                got = choose(name, [(n, "") for n, _, _ in rows], "back")
                if got is None:
                    break
                if not isinstance(got, int):
                    typed(got)
                    continue
                _, cmd, questions = rows[got]
                words = [cmd]
                for kind, text in questions:
                    answer = ask(kind, text)
                    if answer is None:
                        words = None
                        break
                    words += answer
                if not words:
                    continue
                if words == ["scan"] and not system.is_admin() and read("Also look at started programs and Windows' own logs? Windows asks for permission, and it opens in a new window. y/n").lower() in ("y", "yes", "j", "ja"):
                    if system.restart_as_admin(["scan"]):
                        say("\n  The scan goes on in the new window.")
                        continue
                    say("\n  Windows said no, so those are left out.")
                if cmd == "open" and cli.holds(words[1]):
                    words[0] = cli.holds(words[1])
                say()
                code = start(words)
                if cmd in ("menu", "help"):
                    continue
                say(muted(f"\n  Next time you can also type:  {show(words)}"))
                if code == 0 and words[0] in AFTER:
                    more(words)
                else:
                    read("Press enter to go on")
    except Leave:
        return 0
