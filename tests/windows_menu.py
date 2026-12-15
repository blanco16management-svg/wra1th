"""Plays WRA1TH in a real Windows console (needs pywinpty and pyte).
windows_menu.py menu COMMAND...   the big menu with arrows: move, copy, scan this PC, copy for an AI, quit
windows_menu.py easy COMMAND...   the menu with numbers: ports, a typed command, quit
windows_menu.py once COMMAND...   the short line with WRA1TH_MODE=once: the menu comes by itself, quit, and check that it's gone"""
import glob
import os
import queue
import subprocess
import sys
import threading
import time

import pyte
from winpty import PtyProcess

W, H = 118, 38
screen = pyte.Screen(W, H)
stream = pyte.Stream(screen)
how, p = sys.argv[1], PtyProcess.spawn(sys.argv[2:], dimensions=(H, W))
got = queue.Queue()


def pull():
    while True:
        try:
            got.put(p.read(65536))
        except (EOFError, OSError):
            return


threading.Thread(target=pull, daemon=True).start()


def text():
    return "\n".join(x.rstrip() for x in screen.display)


def show(title, wait, until=""):
    end = time.time() + wait
    while time.time() < end and not (until and until in text()):
        try:
            stream.feed(got.get(timeout=0.1))
        except queue.Empty:
            if not p.isalive():
                break
    print(f"──── {title}\n{text()}", flush=True)
    assert not until or until in text(), f"never saw {until!r}"
    return text()


def clip():
    return subprocess.run(["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"], capture_output=True, encoding="utf-8", errors="replace").stdout


def choose(word, tries=12):
    """Arrow down to a choice and press enter."""
    for _ in range(tries):
        if any("►" in ln and word in ln for ln in screen.display):
            p.write("\r")
            return
        p.write("\x1b[B")
        show(f"to {word}", 0.5)
    raise SystemExit(f"couldn't reach {word}")


def quits():
    p.write("q")
    end = time.time() + 15
    while p.isalive() and time.time() < end:
        time.sleep(0.2)
    assert not p.isalive(), "q should quit"


def answer(words, until, wait=60):
    """Type something and press enter, like in the menu with numbers. The screen is emptied first, so old text doesn't count."""
    screen.reset()
    p.write(words + "\r")
    return show(words or "enter", wait, until)


if how == "once":
    show("after the download", 240, "What do you want to do?")
    folder = glob.glob(os.path.join(os.environ["TEMP"], "wra1th-*", "app"))
    assert len(folder) == 1, folder
    p.write("0\r")
    end = time.time() + 15
    while p.isalive() and time.time() < end:
        time.sleep(0.2)
    assert not p.isalive(), "0 should quit"
    end = time.time() + 40
    while os.path.exists(os.path.dirname(folder[0])) and time.time() < end:
        time.sleep(1)
    assert not os.path.exists(os.path.dirname(folder[0])), "it should have removed itself"
    assert not os.path.exists(os.path.expanduser(r"~\.config\wra1th")) or os.environ.get("HAD_WRA1TH"), "it left its settings behind"
    print("runs once and removes itself")
elif how == "easy":
    show("the first menu", 60, "What do you want to do?")
    answer("2", "What fills the disk?")
    answer("5", "Which port")
    answer("445", "Press enter to go on")
    assert "file sharing" in text(), "port 445 should be there"
    answer("", "What fills the disk?")
    answer("0", "What do you want to do?")
    answer("w1 running", "PROGRAM")
    show("back at the menu", 20, "What do you want to do?")
    answer("1", "Websites")
    answer("1", "Press enter for this PC")
    answer("", "Press enter to go on", 240)  # a new PC has no history
    answer("", "Websites")
    answer("0", "What do you want to do?")
    print("the menu with numbers works")
    p.terminate(force=True)
else:
    home = show("menu", 60, "SCAN THIS PC")
    assert "READY" in home.split("\n")[-1] and "admin" in home.split("\n")[-1], "status line"
    choose("OTHER COMPUTERS")
    show("other computers", 5, "COMMAND PROMPT")
    p.write("\r")
    show("copied", 6, "Copied")
    assert "github.io/wra1th | iex" in clip(), clip()
    p.write("\x1b[D")
    if os.path.exists("wra1th/toolbox.py"):
        choose("TOOLBOX")
        show("toolbox", 8, "PORTS")
        choose("LOCK FILES")
        show("lock files", 8, "WHO HAS IT OPEN")
        p.write("\r")
        show("pick a file", 12, "SOMEWHERE ELSE")
        p.write("README" if os.path.exists("README.md") else "install.sh")
        show("found it", 3, "install.sh")
        p.write("\r")
        show("password", 6, "Which password?")
        p.write("\x1b")
        show("back", 2)
        p.write("\x1b")  # forget the search
        show("back", 1)
        p.write("\x1b")
        show("back", 2, "WHO HAS IT OPEN")
        p.write("\x1b[D")
        show("back", 2, "PORTS")
        choose("PORTS")
        show("ports", 12, "445")
        p.write("\x1b[D")
        show("back", 1)
        p.write("\x1b[D")
    show("home", 3, "SCAN THIS PC")
    p.write("\x1b[H")
    choose("SCAN THIS PC")
    show("scanning", 60, "SCANNING")
    show("while scanning", 12)
    show("results", 600, "READ IT")
    choose("COPY FOR AI")
    show("copy for ai", 30, "tokens")
    p.write("\r")
    show("copied", 30, "Copied")
    assert "DATA FROM A FORENSIC SCAN" in clip()
    quits()
    print("menu works")
