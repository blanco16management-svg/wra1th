"""Plays the menu in a real Windows console (needs pywinpty and pyte): opens it, scans this PC, quits."""
import sys
import time

import pyte
from winpty import PtyProcess

screen = pyte.Screen(110, 34)
stream = pyte.Stream(screen)
p = PtyProcess.spawn(sys.argv[1:], dimensions=(34, 110))


def show(title, wait, until=""):
    import threading
    end = time.time() + wait
    while time.time() < end and p.isalive():
        if not show.busy:
            def pull():
                try:
                    show.got.append(p.read(65536))
                except EOFError:
                    pass
                show.busy = False
            show.busy = True
            threading.Thread(target=pull, daemon=True).start()
        time.sleep(0.05)
        while show.got:
            stream.feed(show.got.pop(0))
        if until and until in "\n".join(screen.display):
            break
    text = "\n".join(x.rstrip() for x in screen.display)
    print(f"──── {title}\n{text}", flush=True)
    return text


show.busy, show.got = False, []
show("starting", 120, "READY TO SCAN")
home = show("menu", 4)
p.write("\x1b[B")
down = show("arrow down", 2)
p.write("\x1b[A\r")
done = show("scan", 420, "SCAN COMPLETE")
p.write("q")
time.sleep(2)
assert "READY TO SCAN" in home, "no menu"
assert "► [02]" in down, "arrow keys"
assert "SCAN COMPLETE" in done, "scan"
assert not p.isalive(), "q should quit"
print("menu works")
