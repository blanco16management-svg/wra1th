"""How long things take, for any version of WRA1TH: python speed.py <its wra1th folder> <a folder from fake_pc.py> [folders to count]"""
import os
import subprocess
import sys
import tempfile
import time

at, pc, *more = sys.argv[1:]
sys.path.insert(0, at)
os.environ["WRA1TH_HOME"] = tempfile.mkdtemp(prefix="wra1th-test-")
T = time.perf_counter


def say(what, seconds, about=""):
    print(f"  {what:28}{seconds:8.2f} s   {about}", flush=True)


starts = []
for _ in range(6):
    a = T()
    subprocess.run([sys.executable, "-X", "utf8", os.path.join(at, "main.py"), "help"], stdout=subprocess.DEVNULL, check=True)
    starts.append(T() - a)
say("start", sorted(starts[1:])[2], f"the first time {starts[0]:.2f} s")

import toolbox as X  # noqa: E402
import tui  # noqa: E402
from readers import case as C, pack, page, scanfile  # noqa: E402
whole = T()
case = C.Case([pc])
say("look through the PC", T() - whole)
began = {}


def watch(tool, state, what):
    if state == "working":
        began[tool.id] = T()
    else:
        say("  " + tool.name, T() - began.get(tool.id, T()), f"{len(what.events):,} events" if state == "done" else str(what)[:90])


r = case.scan(watch=watch)
a = T()
pack.of(r)
about = {"name": "X", "kind": "", "note": "", "made": 1}
page.save(r, "x", about)
scanfile.save(os.path.join(tempfile.mkdtemp(), "x.wra1th"), {"scan": r, **{t.id: p for t, p in r.parts}}, about)
say("rules, page and saving", T() - a)
say("THE WHOLE SCAN", T() - whole)
for f in more:
    a, s = T(), X.Scan(f)
    s.walk()
    say("count " + os.path.basename(f.rstrip("\\/")), T() - a, f"{s.sizes[s.root][1]:,} files, {s.sizes[s.root][0] / 1e9:.2f} GB")
for what, fn in (("running programs", X.processes), ("ports", X.ports)):
    a = T()
    rows = fn()
    say(what, T() - a, f"{len(rows)} rows")


class Wall:
    n = 0

    def write(self, s):
        self.n += len(s)


import main  # noqa: E402
app = tui.App()
app.term, app.size = Wall(), (120, 35)
app.push(main.Home(app))
end, busy, n = time.time() + 5, 0, 0
while time.time() < end:  # what the menu does when nobody touches it, 16 times a second
    if app.dirty or app.busy():
        a = T()
        app.draw(app.dirty) if app.draw.__code__.co_argcount > 1 else app.draw()
        busy, n, app.dirty = busy + T() - a, n + 1, False
    time.sleep(0.06)
say("menu, 5 seconds of nothing", busy, f"{n} pictures, {app.term.n:,} letters written")
