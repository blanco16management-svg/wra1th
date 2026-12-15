"""The web page (JavaScript) and the terminal (Python) both make the copy for an AI. This checks that they write the same text, letter for letter.
Run: python3 tests/pack.py [a .wra1th file]. It needs node, and skips itself without it."""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "wra1th"
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
os.environ.setdefault("WRA1TH_HOME", tempfile.mkdtemp(prefix="wra1th-test-"))

from readers import pack, scanfile  # noqa: E402
from readers.case import TOOLS  # noqa: E402


def made_up(n=9000):
    """A scan nobody owns, with every kind of text that could trip a table up."""
    rnd = random.Random(7)
    words = ["setup.exe", 'a "quoted" name', "=SUM(A1)", "line\nbreak", "comma, here", "åäö ÅÄÖ", "emoji 🧪 test", "C:\\Users\\Sam\\Downloads\\game.exe", "@at", "-dash", "long " * 60, "😀" * 150, ""]
    kinds = [{"key": k, "label": k.title(), "icon": "file", "color": "", "dim": k == "other"} for k in ("program", "web", "download", "file", "other")]
    labels = ["Kind", "Time means", "Folder", "Size", "Runs"]
    rows = []
    for i in range(n):
        k = rnd.randrange(5)
        fields = []
        for lab in rnd.sample(range(5), rnd.randrange(5)):
            fields += [lab, rnd.choice(words) or "x"]
        row = [None if rnd.random() < .02 else 1_790_000_000_000_000 + rnd.randrange(60 * 86400) * 1_000_000, k, rnd.choice(words), rnd.choice(words), "", rnd.choice(["", "3 starts"]), rnd.choice(["", "https://example.com/?q=1,2", "https://example.org/" + "x" * 200]), fields, [], None, rnd.randrange(3)]
        rows.append(row)
    rows.sort(key=lambda r: (r[0] is None, r[0] or 0))
    return {"tool": "scan", "title": "Full scan", "unit": "events", "groupLabel": "", "events": rows, "kinds": kinds, "labels": labels, "sources": ["Programs run", "Browser history", "Files opened"], "notes": [],
            "facts": [["Computer name", "TEST-PC"], ["Windows", "Windows 11"], ["Time zone", "UTC"]], "evidence": [], "warnings": [], "explain": {}}


JS = """
const D = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
%s
const out = {};
for (const size in D.sizes) for (const prompt of ["", "Look at this.\\n"]) out[size + "|" + prompt] = packText(D, size, prompt);
require("fs").writeFileSync(process.argv[3], JSON.stringify(out));
"""


def compare(data, about):
    data = pack.ready(data)
    data = {**data, "about": about, "sizes": {k: {"name": a, "limit": n} for k, (a, n) in pack.SIZES.items()}, "pack": {"columns": pack.COLUMNS, "skip": pack.SKIP, "dull": pack.DULL, "cuts": pack.CUTS}}
    code = re.search(r"/\*PACK\*/(.*)/\*END PACK\*/", (ROOT / "readers" / "page.html").read_text(encoding="utf-8"), re.S).group(1)
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "in.json").write_text(json.dumps(data), encoding="utf-8")
        (d / "run.js").write_text(JS % code, encoding="utf-8")
        subprocess.run([shutil.which("node"), str(d / "run.js"), str(d / "in.json"), str(d / "out.json")], check=True)
        theirs = json.loads((d / "out.json").read_text(encoding="utf-8"))
    for key, (text, kept, total) in theirs.items():
        size, prompt = key.split("|", 1)
        mine, k2, t2 = pack.text(data, size, about, prompt)
        limit = pack.SIZES[size][1]
        same = mine == text and (kept, total) == (k2, t2)
        fits = not limit or len(mine) <= limit
        print(f"  {'ok' if same and fits else 'DIFFERENT'}  {size:8} {'with a prompt' if prompt else 'data only':14} {kept:>6,} of {total:,} events, {len(mine):,} letters")
        if not same:
            at = next((i for i, (a, b) in enumerate(zip(mine, text)) if a != b), min(len(mine), len(text)))
            print("    python:", repr(mine[max(0, at - 80):at + 80]))
            print("    page:  ", repr(text[max(0, at - 80):at + 80]))
        bad += not (same and fits)
    return bad


if __name__ == "__main__":
    if not shutil.which("node"):
        sys.exit(print("skipped: node isn't here") or 0)
    bad = compare(made_up(), {"name": "TEST-PC", "kind": "This PC", "note": "", "made": 1_797_000_000}) + compare(made_up(40), {})
    for path in sys.argv[1:]:
        about, got = scanfile.read(path, {t.id for t in TOOLS} | {"scan"})
        for name in [n for n in ("scan", "browsers") if n in got]:
            print(name)
            data = got[name]
            bad += compare(data.export() if hasattr(data, "export") else data, about)
    sys.exit(1 if bad else 0)
