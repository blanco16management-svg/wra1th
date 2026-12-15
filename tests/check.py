"""Makes a small browser history, scans it, saves the scan, reads it back and compares. Feeds it broken files, and checks the rules and the copies."""
import json
import os
import re
import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "wra1th"))
os.environ["WRA1TH_HOME"] = tempfile.mkdtemp(prefix="wra1th-test-")
from readers import case as C, pack, page, rules, scanfile as S  # noqa: E402

here = Path(__file__).resolve().parent.parent
for f in [*here.glob("wra1th/*.py"), *here.glob("install.*")]:  # see-through: only the row you're on and the text cursor have something behind them
    n = len(re.findall(r"\[48;|\[7m|\[4[0-7]m|\[10[0-7]m|BackgroundColor|[^a-z_]bg\(", f.read_text(encoding="utf-8")))
    assert n <= {"tui.py": 6, "install.ps1": 1}.get(f.name, 0), f"{f.name} paints a background"
ids = {t.id for t in C.TOOLS} | {"scan"}
with tempfile.TemporaryDirectory() as d:
    f = Path(d) / "History"
    con = sqlite3.connect(f)
    con.executescript("""create table meta(key,value); insert into meta values('version','70');
      create table urls(id integer primary key,url,title,visit_count,typed_count,last_visit_time,hidden);
      create table visits(id integer primary key,url,visit_time,from_visit,transition,segment_id,visit_duration);""")
    t = (1_700_000_000 + 11_644_473_600) * 10 ** 6
    for i in range(1, 51):
        con.execute("insert into urls values(?,?,?,1,0,?,0)", (i, f"https://example.org/{i}", f"Sida å ä ö {i} </script>", t + i * 10 ** 7))
        con.execute("insert into visits values(?,?,?,0,805306368,0,0)", (i, i, t + i * 10 ** 7))
    con.commit()
    con.close()
    case = C.Case([f])
    r = case.scan()
    assert len(r.events) == 50, len(r.events)
    out = S.save(Path(d) / "x.wra1th", {"scan": r, **{t.id: p for t, p in r.parts}}, {"name": "History", "kind": case.kind, "note": case.note})
    about, got = S.read(out, ids)
    a, z = json.loads(json.dumps(r.export())), got["scan"].data
    assert [e["title"] for e in r.events][:3] == [x[2] for x in z["events"]][:3] and len(z["events"]) == 50 and [n["events"] for n in a["notes"]] == [n["events"] for n in z["notes"]]
    assert "</script> " not in page.build(got["scan"]) and "Sida å ä ö" in page.build(got["scan"])
    for was in ("forensic", "wraith"):  # scans from before the new names still open
        old = Path(d) / f"old.{was}"
        with zipfile.ZipFile(out) as a_, zipfile.ZipFile(old, "w") as z_:
            for n in a_.namelist():
                z_.writestr(n, a_.read(n).replace(b"wra1th-scan", f"{was}-scan".encode()) if n == "scan.json" else a_.read(n))
        assert S.is_scan(old) and len(S.read(old, ids)[1]["scan"].data["events"]) == 50
    # the copy for an AI, and the same as spreadsheets
    text, kept, total = pack.text(pack.of(r), "claude", about, "Look at this.")
    assert text.startswith("Look at this.") and kept == total == 50 and "https://example.org/50" in text
    files = pack.folder(pack.of(r), Path(d) / "sheets", about)
    assert files and (Path(d) / "sheets" / "START HERE.txt").is_file()
    for name, data in (("garbage", None), ("list", "[]"), ("kind", json.dumps({**a, "events": [[1, 999]]}))):
        bad = Path(d) / "bad.forensic"
        if data is None:
            bad.write_bytes(b"hello")
        else:
            with zipfile.ZipFile(bad, "w") as q:
                q.writestr("scan.json", json.dumps({"format": S.FORMATS[0], "version": 1, "results": ["scan"]}))
                q.writestr("results/scan.json", data)
        try:
            S.read(bad, ids)
            raise SystemExit(f"accepted {name}")
        except S.Problem:
            pass


def scan_of(*rows):
    """A made-up scan: (kind, title, details)."""
    kinds = list(dict.fromkeys(k for k, _, _ in rows))
    return {"tool": "scan", "title": "Full scan", "unit": "events", "groupLabel": "", "kinds": [{"key": k, "label": k, "icon": "file", "color": "", "dim": False} for k in kinds], "labels": [], "sources": ["Browser history"], "notes": [], "facts": [], "evidence": [],
            "warnings": [], "explain": {}, "events": [[1_790_000_000_000_000 + i, kinds.index(k), t, s, "", "", "", [], [], None, 0] for i, (k, t, s) in enumerate(rows)]}


assert rules.apply(scan_of(("web", "News", "example.org"), ("program", "notepad.exe", "C:\\Windows\\notepad.exe"), ("program", "ssh-keygen.exe", "C:\\Windows\\System32\\OpenSSH"), ("program", "GenPass", ""))) == []
hit = rules.apply(scan_of(("program", "mimikatz.exe", "C:\\Users\\Sam\\Downloads\\mimikatz.exe")))
assert hit and hit[0]["level"] == "high" and hit[0]["events"] == [0] and all(hit[0][k] for k in ("title", "why", "innocent", "next"))
names = [p["name"] for p in pack.prompts()]
pack.add_prompt("Mine", "What happened on Monday?")
assert [p["name"] for p in pack.prompts()] == ["Mine"] + names and len(names) == 5 and all(p["text"] for p in pack.prompts())
html_ = page.TEMPLATE.read_text(encoding="utf-8")
assert html_.count("__DATA__") == html_.count("__TITLE__") == 1 and not re.search(r"""(src|href)=["']https?:""", html_), "the page must work offline"
print("all good on", os.name, sys.version.split()[0])
