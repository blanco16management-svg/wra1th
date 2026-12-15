"""Makes a small browser history, scans it, saves the scan, reads it back and compares. Also feeds it broken files."""
import json
import os
import sqlite3
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from readers import case as C, page, scanfile as S  # noqa: E402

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
    out = S.save(Path(d) / "x.forensic", {"scan": r, **{t.id: p for t, p in r.parts}}, {"name": "History", "kind": case.kind, "note": case.note})
    about, got = S.read(out, ids)
    a, z = json.loads(json.dumps(r.export())), got["scan"].data
    assert [e["title"] for e in r.events][:3] == [x[2] for x in z["events"]][:3] and len(z["events"]) == 50 and [n["events"] for n in a["notes"]] == [n["events"] for n in z["notes"]]
    assert "</script> " not in page.build(got["scan"]) and "Sida å ä ö" in page.build(got["scan"])
    for name, data in (("garbage", None), ("list", "[]"), ("kind", json.dumps({**a, "events": [[1, 999]]}))):
        bad = Path(d) / "bad.forensic"
        if data is None:
            bad.write_bytes(b"hello")
        else:
            with zipfile.ZipFile(bad, "w") as q:
                q.writestr("scan.json", json.dumps({"format": S.FORMAT, "version": 1, "results": ["scan"]}))
                q.writestr("results/scan.json", data)
        try:
            S.read(bad, ids)
            raise SystemExit(f"accepted {name}")
        except S.Problem:
            pass
print("all good on", os.name, sys.version.split()[0])
