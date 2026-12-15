"""Types commands like somebody in PowerShell would, and picks numbers in the menu. Made-up data only."""
import builtins
import contextlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "wra1th"
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
TMP = tempfile.TemporaryDirectory()
os.environ.update(WRA1TH_HOME=str(Path(TMP.name) / "home"), WRA1TH_QUIET="1")
import cli  # noqa: E402
import easy  # noqa: E402
import installed  # noqa: E402
from readers.common import Problem  # noqa: E402

box = Path(TMP.name).resolve() / "Askar i Mapp å"  # spaces and letters, like real people have
box.mkdir()
os.chdir(box)


def history(path):
    con = sqlite3.connect(path)
    con.executescript("""create table meta(key,value); insert into meta values('version','70');
      create table urls(id integer primary key,url,title,visit_count,typed_count,last_visit_time,hidden);
      create table visits(id integer primary key,url,visit_time,from_visit,transition,segment_id,visit_duration);""")
    now = int((time.time() + 11_644_473_600) * 10 ** 6)
    for i in range(1, 61):  # one a day, the newest today
        con.execute("insert into urls values(?,?,?,1,0,?,0)", (i, f"https://{'youtube.com/watch?v=' if i % 3 == 0 else 'example.org/'}{i}", f"Sida å ä ö {i}", now - (60 - i) * 86400 * 10 ** 6 - 10 ** 6))
        con.execute("insert into visits values(?,?,?,0,805306368,0,0)", (i, i, now - (60 - i) * 86400 * 10 ** 6 - 10 ** 6))
    con.commit()
    con.close()


history(box / "History")


def run(*argv, screen=True):
    """(exit code, what it said)"""
    out, was, cli.SCREEN = io.StringIO(), cli.SCREEN, screen
    cli.ready = lambda: None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = cli.main(list(argv))
    cli.SCREEN = was
    return code, cli.strip_ansi(out.getvalue())


# ── options, the way PowerShell people and others write them ──
words, o = cli.options(["a", "-Last", "5", "--days=3", "-Json", "-y", "--find", "two words"])
assert words == ["a"] and (o.last, o.days, o.json, o.yes, o.find) == (5, 3, True, True, "two words")
assert cli.options(["--quick"])[1].days == 7 and cli.options(["--out", "x.json"])[1].json
for wrong, hint in ((["--lst", "5"], "--last"), (["--last", "many"], "number"), (["--out"], "after it")):
    try:
        cli.options(wrong)
        raise SystemExit(f"accepted {wrong}")
    except Problem as e:
        assert hint in str(e), e

# ── browser history: the newest, a word, the last days ──
code, text = run("history", "History")
assert code == 0 and "60 events" in text and "Sida å ä ö 60" in text and "Sida å ä ö 5 " not in text and "older ones" in text, text
code, text = run("history", "History", "youtube", "--all")
assert code == 0 and "20 of 60" in text and "Sida å ä ö 3 " in text and "Sida å ä ö 4 " not in text, text
assert "7 of 60" in run("history", "History", "--days", "7")[1]
assert run("history", "History", "nothing like this")[0] == 1
assert "visit_time" in run("history", "History", "--last", "1", "--full")[1]
(box / "usb").write_text("a file with the name of a command")
assert run("usb")[1] != run("./usb")[1] and "usb" in run("./usb")[1], "the command wins"
(box / "usb").unlink()
assert "wra1th history" in run("./History")[1] and "wra1th records" in run("./History")[1]

# ── what's wrong is said in words, with the right command next to it ──
for argv, words in ((["histroy"], "history"), (["gone.json"], "isn't there"), (["history", "C:\\gone\\History"], "isn't there"), (["stop", "no-such-program-1"], "isn't running"), (["run", "x"], "no saved command"), (["ssh", "x"], "no server"),
                    (["help", "prots"], "ports"), (["lock"], "PowerShell"), (["disk", "History"], "folder")):
    was, sys.stdin = sys.stdin, io.StringIO("")
    code, text = run(*argv)
    sys.stdin = was
    assert code == 1 and words in text and "Traceback" not in text, (argv, text)

# ── every command has help, and every choice in the menu is a command ──
assert all(f" {n} " in run("help")[1] for _, n, *_ in cli.EVERY)
for _, name, *_ in cli.EVERY:
    assert f"wra1th {name}" in run("help", name)[1], name
for _, _, rows in easy.MENU:
    assert 1 < len(rows) < 10 and all(cmd in cli.names() for _, cmd, _ in rows)
assert len(easy.MENU) == 4

# ── your own things ──
assert run("commands", "add", "hello", "echo", "hi")[0] == 0 and "hello" in run("commands")[1] and run("commands", "add", "hello", "x")[0] == 1
assert run("servers", "add", "web", "me@example.com", "2222")[0] == 0 and "me@example.com port 2222" in run("servers")[1]
assert run("servers", "add", "bad", "-oProxyCommand=x")[0] == 1
assert run("commands", "remove", "hello", "--yes")[0] == 0 and "hello" not in run("commands")[1] and run("servers", "remove", "web", "--yes")[0] == 0

# ── lists as JSON, for the next command ──
code, text = run("ports", "--json", screen=False)
assert code == 0 and isinstance(json.loads(text), list)
assert json.loads(run("tools", "--json", screen=False)[1])[0]["word"] == "history"
assert run("tools", "--json")[0] == 0 and len(list(box.glob("WRA1TH tools *.json"))) == 1
assert run("tools", "--out", "mine.json")[0] == 0 and json.loads((box / "mine.json").read_text(encoding="utf-8"))
assert run("tools", "--out", "mine.json")[0] == 1, "nothing may be overwritten"
assert run("tools", "--out", "x.csv")[0] == 1 and run("tools", "--out", "x.wra1th")[0] == 1

# ── a scan, saved where you say ──
code, text = run("scan", "History", "--out", "my scan.wra1th")
assert code == 0 and (box / "my scan.wra1th").exists() and 'wra1th open "my scan.wra1th"' in text, text
assert run("scan", "History", "--out", "my scan.wra1th")[0] == 1, "nothing may be overwritten"
assert "20 of 60" in run("history", "my scan.wra1th", "youtube")[1] and run("open", "my scan.wra1th")[0] == 0

# ── JSON, in and out ──
(box / "export.json").write_text(json.dumps([{"url": "https://www.youtube.com/watch?v=1", "title": "Sökt video", "visit_count": 2, "last_visit": "2026-12-01T10:00:00Z", "browser": "Chrome"}, {"url": "https://example.org/", "title": "Other", "visit_count": 1, "last_visit": "2026-12-02T10:00:00Z", "browser": "Edge"}]), encoding="utf-16")  # what PowerShell 5 writes with >
(box / "events.json").write_text('[{"TimeCreated": "2026-12-01T10:00:00Z", "Message": "Log cleared"}, {"TimeCreated": "2026-12-02T10:00:00Z", "Message": "Signed in"}]', encoding="utf-8")
(box / "empty.json").write_text('{"nothing": "here"}', encoding="utf-8")
for argv in (("history", "export.json"), ("open", "export.json"), ("export.json",)):
    assert "Sökt video" in run(*argv)[1] and run(*argv)[0] == 0, argv
assert "Log cleared" in run("open", "events.json")[1] and "Log cleared" in run("json", "events.json")[1] and "Traceback" not in run("empty.json")[1]
assert run("history", "History", "youtube", "--out", "found.json")[0] == 0 and "20 events" in run("history", "found.json")[1] and run("open", "found.json")[0] == 0
code, text = run("history", "export.json", "--json", screen=False)
assert code == 0 and json.loads(text)["results"][0]["events"][0]["title"] == "Sökt video"


# ── the menu with numbers ──
def play(*answers):
    """Types these answers into the menu, gives everything it showed."""
    left, real, out = list(answers), builtins.input, io.StringIO()

    def give(question=""):
        out.write(question)
        if not left:
            raise EOFError
        out.write(left[0] + "\n")
        return left.pop(0)
    builtins.input, was, cli.SCREEN = give, cli.SCREEN, True
    try:
        with contextlib.redirect_stdout(out):
            code = easy.menu()
    finally:
        builtins.input, cli.SCREEN, cli.MANY, cli.HINTS = real, was, 30, True
    assert code == 0 and not left, (left, out.getvalue())
    return cli.strip_ansi(out.getvalue())


text = play("1", "1", '"History"', "1", "youtube", "0", "0", "0")
assert "What do you want to do?" in text and "60 events" in text and "20 of 60" in text and "Next time you can also type:  wra1th history" in text, text
text = play("7", "hello?", "w1 history History youtube", "2", "", "0")
assert "There's no 7" in text and "no command or file" in text and "20 of 60" in text
assert "Pick a number" not in play("0") and "isn't there" in play("3", "3", "gone.exe", "", "0", "0") and play("4", "5", "0", "0").count("YOU CAN ADD") == 1
text = play("1", "5", "export.json", "1", "other", "3", "0", "0", "0")
assert "Next time you can also type:  wra1th history export.json" in text and "1 of 2" in text and list(box.glob("WRA1TH history *.json")), text
play()  # the window closes in the middle
assert "w1 1 1" in run("1")[1] and "20 of 60" in run("1", "1", "History", "youtube", screen=False)[1] and "w1 3 3" in run("3", "3")[1]
assert run("9")[0] == run("1", "9")[0] == 1 and "isn't there" in run("3", "3", "gone.exe")[1]

# ── for real, with the output going to another program ──
r = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "main.py"), "history", "History", "youtube"], capture_output=True, stdin=subprocess.DEVNULL)
assert r.returncode == 0 and b"20 of 60" in r.stdout and b"\x1b" not in r.stdout and not r.stderr, (r.stdout, r.stderr)
r = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "main.py")], capture_output=True, stdin=subprocess.DEVNULL)
assert r.returncode == 0 and b"w1 1" in r.stdout and b"What do you want to do?" in r.stdout, r  # never a new window: the menu is printed where you are
assert installed.how() == "" and installed.update_command() is None
os.chdir(ROOT)
print("typing and the number menu work on", os.name, sys.version.split()[0])
