"""A PC that doesn't exist, for the pictures in the README. Everything here is invented: the person, the files and the addresses.

demo.history(path)  a Chrome history file        demo.scan(path)  a whole scan, put together by the real scanner"""
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "wra1th"))
from readers import case as C, fullscan, scanfile  # noqa: E402
from readers.common import Result  # noqa: E402

HOME = "C:\\Users\\Mila\\"
TODAY = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)

# days ago, time, what, title, address
WEB = [
    (6, "18:04", "link", "Recipe: one-pot pasta", "https://recipes.example.org/one-pot-pasta"),
    (6, "20:31", "search", "how to make a game in python", "https://www.google.com/search?q=how+to+make+a+game+in+python"),
    (6, "20:33", "link", "Pygame tutorial for beginners - YouTube", "https://www.youtube.com/watch?v=demo0000001"),
    (5, "16:12", "typed", "Welcome to Python.org", "https://www.python.org/"),
    (5, "16:15", "link", "Download Python", "https://www.python.org/downloads/"),
    (5, "17:40", "link", "mila/space-game: my first game", "https://github.com/example/space-game"),
    (4, "19:02", "search", "best shaders for low end pc", "https://www.google.com/search?q=best+shaders+for+low+end+pc"),
    (4, "19:05", "link", "10 shader packs that run on anything - YouTube", "https://www.youtube.com/watch?v=demo0000002"),
    (3, "15:48", "link", "Timetable, autumn term", "https://school.example.org/timetable"),
    (3, "21:10", "search", "free shader pack download", "https://www.google.com/search?q=free+shader+pack+download"),
    (3, "21:12", "link", "Ultra Shaders - free download", "https://ultra-shaders.example/free"),
    (3, "21:13", "link", "Your download starts in 5 seconds", "https://ultra-shaders.example/free/get?id=4471"),
    (2, "17:20", "search", "pc slow after installing shaders", "https://www.google.com/search?q=pc+slow+after+installing+shaders"),
    (2, "17:22", "link", "Why is my PC suddenly slow? - Forum", "https://forum.example.org/t/pc-suddenly-slow/8812"),
    (1, "18:30", "link", "Train times to Malmö", "https://trains.example.org/malmo"),
    (1, "19:45", "search", "what is svchost32.exe", "https://www.google.com/search?q=what+is+svchost32.exe"),
    (0, "16:02", "link", "How to use a USB stick for backups", "https://help.example.org/usb-backup"),
    (0, "16:40", "link", "Pixel art palettes", "https://pixels.example.org/palettes"),
]
GOT = [(5, "16:16", "python-3.13.0-amd64.exe", "https://www.python.org/ftp/python-3.13.0-amd64.exe", 28_000_000), (3, "21:14", "UltraShaders-Setup.exe", "https://ultra-shaders.example/get/UltraShaders-Setup.exe", 4_400_000)]


def at(days, clock):
    h, m = map(int, clock.split(":"))
    return int((TODAY - timedelta(days=days) + timedelta(hours=h, minutes=m, seconds=(h * 7 + m * 13) % 60)).timestamp() * 1e6)


def history(path):
    """What Chrome would have written."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript("""create table meta(key,value); insert into meta values('version','70');
      create table urls(id integer primary key,url,title,visit_count,typed_count,last_visit_time,hidden);
      create table visits(id integer primary key,url,visit_time,from_visit,transition,segment_id,visit_duration);
      create table keyword_search_terms(keyword_id,url_id,term,normalized_term);
      create table downloads(id integer primary key,target_path,start_time,received_bytes,total_bytes,state,danger_type,opened,end_time,referrer,tab_url,mime_type);
      create table downloads_url_chains(id,chain_index,url);""")
    for i, (days, clock, kind, title, url) in enumerate(WEB, 1):
        when = at(days, clock) + 11_644_473_600 * 10 ** 6
        con.execute("insert into urls values(?,?,?,1,?,?,0)", (i, url, title + (" - Google Search" if kind == "search" else ""), kind == "typed", when))
        con.execute("insert into visits values(?,?,?,0,?,0,0)", (i, i, when, 0x30000000 | (1 if kind == "typed" else 0)))
        if kind == "search":
            con.execute("insert into keyword_search_terms values(2,?,?,?)", (i, title, title))
    for i, (days, clock, name, url, size) in enumerate(GOT, 1):
        when = at(days, clock) + 11_644_473_600 * 10 ** 6
        con.execute("insert into downloads values(?,?,?,?,?,1,0,1,?,?,?,'application/x-msdownload')", (i, HOME + "Downloads\\" + name, when, size, size, when + 4 * 10 ** 6, url, url))
        con.execute("insert into downloads_url_chains values(?,0,?)", (i, url))
    con.commit()
    con.close()


def result(tool, title, kinds):
    r = Result(tool, title)
    for k in kinds:
        r.kind(*k)
    return r


def found():
    """{tool: what it found}"""
    web = result("browsers", "Browser history", [("search", "Searched", "search", "a"), ("typed", "Typed address", "typed", "b"), ("download", "Downloaded", "download", "c"), ("link", "Opened page", "link")])
    for days, clock, kind, title, url in WEB:
        web.add(at(days, clock), kind, title, url.split("/")[2], "Chrome, Mila", url=url, fields=[("Browser", "Chrome"), ("Profile", "Mila")])
    for days, clock, name, url, _ in GOT:
        web.add(at(days, clock), "download", name, HOME + "Downloads", "Chrome, Mila", url=url, fields=[("Saved as", HOME + "Downloads\\" + name)])

    ran = result("programs", "Programs run", [("run", "Started", "app", "a"), ("counted", "Opened by a person", "user", "b")])
    for days, clock, name, folder, side in ((5, "16:18", "python-3.13.0-amd64.exe", HOME + "Downloads", "1 start"), (5, "16:25", "Code.exe", HOME + "AppData\\Local\\Programs\\Microsoft VS Code", "41 starts"), (4, "18:50", "Discord.exe", HOME + "AppData\\Local\\Discord", "63 starts"),
                                            (3, "21:15", "UltraShaders-Setup.exe", HOME + "Downloads", "1 start"), (3, "21:16", "svchost32.exe", HOME + "AppData\\Roaming\\UltraShaders", "9 starts"), (2, "17:30", "Taskmgr.exe", "C:\\Windows\\System32", "5 starts"),
                                            (0, "16:10", "explorer.exe", "C:\\Windows", "212 starts"), (0, "17:05", "Spotify.exe", HOME + "AppData\\Roaming\\Spotify", "88 starts")):
        ran.add(at(days, clock), "run", name, folder, folder, side, fields=[("Program", folder + "\\" + name)])

    usb = result("usb", "USB devices", [("first", "First plugged in", "usb", "a"), ("last", "Last plugged in", "usb", "c"), ("out", "Last removed", "logout", "b")])
    for days, clock, kind in ((28, "12:10", "first"), (0, "16:08", "last"), (0, "16:31", "out")):
        usb.add(at(days, clock), kind, "Kingston DataTraveler 3.0", "E: BACKUP", "Kingston DataTraveler 3.0", fields=[("Name of the drive", "BACKUP"), ("Drive letter", "E:")])

    files = result("opened", "Files opened", [("file", "Opened a file", "file", "a"), ("folder", "Opened a folder", "folder", "c")])
    for days, clock, name, folder, drive in ((4, "17:31", "main.py", HOME + "Documents\\space-game", ""), (3, "16:20", "Essay, history.docx", HOME + "Documents\\School", ""), (0, "16:12", "space-game.zip", "E:\\", "BACKUP"), (0, "16:14", "Photos 2026", "E:\\", "BACKUP")):
        files.add(at(days, clock), "file" if "." in name else "folder", name, folder, folder, fields=[("Path", folder + "\\" + name), ("Drive name", drive)])

    start = result("startup", "Starts by itself", [("service", "Service", "gear", "a"), ("task", "Scheduled task", "clock", "b"), ("folder", "In a Startup folder", "folder", "c")])
    bad = start.add(at(3, "21:16"), "task", "Ultra Update", HOME + "AppData\\Roaming\\UltraShaders\\svchost32.exe", "Scheduled tasks", fields=[("Starts", HOME + "AppData\\Roaming\\UltraShaders\\svchost32.exe"), ("When", "Every time Mila signs in")])
    start.add(at(31, "10:00"), "service", "Spooler", "C:\\Windows\\System32\\spoolsv.exe", "Services")
    start.note("Starts from an unusual place", "One thing starts by itself from a personal folder.", [bad])

    virus = result("antivirus", "Antivirus history", [("found", "Found a threat", "alert", "b")])
    virus.add(at(2, "17:34"), "found", "Trojan:Win32/Demo.A", HOME + "Downloads\\UltraShaders-Setup.exe", "Windows Defender", "Removed", fields=[("Threat", "Trojan:Win32/Demo.A"), ("File", HOME + "Downloads\\UltraShaders-Setup.exe"), ("What Defender did", "Removed")])

    logs = result("logins", "Logins and events", [("login", "Signed in", "user", "a"), ("power", "PC on or off", "power", ""), ("fail", "Failed login", "alert", "b")])
    for days in range(30, -1, -1):
        for hour in ("08", "15", "19")[:1 + (days * 5 + 2) % 3]:
            logs.add(at(days, hour + ":35"), "power", "The PC was started")
            logs.add(at(days, hour + ":36"), "login", "Mila", "At the keyboard", "Mila")

    binned = result("recycle", "Recycle Bin", [("there", "Deleted, still in the bin", "trash", "a")])
    binned.add(at(2, "17:41"), "there", "UltraShaders-Setup.exe", HOME + "Downloads", HOME + "Downloads", "4.2 MB")

    about = result("overview", "About this PC", [("system", "About the PC", "gear", "")])
    about.add(at(31, "10:00"), "system", "Windows was installed", "Windows 11 Home")
    for label, value in (("Computer name", "MILA-PC"), ("Windows", "Windows 11 Home, 25H2"), ("Time zone", "Europe/Stockholm"), ("Accounts", "Mila")):
        about.fact(label, value)
    return {r.tool: r for r in (web, ran, usb, files, start, virus, logs, binned, about)}


def scan(path):
    """The real scanner puts the pieces on one timeline, finds the connections and saves the file."""
    parts = found()
    for r in parts.values():
        r.events.sort(key=lambda e: e["t"] or 0)
    case = SimpleNamespace(found=parts, run=lambda tool, *_, **__: parts[tool])
    r = fullscan.run(case)
    r.events.sort(key=lambda e: e["t"] or 0)
    return scanfile.save(path, {"scan": r, **{t.id: x for t, x in r.parts}}, {"name": "MILA-PC", "kind": "This PC", "note": "", "made": int(time.time())})


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    history(out / "History")
    print(scan(out / "MILA-PC.wra1th"))
