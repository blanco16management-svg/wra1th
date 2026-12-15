"""JSON in and out: history from browsers, extensions and Google Takeout, lists from other tools, broken and hostile files, and WRA1TH's own JSON there and back.
Everything in here is made up. Run: /usr/bin/python3 tests/json_files.py"""
import json
import os
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "wra1th"))
os.environ["WRA1TH_HOME"] = tempfile.mkdtemp(prefix="wra1th-test-")
os.environ["WRA1TH_QUIET"] = "1"
os.environ["HOME"] = os.environ["USERPROFILE"] = tempfile.mkdtemp(prefix="wra1th-home-")  # Downloads is in here
from readers import browsers, case as C, jsonfiles as J, pack, page, scanfile as S  # noqa: E402
from readers.common import EPOCH_1601, EPOCH_2001, Problem, from_iso, local_naive, stamp  # noqa: E402

TMP = tempfile.TemporaryDirectory(prefix="wra1th-json-")
HERE = Path(TMP.name).resolve()
T = 1_700_000_000 * 10 ** 6  # 2023-11-14 22:13:20 UTC
IDS = {t.id for t in C.TOOLS} | {"scan"}
made = [0]


def put(data, name="", how="utf-8"):
    """A file with this in it, in a folder of its own."""
    made[0] += 1
    f = HERE / str(made[0]) / (name or "list.json")
    f.parent.mkdir()
    f.write_bytes(data if isinstance(data, bytes) else (data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=1)).encode(how))
    return f


def use(tool, data, name="", how="utf-8"):
    """What a tool makes of it, after checking that this is the tool that's offered, also on the full timeline."""
    case = C.Case([put(data, name, how)])
    other = {"json": "browsers", "browsers": "json"}[tool]
    assert tool in case.found and other not in case.found, case.found
    r, scan = case.run(tool), case.scan()
    assert len(scan.events) == len(r.events) and not scan.warnings[len(r.warnings):], scan.warnings
    assert Counter(e["t"] for e in scan.events) == Counter(e["t"] for e in r.events)
    pack.of(scan)
    return r


kind = lambda r, e: r.kinds[e["k"]]["key"]
kinds = lambda r: [kind(r, e) for e in r.events]
fields = lambda e: dict(e["fields"])
facts = lambda r: " | ".join(f"{a}: {b}" for a, b in r.facts)


def refused(f, *words):
    try:
        f()
    except Problem as e:
        assert all(w in str(e) for w in words), str(e)
        return str(e)
    raise SystemExit(f"accepted, but should have said {words}")


# ═══════════════════════════════════════ browser history ═══════════════════════════════════════

mine = [{"browser": "chrome", "profile": "Default", "url": f"https://example.org/{i}", "title": f"Sida å ä ö {i}", "visit_count": i, "last_visit": x} for i, x in enumerate(
    ("2023-11-14T22:13:20.123456Z", "2023-11-14T22:13:20.5Z", "2023-11-14T22:13:20Z", "0001-01-01T00:00:00Z", None))]
mine += [{"browser": "Firefox", "profile": "work", "url": "https://www.google.com/search?q=two+words", "title": "two words - Search", "visit_count": 3, "last_visit": "2023-11-15T01:00:00+01:00"},
         {"browser": "Firefox", "profile": "work", "url": "file:///C:/Users/Sam/a.pdf", "title": "", "visit_count": 1, "last_visit": "2023-11-15T00:00:00Z"}, {"browser": "Firefox", "profile": "work", "url": "http://example.net/", "title": "Old", "visit_count": 1, "last_visit": "2023-11-15T00:00:00Z"}]
for how in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-32"):  # utf-16 is what PowerShell's > and Out-File make
    r = use("browsers", mine, "history.json", how)
    assert [e["t"] for e in r.events[:5]] == [T + 123456, T + 500000, T, None, None], how
    assert [r.sources[e["src"]] for e in r.events] == ["Chrome, Default"] * 5 + ["Firefox, work"] * 3 and r.events[1]["title"] == "Sida å ä ö 1"
    assert kinds(r) == ["link"] * 5 + ["search", "link", "link"] and r.events[5]["title"] == "“two words”" and r.events[5]["t"] == from_iso("2023-11-15T00:00:00Z")
    assert fields(r.events[2])["This address"] == "2 visits in all" and r.events[6]["title"] == "C:/Users/Sam/a.pdf"
    assert [n["title"] for n in r.notes] == ["Unencrypted pages", "Files opened in the browser"] and "“last_visit”, text with its time zone" in facts(r) and "One row per address" in facts(r)
assert use("browsers", "\n".join(json.dumps(x) for x in mine), "history.jsonl").events[0]["t"] == T + 123456

chrome = [{"id": "7", "url": "https://example.org/a", "title": "A", "lastVisitTime": T / 1000 + .25, "visitCount": 4, "typedCount": 1}, {"id": "8", "url": "https://duckduckgo.com/?q=cats", "title": "cats", "lastVisitTime": T / 1000, "visitCount": 1, "typedCount": 0}]
for shape in (chrome, {"history": chrome}, {"data": chrome, "version": 1}, {"Browser History": chrome}, {"made by": {"name": "x"}, "result": {"history": chrome}}):
    r = use("browsers", shape)
    assert [(kind(r, e), e["t"]) for e in r.events] == [("link", T + 250), ("search", T)] and fields(r.events[0])["This address"] == "4 visits in all, typed 1 time", r.events
visits = [{"URL": "https://example.org/", "Title": "A", "Visit Time": T // 1000, "Transition": x, "visitId": i + 1, "referringVisitId": i} for i, x in enumerate(("typed", "link", "auto_bookmark", "form_submit", "reload", "AUTO_SUBFRAME", 805306368, 1))]
r = use("browsers", visits)
assert kinds(r) == ["typed", "link", "bookmark", "form", "reload", "frame", "link", "typed"] and r.events[1]["parent"] == r.events[0]["key"] and r.events[0]["parent"] is None
for day, clock in (("2023-11-14", "22:13:20"), ("14/11/2023", "22:13:20"), ("11/14/2023", "10:13:20 PM"), ("14.11.2023", "22:13:20"), ("Nov 14, 2023", "10:13:20\u202fPM"), ("14 November 2023", "22:13:20")):
    for row in ({"date": day, "time": clock}, {"visitTime": f"{day} {clock}"}):
        r = use("browsers", [{"order": 1, "id": 3, "title": "A", "url": "https://example.org/", "visitCount": 1, **row}] * 3)
        assert {e["t"] for e in r.events} == {local_naive(2023, 11, 14, 22, 13, 20)}, (row, facts(r))
r = use("browsers", [{"url": "https://example.org/", "title": "A", "visitTime": x} for x in ("03/04/2023 10:00", "05/04/2023 10:00")])
assert r.events[0]["t"] == local_naive(2023, 4, 3, 10) and "which number is the month" in r.warnings[0]
for unit, n in (("s", 10 ** -6), ("ms", 10 ** -3), ("µs", 1), ("ns", 1000)):
    assert use("browsers", [{"url": "https://example.org/", "title": "A", "visit_time": int(T * n)}] * 2).events[0]["t"] == T, unit
assert use("browsers", [{"url": "https://example.org/", "title": "A", "visit_time": str(T + EPOCH_1601), "visit_count": "2"}]).events[0]["t"] == T
assert use("browsers", [{"url": "https://example.org/", "title": "A", "visit_time": (T - EPOCH_2001) / 10 ** 6}]).events[0]["t"] == T  # Safari

r = use("browsers", [{"id": 1, "url": "https://example.org/", "title": "A", "visitDate": T, "visitType": 2}, {"id": 2, "url": "https://example.org/b", "title": "B", "visitDate": T + 5, "visitType": 1}])  # Firefox
assert kinds(r) == ["typed", "link"] and r.events[1]["t"] == T + 5
r = use("browsers", {"moz_places": [{"id": 1, "url": "https://example.org/", "title": None, "rev_host": "gro.elpmaxe.", "visit_count": 2, "hidden": 0, "typed": 1, "last_visit_date": T, "guid": "x"}, {"id": 2, "url": "https://example.org/b", "title": "B", "visit_count": 0, "last_visit_date": None}], "moz_hosts": [{"id": 1, "host": "example.org"}]})
assert [e["t"] for e in r.events] == [T, None] and r.events[0]["title"] == "example.org" and "moz_hosts (1)" in facts(r)
view = {"URL": "https://example.org/", "Title": "A", "Visited On": "2023-11-14 22:13:20", "Visit Count": "12", "Visited From": "https://example.com/", "Visit Type": "Typed URL", "Web Browser": "Chrome", "User Profile": "sam", "Browser Profile": "Default", "URL Length": "20", "History File": "C:\\Users\\sam\\History"}
for how in ("utf-8-sig", "utf-16"):
    r = use("browsers", [view, {**view, "URL": "https://www.bing.com/search?q=a", "Visit Type": "Link"}], how=how)
    assert kinds(r) == ["typed", "search"] and r.sources == ["Chrome, Default (sam)"] and r.events[0]["t"] == local_naive(2023, 11, 14, 22, 13, 20) and fields(r.events[0])["Came from"] == "https://example.com/" and fields(r.events[0])["This address"] == "12 visits in all"
r = use("browsers", {"history": chrome, "downloads": [{"id": 1, "url": "https://example.org/x.exe", "filename": "C:\\Users\\Sam\\Downloads\\x.exe", "startTime": "2023-11-14T22:13:20.000Z", "totalBytes": 2000}], "bookmarks": [{"name": "A", "color": "red"}]})
assert kinds(r) == ["link", "search", "download"] and r.events[2]["title"] == "x.exe" and r.events[2]["sub"] == "from example.org" and "bookmarks (1)" in facts(r)

# ── Google Takeout ──
takeout = {"Typed Url": [{"url": "https://example.org/", "title": "A", "visits": [T + EPOCH_1601], "visit_transitions": [1], "typed_count": 1, "hidden": False}], "Session": [{"session_tag": "x", "tab": {"navigation": [{"virtual_url": "https://example.org/", "title": "A", "timestamp_msec": T // 1000}]}}],
           "Browser History": [{"favicon_url": "", "page_transition": x, "title": "A", "url": u, "client_id": "abc", "time_usec": T + i, "ptoken": {}} for i, (x, u) in enumerate((("LINK", "https://example.org/"), ("TYPED", "https://example.org/b"), ("GENERATED", "https://www.google.com/search?q=dogs"), ("RELOAD", "https://example.org/")))]}
r = use("browsers", takeout, "History.json")
assert kinds(r) == ["link", "typed", "search", "reload"] and [e["t"] - T for e in r.events] == [0, 1, 2, 3] and "Takeout" in facts(r)
refused(lambda: C.Case([put({"Typed Url": takeout["Typed Url"], "Session": [], "Browser History": []})]).run("browsers"), "no visits")
doing = [{"header": "Sök", "title": "Du sökte efter hästar", "titleUrl": "https://www.google.com/search?q=h%C3%A4star", "time": "2023-11-14T22:13:20.123Z", "products": ["Sök"], "activityControls": ["Webb- och appaktivitet"]},
         {"header": "YouTube", "title": "Såg Katter", "titleUrl": "https://www.youtube.com/watch?v=abc", "subtitles": [{"name": "Kattkanalen", "url": "https://www.youtube.com/channel/x"}], "time": "2023-11-14T22:13:21Z", "products": ["YouTube"]},
         {"header": "YouTube", "title": "Sökte efter hundar", "titleUrl": "https://www.youtube.com/results?search_query=hundar", "time": "2023-11-14T22:13:22.5Z", "products": ["YouTube"]},
         {"header": "Chrome", "title": "Besökte Exempel", "titleUrl": "https://www.google.com/url?q=https://example.org/page&usg=x", "time": "2023-11-14T22:13:23Z", "products": ["Chrome"]},
         {"header": "Assistent", "title": "Använde Assistent", "time": "2023-11-14T22:13:24Z", "products": ["Assistent"], "details": [{"name": "Från Google Ads"}]},
         {"header": "Maps", "title": "Använde Maps", "titleUrl": "https://play.google.com/store/apps/details?id=maps", "time": "2023-11-14T22:13:25Z", "products": ["Maps"]}]
r = use("browsers", doing, "Min aktivitet.json")
assert kinds(r) == ["search", "link", "search", "link", "activity", "activity"] and r.events[0]["title"] == "“hästar”" and r.events[2]["title"] == "“hundar”" and r.events[0]["t"] == T + 123000
assert fields(r.events[1])["Channel or place"] == "Kattkanalen" and r.events[3]["url"] == "https://example.org/page" and r.events[3]["group"] == "example.org" and fields(r.events[4])["Google service"] == "Assistent"
box = put(doing[1:3], "watch-history.json").parent
for sub, data in (("Chrome/History.json", takeout), ("My Activity/Search/MyActivity.json", doing[:1]), ("node_modules/x/history.json", mine), ("app/package.json", {"name": "x", "contributors": [{"name": "Sam", "url": "https://example.org/"}]})):
    (box / sub).parent.mkdir(parents=True)
    (box / sub).write_text(json.dumps(data), encoding="utf-8")
case = C.Case([box])
assert case.found["browsers"] == "3 history files" and "json" not in case.found, case.found
r = case.run("browsers")
assert len(r.events) == 7 and "JSON, Search/MyActivity.json" in facts(r) and len(case.scan().events) == 7

# ═══════════════════════════════════════ other lists ═══════════════════════════════════════

net = "/Date(1700000000000)/"
for text in (lambda x: json.dumps(x).replace("/", "\\/"), json.dumps):  # PowerShell 5 writes \/Date(…)\/
    r = use("json", text([{"Id": 4625, "Version": 0, "ProviderName": "Microsoft-Windows-Security-Auditing", "LogName": "Security", "TimeCreated": net, "LevelDisplayName": "Information", "Message": "An account failed to log on.\r\n\r\nSubject:\r\n\tAccount Name:\t\tSam", "Properties": [{"Value": "S-1-5-18"}, {"Value": 5}], "Bookmark": {}},
                           {"Id": 4624, "ProviderName": "Microsoft-Windows-Security-Auditing", "LogName": "Security", "TimeCreated": net, "Message": "An account was successfully logged on.\r\nLogon Type:\t\t2"}, {"Id": 4624, "ProviderName": "Microsoft-Windows-Security-Auditing", "LogName": "Security", "TimeCreated": net, "Message": "An account was successfully logged on.\r\nLogon Type:\t\t5"},
                           {"Id": 6006, "ProviderName": "EventLog", "LogName": "System", "TimeCreated": net, "Message": None}, {"Id": 9, "ProviderName": "Some Program", "LogName": "Application", "TimeCreated": {"value": net, "DisplayHint": 2, "DateTime": "Tuesday"}, "Message": "Hello"}]), "events.json", "utf-16")
    assert kinds(r) == ["fail", "login", "event", "power", "event"] and {e["t"] for e in r.events} == {T} and "Windows events from PowerShell" in facts(r), (kinds(r), facts(r))
    assert r.events[0]["title"] == "An account failed to log on." and "Account Name" in r.events[0]["body"] and r.events[0]["side"] == "event 4625" and fields(r.events[0])["Properties"] == "S-1-5-18, 5" and r.events[3]["title"] == "Event 6006"
r = use("json", {"Id": 1, "ProviderName": "X", "LogName": "System", "TimeCreated": net, "Message": "Only one"})  # one event isn't a list
assert len(r.events) == 1 and r.events[0]["t"] == T
evtx = [{"PayloadData1": "Target: PC\\sam", "PayloadData2": "LogonType 10", "MapDescription": "Successful logon", "Computer": "PC", "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing", "EventId": 4624, "EventRecordId": "5", "Level": "LogAlways", "TimeCreated": "2023-11-14T22:13:20.1234567+00:00", "SourceFile": "Security.evtx", "RecordNumber": 5}] * 2
r = use("json", "\r\n".join(map(json.dumps, evtx)), "evtx.json", "utf-8-sig")
assert kinds(r) == ["login", "login"] and r.events[0]["t"] == T + 123456 and r.events[0]["title"] == "Successful logon" and "EvtxECmd" in facts(r)
hay = [{"Timestamp": "2023-11-14 23:13:20.000 +01:00", "RuleTitle": "Suspicious Service", "Level": x, "Computer": "PC", "Channel": "Sys", "EventID": 7045, "RecordID": 3, "Details": {"Svc": "evil", "Path": "C:\\x.exe"}} for x in ("high", "info")]
r = use("json", "\n".join(json.dumps(x, indent=4) for x in hay))  # Hayabusa puts whole objects after each other
assert kinds(r) == ["alert", "event"] and r.events[0]["t"] == T and fields(r.events[0])["Details.Path"] == "C:\\x.exe" and r.notes[0]["events"] == r.events[:1]
r = use("json", [{"group": "Sigma", "kind": "individual", "name": "New user", "level": "medium", "timestamp": "2023-11-14T22:13:20+00:00", "document": {"kind": "evtx", "path": "Security.evtx", "data": {"Event": {"System": {"EventID": 4720, "Channel": "Security", "Computer": "PC"}, "EventData": {"TargetUserName": "bob"}}}}}])
assert kinds(r) == ["alert"] and r.events[0]["title"] == "New user" and r.events[0]["t"] == T and "bob" in dict(r.events[0]["fields"]).values()
r = use("json", json.dumps({"Event": {"#attributes": {"xmlns": "x"}, "System": {"Provider": {"#attributes": {"Name": "Eventlog"}}, "EventID": {"#attributes": {"Qualifiers": 1}, "#text": 7045}, "Channel": "System", "TimeCreated": {"#attributes": {"SystemTime": "2023-11-14T22:13:20.5Z"}}}}}) + "\n", "dump.jsonl")
assert kinds(r) == ["change"] and r.events[0]["t"] == T + 500000 and r.events[0]["title"] == "Event 7045"
many = {f"Extra{i}": i for i in range(1, 90)}  # Get-Process has a lot of fields, and the useful ones come last
r = use("json", [{"Name": "game", "Id": 5, **many, "StartTime": net, "ProcessName": "game", "Path": "C:\\Games\\game.exe", "Threads": [{"Id": 1}, {"Id": 2}]}, {"Name": "Idle", "Id": 0, "StartTime": None, "ProcessName": "Idle", "Path": None}])
assert kinds(r) == ["run", "run"] and [e["title"] for e in r.events] == ["game.exe", "Idle"] and [e["t"] for e in r.events] == [T, None] and r.events[0]["sub"] == "C:\\Games\\game.exe" and "Not shown" in fields(r.events[0])
r = use("json", json.dumps({"SourceFilename": "C:\\Windows\\Prefetch\\GAME.EXE-1.pf", "SourceModified": "2023-11-14 22:13:30", "ExecutableName": "GAME.EXE", "Hash": "1", "Size": "9", "Version": "Windows 10", "RunCount": "3", "LastRun": "2023-11-14 22:13:20", "PreviousRun0": "2023-11-13 22:13:20", "PreviousRun1": "", "FilesLoaded": "x, " * 60000}) + "\n", "pecmd.json", "utf-8-sig")
assert kinds(r) == ["run", "run"] and [e["t"] for e in r.events] == [T, T - 86400 * 10 ** 6] and r.events[0]["title"] == "GAME.EXE" and r.events[0]["side"] == "3 starts" and "is UTC" in facts(r), facts(r)
r = use("json", [{"SourceFile": "C:\\Users\\Sam\\Recent\\plan.lnk", "SourceCreated": "2023-11-01 00:00:00", "SourceModified": "2023-11-14 22:13:20", "TargetCreated": "2020-01-01 00:00:00", "LocalPath": "E:\\plan.docx", "DriveType": "Removable"}])
assert kinds(r) == ["file"] and r.events[0]["title"] == "plan.docx" and r.events[0]["t"] == T and r.events[0]["group"] == "Removable"
r = use("json", [{"SourceFile": "x.automaticDestinations-ms", "AppId": "5f7", "AppIdDescription": "Notepad", "EntryNumber": 1, "LastModified": "2023-11-14 22:13:20", "Path": "C:\\a\\notes.txt", "TargetCreated": "", "LocalPath": "C:\\a\\notes.txt"}])
assert kinds(r) == ["file"] and r.events[0]["title"] == "notes.txt" and "JLECmd" in facts(r) and r.events[0]["t"] == T
r = use("json", [{"ApplicationName": "Unassociated", "FileKeyLastWriteTimestamp": "2023-11-14 22:13:20", "SHA1": "ab", "FullPath": "c:\\x\\tool.exe", "Name": "tool.exe", "LinkDate": "2019-01-01 00:00:00"}])
assert kinds(r) == ["seen"] and r.events[0]["t"] == T and r.events[0]["sub"] == "c:\\x\\tool.exe"
r = use("json", [{"url": "https://example.org/setup.exe", "filename": "C:\\Users\\Sam\\Downloads\\setup.exe", "startTime": "2023-11-14T22:13:20.000Z", "endTime": "2023-11-14T22:14:20.000Z", "totalBytes": 5000000, "state": "complete", "danger": "safe"}])
assert kinds(r) == ["download"] and r.events[0]["title"] == "setup.exe" and r.events[0]["side"] == "5.0 MB" and fields(r.events[0])["Saved as"].startswith("C:\\")
r = C.Case([put([{"url": "https://example.org/game.exe", "filename": "C:\\game.exe", "startTime": "2023-11-14T22:00:00Z"}]), put([{"ProcessName": "game", "Path": "C:\\game.exe", "StartTime": net}])]).scan()
assert r.notes[0]["title"] == "Downloaded, then started" and len(r.notes[0]["events"]) == 2
har = {"log": {"version": "1.2", "pages": [{"startedDateTime": "2023-11-14T22:13:20.000Z", "id": "page_1", "title": "https://example.org/", "pageTimings": {"onLoad": 12.5}}], "entries": [{"startedDateTime": "2023-11-14T22:13:21.000Z", "time": 5.2, "request": {"method": "GET", "url": "https://example.org/a.js", "headers": [{"name": "Host", "value": "example.org"}]}}] * 3}}
assert Counter(kinds(use("json", har))) == {"link": 1, "record": 3}

# ── lists nobody has told it about ──
rows = [{"id": 1700000000 + i, "size": 1699999999 + i, "offset": 1700000000000 + i, "name": f"thing {i}", "duration_ms": 1700000000000, "createdAt": (T // 10 ** 6 + i) * 1000, "updated_at": "2024-01-01T00:00:00Z" if i else None, "who": {"first": "Sam", "deep": {"er": [1, 2, 3]}}, "on": True, "link": f"https://example.org/{i}"} for i in range(9)]
for shape in (rows, {"ok": True, "page": {"rows": rows, "other": [{"a": 1}] * 20}}):
    r = use("json", shape)
    assert [e["t"] for e in r.events] == [T + i * 10 ** 6 for i in range(9)] and "“createdAt”, milliseconds since 1970" in facts(r), facts(r)
    f = fields(r.events[1])
    assert r.events[1]["title"] == "thing 1" and r.events[1]["url"] == "https://example.org/1" and f["who.first"] == "Sam" and f["who.deep.er"] == "1, 2, 3" and f["on"] == "Yes" and f["size"] == "1700000000" and f["updated_at"] == "2024-01-01T00:00:00Z" and set(kinds(r)) == {"record"}
assert len(use("json", "\n".join(json.dumps(x) for x in rows) + "\n{broken\n" + json.dumps(rows[0]), "log.ndjson").events) == 10
for label, value in (("time", "2023-11-14T22:13:20Z"), ("ts", T / 10 ** 6), ("Timestamp", str(T // 1000)), ("event_time", T), ("logged_at", T * 1000), ("When", T + EPOCH_1601), ("LastWriteTime", (T + EPOCH_1601) * 10), ("tidpunkt", "2023-11-14 23:13:20+01:00"),
                     ("date", {"$date": "2023-11-14T22:13:20Z"}), ("date", {"$date": {"$numberLong": str(T // 1000)}}), ("Time", "Tue, 14 Nov 2023 22:13:20 GMT"), ("Time", "Tue Nov 14 2023 23:13:20 GMT+0100 (CET)"), ("made", "2023-11-14T22:13:20Z"), ("time", "20231114T221320Z")):
    r = use("json", [{"what": f"a{i}", label: value} for i in range(3)])
    assert [e["t"] for e in r.events] == [T] * 3, (label, value, facts(r))
for label, value in (("id", 1700000000), ("size", 1700000000), ("userId", T // 1000), ("code", 1700000000), ("Version", "10.0.2023"), ("phone", "0701234567"), ("timeout", 1700000000), ("duration", T // 1000), ("time", 12), ("Account", 1700000000)):
    r = use("json", [{"what": f"a{i}", label: value} for i in range(3)])
    assert [e["t"] for e in r.events] == [None] * 3 and "none with a time" in facts(r), (label, facts(r))
r = use("json", {"chats": [{"name": f"chat {i}", "created": "2023-11-01T00:00:00Z", "messages": [{"time": "2023-11-14T22:13:20Z", "text": f"hi {i} {j}"} for j in range(5)]} for i in range(3)]})
assert len(r.events) == 18 and sum(e["t"] == T for e in r.events) == 15 and r.sources == ["“chats[].messages”", "“chats”"], r.sources

# ── ordinary files aren't evidence ──
package = {"name": "x", "version": "1.0.0", "scripts": {"build": "tsc"}, "dependencies": {"a": "^1.0.0"}, "time": {"modified": "soon"}}
config = '{\n  // a comment\n  "compilerOptions": {"target": "es2020", "lib": ["dom"]},\n}\n'
for data, name in ((package, "package.json"), ({"compilerOptions": {"strict": True}}, "tsconfig.json"), ([], "empty.json"), ({}, "empty.json"), ([1, 2, 3], "n.json"), ('"text"', "s.json"), ("[hello] a log", "app.log"), ("just text", "x.json")):
    f = put(data, name)
    case = C.Case([f])
    assert "browsers" not in case.found and "json" not in case.found and not browsers.find(f) and J.what(f) == "", (name, case.found)
f = put(config, "tsconfig.json")
assert "browsers" not in C.Case([f]).found and J.what(f) == "" and "line 2" in refused(lambda: C.Case([f]).scan(), "proper JSON")
f = put([{"name": "Sam", "url": "https://example.org/"}], "people.json")
assert not browsers.find(f) and J.what(f) == "" and J.what(f, asked=True) == "other"
assert not browsers.find(put([{"title": "News", "url": "https://example.org/", "date": "2023-11-14", "summary": "x"}]))  # a list of articles

# ═══════════════════════════════════════ broken and hostile ═══════════════════════════════════════

text = json.dumps(mine, indent=1)
refused(lambda: C.Case([put(text[:-40])]).run("browsers"), "stops in the middle", "line")
refused(lambda: C.Case([put(text.replace('"visit_count": 3,', '"visit_count": 3 3,'))]).run("browsers"), "Something is wrong on line 31")
for deep in ("[" * 200000, "[" * 200000 + "]" * 200000, '{"a":' * 100000 + "1" + "}" * 100000, '[{"time": "2023-11-14T22:13:20Z", "a": ' + "[" * 100000 + "]" * 100000 + "}]"):
    for name in ("deep.json", "deep.jsonl"):
        try:
            C.Case([put(deep, name)]).run("json")  # newer Pythons can read some of these
        except Problem:
            pass
for bad in (b"{", b"[{", b'{"a":', b"\xff\xfe", b"\xff\xfe[", b"\x00\x00", b"[{]", b'[{"url": "https://example.org/", "visit_time": 1'):
    f = put(bad)
    case = C.Case([f])
    for tool in {"json", "browsers"} & set(case.found):
        refused(lambda: case.run(tool))
deep = '[{"time": "2023-11-14T22:13:20Z", "x": ' + '{"a":' * 300 + "1" + "}" * 300 + "}]"
assert len(use("json", deep).events) == 1
wild = '[{"time": NaN, "url": -Infinity, "name": 1e999}, {"time": "2023-11-14T22:13:20Z", "name": "a", "name": "b", "n": %s, "u": "\\ud800 \\u202egpj.exe", "\\ud800": 1, "%s": 2, "": 3}, {"time": {"x": []}, "name": ["a"]}, {"time": true}, {}, 5, null, [1]]' % ("9" * 5000, "k" * 5000)
r = use("json", wild)
assert len(r.events) == 5 and r.events[1]["t"] == T and r.events[1]["title"] == "b" and all("\u202e" not in v and len(a) <= 102 for e in r.events for a, v in e["fields"]), [e["fields"] for e in r.events]
page.build(r)
strange = [{"url": x, "title": y, "visit_time": z, "visit_count": v} for x, y, z, v in (("https://example.org/", 5, T, "many"), ("http://[broken", None, -5, -1), ("https://example.org/b", {"a": 1}, 10 ** 30, 10 ** 60), (7, "x", "soon", 1.5), ("https://example.org/c", "c", [1], None), ("https://www.google.com/url?q=", "", "", True), ("javascript:alert(1)", "j", None, float("inf")))]
r = use("browsers", strange)
assert [e["t"] for e in r.events] == [T] + [None] * 6, ([e["t"] for e in r.events], facts(r))
assert len(use("json", [{"time": "2023-11-14T22:13:20Z", **{f"key {i} {j}": j for j in range(20)}} for i in range(400)]).export()["labels"]) <= 3010
assert use("browsers", "å".encode("cp1252").join(json.dumps([{"url": "https://example.org/", "title": "A?", "visit_time": T}]).encode().split(b"?"))).events[0]["title"] == "Aå"
f = put(mine)
J.LIMIT, was = 100, J.LIMIT
refused(lambda: C.Case([f]).run("browsers"), "too big")
J.LIMIT = was
big = put(mine[:3] * 20000)
began = time.time()
assert J.what(big) == "history" and time.time() - began < 1  # judged by its start

# ═══════════════════════════════════════ a whole Windows drive ═══════════════════════════════════════

drive = HERE / "drive"
for sub in ("Windows/System32/config", "Users/Sam/Downloads", "Users/Sam/AppData/Local/App", "Users/Sam/Documents"):
    (drive / sub).mkdir(parents=True)
for sub, data in (("Users/Sam/Downloads/history.json", mine), ("Users/Sam/AppData/Local/App/history.json", mine), ("Users/Sam/Documents/list.json", rows)):
    (drive / sub).write_text(json.dumps(data), encoding="utf-8")
case = C.Case([drive])
assert case.found["browsers"] == "1 profile" and "json" not in case.found and "records" not in case.found and len(case.run("browsers").events) == len(mine), case.found

# ═══════════════════════════════════════ there and back ═══════════════════════════════════════

case = C.Case([put(doing + [{**doing[0], "time": None}]), put(hay), put(evtx), put(rows)])
r = case.scan()
r.note("A note", "With its events", r.events[2:4])
results, about = {"scan": r, **{t.id: p for t, p in r.parts}}, {"name": "Någons dator", "kind": "Folder", "note": "4 files", "made": 1_800_000_000}
d = S.to_json(results, about)
assert d["format"] == "wra1th-json" and d["version"] == 1 and d["made"] == "2027-01-15T08:00:00Z" and d["about"] == {"name": "Någons dator", "kind": "Folder", "note": "4 files"}
assert [x["tool"] for x in d["results"]] == ["scan", "browsers", "json"] and len(d["results"][0]["events"]) == len(r.events) == 20
first = next(e for e in d["results"][1]["events"] if e["title"] == "“hästar”")
assert first["time"] == "2023-11-14T22:13:20.123000Z" and (first["kind"], first["label"], first["url"], first["details"]["Google service"]) == ("search", "Searched", doing[0]["titleUrl"], "Sök") and "thumb" not in first and "body" not in first
assert any(e["time"] is None for e in d["results"][1]["events"])
out = S.save_json(HERE / "ut å.json", results, about)
raw = out.read_bytes()
assert raw[:1] == b"{" and "Någons dator".encode() in raw and b"\r" not in raw and json.loads(raw.decode("utf-8")) == d and not list(HERE.glob("*.tmp"))
assert os.name == "nt" or out.stat().st_mode & 0o777 == 0o600
assert S.is_json_result(out) and S.is_scan(out) and J.what(out) == "result" and not S.is_scan(big) and not S.is_json_result(HERE / "gone.json") and not S.is_scan(HERE)
about2, back = S.read(out, IDS)
assert about2 == about and set(back) == set(results)
assert S.to_json(back, about2) == d
for tool, x in results.items():
    a, b = x.export(), back[tool].export()
    named = lambda d, e: (e + [None] * 13)[0:1] + [d["kinds"][e[1]]] + [x or "" for x in (e + [None] * 13)[2:7]] + [sorted((d["labels"][v[i]], v[i + 1]) for i in range(0, len(v), 2)) for v in [(e + [None] * 13)[7] or []]]
    assert [named(a, e) for e in a["events"]] == [named(b, e) for e in b["events"]], tool
    assert [{k: n[k] for k in ("title", "text", "level", "events")} for n in a["notes"]] == b["notes"] and [list(f) for f in a["facts"]] == b["facts"] and a["kinds"] == b["kinds"] and a["evidence"] == b["evidence"]
assert pack.of(back["scan"])["findings"] == pack.of(r)["findings"] and "Någons dator" in page.build(back["scan"], about2)
assert pack.text(pack.of(back["scan"]), "all", about2) == pack.text(pack.of(r), "all", about2)
S.save(HERE / "x.wra1th", results, about)
assert S.to_json(S.read(HERE / "x.wra1th", IDS)[1], about) == d  # the same from a scan file
import scanning  # noqa: E402
assert len(scanning.read_scan(out)[2].events) == 20
twice = {"tool": "t", "title": "T", "unit": "u", "labels": ["A", "B"], "sources": [], "kinds": [{"key": "k", "label": "K", "icon": "file", "color": "", "dim": True}], "events": [[-5, 0, "x", "", "", "", "", [0, "1", 1, "2", 0, "3"], [], 0]], "notes": [], "facts": [["a", "1"], ["a", "2"]], "warnings": [], "evidence": []}
one = S.to_json({"browsers": S.Saved(twice)}, {})["results"][0]
assert one["events"][0] == {"time": "1969-12-31T23:59:59.999995Z", "kind": "k", "label": "K", "title": "x", "details": {"A": ["1", "3"], "B": "2"}, "parent": 0} and one["facts"] == [["a", "1"], ["a", "2"]] and one["kinds"][0]["dim"]
refused(lambda: S.save_json(HERE / "no such folder" / "x.json", results, about), "Couldn't save")

# ── a file somebody changed ──
moved = json.loads(json.dumps(d))
moved["results"] = moved["results"][1:2]
moved["results"][0]["events"].reverse()
f = put(moved)
assert [e[0] for e in S.read(f, IDS)[1]["browsers"].data["events"]][0] == T + 123000
evil = {"format": "wra1th-json", "version": 1, "made": "never", "about": {"name": "x\u202e\x07"}, "results": [{"tool": "browsers", "title": 5, "kinds": [{"key": "a", "icon": "<b>", "color": "red"}], "facts": {"a\x07": None}, "warnings": [1], "notes": [{"events": [0, 99, "x", True]}], "events": [
    {"time": "2023-11-14T22:13:20Z", "kind": "a", "title": "\u202egpj", "parent": 50, "details": {"x": [None, {"y": 1}]}}, {"time": 5, "kind": "never heard of", "url": ["x"], "parent": "0"}, {"time": "9999-99-99"}]}]}
about3, got = S.read(put(evil), IDS)
g = got["browsers"].data
assert about3 == {"name": "x", "kind": "", "note": "", "made": 0} and [e[0] for e in g["events"]] == [T, None, None] and g["events"][0][2] == "gpj" and g["events"][0][9] is None and g["kinds"][0] == {"key": "a", "label": "", "icon": "b", "color": "", "dim": False} and g["notes"][0]["events"] == [0]
page.build(got["browsers"])
for change in ({"results": 5}, {"results": []}, {"results": [5]}, {"results": [{"tool": "browsers"}]}, {"results": [{"tool": ["x"], "events": []}]}, {"results": [{"tool": "browsers", "events": [5]}]}, {"version": "x"}, {"about": 7}):
    refused(lambda: S.read(put({**evil, **change}), IDS), "isn't a WRA1TH scan")
refused(lambda: S.read(put({**evil, "version": 2}), IDS), "newer WRA1TH")
refused(lambda: S.read(put(raw.decode("utf-8")[:5000]), IDS), "stops in the middle")
assert S.is_scan(put(raw.decode("utf-8"), how="utf-16")) and stamp(T) == "2023-11-14T22:13:20Z"

# ═══════════════════════════════════════ in the menu ═══════════════════════════════════════

import tui  # noqa: E402

app, downloads = tui.App(), Path.home() / "Downloads"
assert Path(os.environ["HOME"]) in downloads.parents
app.push(SimpleNamespace(on_show=lambda: None))  # home


def wait():
    end = time.time() + 60
    while isinstance(app.stack[-1], scanning.Work):
        app.stack[-1].tick()
        assert time.time() < end and not getattr(app.stack[-1], "error", None), app.stack[-1].error
        time.sleep(.01)
    return app.stack[-1]


def choose(screen, key):
    assert "SAVE AS JSON" in "".join(screen.render(100, 40))
    next(it for it in screen.menu.items if it.get("key") == key)["go"]()
    return wait()


scanning.drop_in(app, str(out))
screen = wait()
assert isinstance(screen, scanning.Results) and len(screen.main.events) == 20
for n in ("", " 2"):
    choose(screen, "json")
    assert S.to_json(S.read(downloads / f"WRA1TH Någons dator{n}.json", IDS)[1], about) == d
app.push(scanning.ToolList(app, screen))
app.stack[-1].menu.items[0]["go"]()
choose(app.stack[-1], "json")
assert list(S.read(downloads / "WRA1TH Någons dator Browser history.json", IDS)[1]) == ["browsers"]
(downloads / "history.json").write_text(json.dumps(mine), encoding="utf-8")
scanning.drop_in(app, str(downloads / "history.json"))
assert isinstance(wait(), scanning.CaseScreen) and "browsers" in app.stack[-1].case.found
(downloads / "events.json").write_text(json.dumps(evtx), encoding="utf-8")
(downloads / "package.json").write_text(json.dumps(package), encoding="utf-8")
app.state.set("evidence", [])
scanning.system.drives = lambda: []
assert {r["name"]: r["what"] for r in scanning.candidates(app)} == {"history.json": "Browser history", "events.json": "Saved list", **{f"WRA1TH Någons dator{x}.json": "Saved scan" for x in ("", " 2", " Browser history")}}
assert sorted(f.name for f in scanning.scans() if downloads in f.parents) == [f"WRA1TH Någons dator{x}.json" for x in (" 2", " Browser history", "")]
print("JSON in and out on", os.name, sys.version.split()[0])
