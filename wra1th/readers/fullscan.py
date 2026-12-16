"""Full scan: runs every tool on the evidence, puts it all on one timeline and looks for connections between them."""
from __future__ import annotations

import re
import time
from collections import defaultdict

from .common import Problem, Result, count, win_name
from .gather import one_look

EXPLAIN = {
    "what": "Everything the tools found, on one timeline: web, programs, files, USB, logins, deletions, network and more.",
    "where": "Each entry says which tool it came from. Open that tool by itself for more detail and for files you can save.",
    "careful": "Clocks can disagree, and some traces only show the last time something happened. Connections between tools are matched on names, so check them before drawing conclusions.",
}
KINDS = [("web", "Web page", "link", "c"), ("search", "Searched", "search", "c"), ("download", "Downloaded", "download", "c"), ("program", "Program started", "app", "a"), ("file", "Opened a file", "file", "a"), ("usb", "USB device", "usb", "b"), ("login", "Signed in or out", "login", ""),
         ("alert", "Security event", "alert", "b"), ("change", "Account or system change", "gear", ""), ("power", "PC on or off", "power", ""), ("start", "Starts by itself", "reload", ""), ("typed", "Typed a command", "text", "a"), ("deleted", "Deleted", "trash", "b"), ("photo", "Picture taken", "photo", ""), ("net", "Network", "wifi", ""), ("record", "Record", "db", ""), ("other", "Background detail", "clock", "", True)]
WHERE = {
    "browsers": {"search": "search", "typed": "web", "download": "download", "link": "web", "form": "web", "bookmark": "web", "activity": "web"},
    "programs": {"run": "program", "counted": "program", "used": "program"},
    "opened": {"file": "file", "folder": "file", "typed": "file", "search": "search"},
    "usb": {"first": "usb", "last": "usb", "out": "usb"},
    "logins": {"login": "login", "logout": "login", "fail": "alert", "alert": "alert", "power": "power", "account": "change", "install": "change", "task": "change", "clock": "change", "script": "program", "device": "usb", "net": "net"},
    "overview": {"system": "change", "account": "login", "network": "net", "install": "change", "auto": "start"},
    "startup": {"service": "start", "task": "start", "folder": "start", "place": "start"},
    "antivirus": {"found": "alert", "skip": "alert", "off": "alert"},
    "typed": {"command": "typed"},
    "connections": {"out": "net"},
    "recycle": {"there": "deleted", "gone": "deleted", "folder": "deleted"},
    "deleted": {"journal": "deleted", "whole": "deleted", "partly": "deleted", "name": "deleted", "folder": "deleted"},
    "records": {"deleted": "deleted", "changed": "other", "unknown": "deleted"},
    "photos": {"place": "photo", "camera": "photo", "plain": "other"},
    "json": {"record": "record", "event": "record", "run": "program", "file": "file", "link": "web", "download": "download", "login": "login", "fail": "alert", "alert": "alert", "change": "change", "power": "power"},
    "memory": {"start": "program", "hidden": "alert", "end": "other", "net": "net", "typed": "program", "code": "alert"},
    "network": {"web": "web", "secure": "net", "login": "alert", "file": "download", "dns": "other", "talk": "net", "device": "other"},
}
MOST = 80000
SLOW = {"photos", "records", "deleted", "memory", "network"}  # left out of a quick scan
NOW = {"startup", "antivirus", "typed", "connections"}  # these say how things are, so they count without a time


def run(case, progress=None, days=None, watch=None, **more):
    with one_look():
        return look(case, progress, days, watch, more)


def look(case, progress, days, watch, more):
    from .case import TOOLS
    todo = [t for t in TOOLS if t.scan and t.id in case.found and not (days and t.id in SLOW)]
    since = (time.time() - days * 86400) * 10 ** 6 if days else None
    watch = watch or (lambda *_: None)
    if not todo:
        raise Problem("There's nothing in this evidence for a timeline. Try the single tools instead.")
    got = []
    res = Result("scan", "Full scan", unit="events", group="Details", explain=EXPLAIN, undated="No time recorded", undated_why="These traces exist, but nobody wrote down when.")
    furthest = [0.0]

    def tell(i, t, x, text):
        furthest[0] = max(furthest[0], (i + (x or 0)) / len(todo))  # never jumps back
        if progress:
            progress(furthest[0], f"{t.name}: {text or 'working…'}")

    for i, t in enumerate(todo):
        step = lambda x, text="", i=i, t=t: tell(i, t, x, text)
        step(0)
        watch(t, "working", None)
        try:
            r = case.run(t.id, step, **(more.get(t.id) or {}), **({"since": since} if since and t.id == "logins" else {}))
            if since:
                recent(r, since, t.id)
            got.append((t, r))
            watch(t, "done", r)
            continue
        except Problem as e:
            if t.id not in NOW:  # an empty startup folder isn't worth a warning
                res.warn(f"{t.name}: {e}")
            watch(t, "empty", str(e))
            continue
        except Exception as e:  # one broken file shouldn't stop the other tools
            res.warn(f"{t.name} stopped on something unexpected ({type(e).__name__}).")
            watch(t, "failed", type(e).__name__)
    if not got:
        raise Problem("None of the tools could read this evidence. " + " ".join(res.warnings[:2]))
    if progress:
        progress(0.98, "Looking for connections…")
    for k in KINDS:
        res.kind(*k)
    rows = []
    for t, r in got:
        for e in r.events:
            label, kind = r.kinds[e["k"]]["label"], WHERE[t.id].get(r.kinds[e["k"]]["key"], "other")
            rows.append((t, e, kind, label))
    left_out = 0
    if len(rows) > MOST:
        quiet = [x for x in rows if x[2] == "other"]
        rows, n = [x for x in rows if x[2] != "other"], len(rows)
        rows += quiet[:max(0, MOST - len(rows))]
        rows = rows[-MOST:]
        left_out = n - len(rows)
    twin = {}
    for t, e, kind, label in rows:
        new = res.add(None, kind, "", source=t.name)
        new.update({k: e[k] for k in ("t", "title", "sub", "side", "url", "raw", "body", "thumb")})
        new["group"] = e["group"]
        new["fields"] = [("Kind", label)] + e["fields"]
        new["key"] = (t.id, e["key"]) if e["key"] is not None else None
        new["parent"] = (t.id, e["parent"]) if e["parent"] is not None else None
        twin[id(e)] = new
    by = defaultdict(list)
    for t, r in got:
        by[t.id] = r.events
        for n in r.notes:
            events = [twin[id(e)] for e in n["events"] if id(e) in twin]
            if events:
                res.note(n["title"], n["text"], events, n["level"])
        for a, v in r.facts:
            if t.id in ("overview", "memory"):
                res.fact(a, v)
        for w in r.warnings:
            res.warn(f"{t.name}: {w}")
        for x in r.evidence:
            if all(x["path"] != y["path"] for y in res.evidence):
                res.evidence.append(x)
    links = connections({t.id: r for t, r in got})
    res.notes[:0] = [{"title": a, "text": b, "events": [twin[id(e)] for e in ev if id(e) in twin], "level": "look"} for a, b, ev in links]
    if days:
        res.fact("Period", f"The last {days} days")
    res.fact("Tools used", ", ".join(t.name for t, _ in got))
    if left_out:
        res.warn(f"The timeline is limited to {MOST:,} events. {left_out:,} of the least interesting ones were left out; the single tools show them.")
    res.parts = [(t, r) for t, r in got]
    return res


def recent(r, since, tool):
    """Keep what happened after `since`, for a quick scan."""
    r.events = [e for e in r.events if (e["t"] is not None and e["t"] >= since) or tool in NOW and (e["t"] is None or not r.kinds[e["k"]]["dim"])]
    keep = {id(e) for e in r.events}
    for n in r.notes:
        n["events"], had = [e for e in n["events"] if id(e) in keep], bool(n["events"])
        n["gone"] = had and not n["events"]
    r.notes = [n for n in r.notes if not n.pop("gone")]


def connections(got):
    """Things no single tool can see."""
    out = []
    ev = lambda tool, *kinds: [e for e in got[tool].events if not kinds or got[tool].kinds[e["k"]]["key"] in kinds] if tool in got else []
    plain = lambda name: re.sub(r"\s*\(\d+\)(?=\.\w+$)", "", win_name(name).lower())
    fetched = defaultdict(list)
    for e in ev("browsers", "download") + ev("json", "download") + ev("network", "file"):
        if re.search(r"\.(exe|msi|scr|bat|cmd|ps1|js|vbs|jar|hta|com)$", e["title"], re.I):
            fetched[plain(e["title"])].append(e)
    pairs = []
    for p in ev("programs", "run", "counted") + ev("json", "run") + ev("memory", "start", "hidden"):
        for d in fetched.get(plain(p["title"]), []):
            if p["t"] is None or d["t"] is None or p["t"] >= d["t"]:
                pairs += [d, p]
    if pairs:
        names = sorted({e["title"] for e in pairs})
        out.append(("Downloaded, then started", "Programs that came from the internet and were run afterwards: " + ", ".join(names[:6]) + ("…" if len(names) > 6 else "") + ".", unique(pairs)))
    gone = defaultdict(list)
    for e in ev("recycle") + ev("deleted", "journal", "whole", "partly", "name"):
        gone[plain(e["title"])].append(e)
    pairs = []
    for p in ev("programs", "run", "counted"):
        if plain(p["title"]).endswith(".exe"):
            for d in gone.get(plain(p["title"]), []):
                pairs += [p, d]
    if pairs:
        out.append(("Started, then deleted", "Programs that were run here and have been removed since. Normal for installers, and also how tracks get covered.", unique(pairs)))
    pairs = []
    sticks = defaultdict(list)
    for e in ev("usb"):
        label = dict(e["fields"]).get("Name of the drive")
        if label:
            sticks[label.lower()].append(e)
    used = set()
    for o in ev("opened"):
        f = dict(o["fields"])
        for e in sticks.get(str(f.get("Drive name", "")).lower(), []):
            pairs += [e, o]
            used.add(f["Drive name"])
    if pairs:
        out.append(("Files opened from a known USB stick", f"The name of the drive matches one that was plugged in: {', '.join(sorted(used))}.", unique(pairs)))
    wiped = [e for n in (got["logins"].notes if "logins" in got else []) if n["title"] == "Event logs were erased" for e in n["events"]]
    if wiped:
        near = [e for tool in ("programs", "logins", "usb", "browsers", "opened") for e in ev(tool) if e["t"] and any(w["t"] and 0 <= w["t"] - e["t"] <= 1800 * 10 ** 6 for w in wiped) and e not in wiped and not got[tool].kinds[e["k"]]["dim"]]
        if near:
            out.append(("Just before the logs were erased", f"{count(len(near), 'event')} in the half hour before somebody emptied a log.", unique(near + wiped)))
    return out


def unique(events):
    seen, out = set(), []
    for e in events:
        if id(e) not in seen:
            seen.add(id(e))
            out.append(e)
    return out
