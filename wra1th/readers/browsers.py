"""Browser history: visits, searches and downloads from Chrome-type browsers, Firefox, Safari, and history somebody saved as JSON."""
from __future__ import annotations

import calendar
import json
import plistlib
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import jsonfiles
from .common import (Problem, Result, child, count, db_tables, mac_absolute, owner, rows, size, span, sqlite_copy,
                     tables, unix, user_folders, walk, webkit, win_name, windows_root)

EXPLAIN = {
    "what": "Every page the browser remembers, in the order it was opened, plus searches and downloads.",
    "where": "Chrome, Edge, Brave and Opera keep it in a file called History. Firefox uses places.sqlite, Safari uses History.db. "
             "All three are ordinary SQLite databases. History saved as JSON works too: from Google Takeout, a browser extension or BrowsingHistoryView.",
    "careful": "Chrome-type browsers forget visits after about 90 days. Private windows are never saved. “Open for” counts the "
               "time until the tab moved on, even if nobody was looking; “In view” is the time the page was actually in front. "
               "A JSON file is easy to change, and often holds only the last visit to each page.",
}

CHROMIUM = [
    (("Google", "Chrome", "User Data"), "Chrome"), (("Google", "Chrome Beta", "User Data"), "Chrome Beta"),
    (("Microsoft", "Edge", "User Data"), "Edge"), (("BraveSoftware", "Brave-Browser", "User Data"), "Brave"),
    (("Vivaldi", "User Data"), "Vivaldi"), (("Chromium", "User Data"), "Chromium"),
]
BY_PATH = [("google/chrome", "Chrome"), ("microsoft/edge", "Edge"), ("microsoft edge", "Edge"), ("bravesoftware", "Brave"),
           ("opera", "Opera"), ("vivaldi", "Vivaldi"), ("chromium", "Chromium"), ("firefox", "Firefox"), ("safari", "Safari")]


def detect(path, asked=False):
    if jsonfiles.what(path, asked) == "history":
        return "json"
    t = db_tables(path)
    if {"urls", "visits"} <= t:
        return "chromium"
    if {"moz_places", "moz_historyvisits"} <= t:
        return "firefox"
    if {"history_items", "history_visits"} <= t:
        return "safari"
    return None


def find(path):
    """[(kind, file, label)] for one file, a folder, or a Windows drive."""
    p = Path(path)
    if p.is_file():
        k = detect(p, asked=True)
        return [(k, p, label_for(p, k))] if k else []
    out, root = [], windows_root(p)
    if root:
        for user in user_folders(root):
            local, roam = child(user, "AppData", "Local"), child(user, "AppData", "Roaming")
            for parts, name in CHROMIUM:
                base = child(local, *parts) if local else None
                if base:
                    for prof in sorted(x for x in base.iterdir() if x.is_dir()):
                        f = prof / "History"
                        if f.is_file() and detect(f):
                            out.append(("chromium", f, f"{name}, {prof.name} ({user.name})"))
            for parts, name in ((("Opera Software", "Opera Stable"), "Opera"), (("Opera Software", "Opera GX Stable"), "Opera GX")):
                base = child(roam, *parts) if roam else None
                for f in ([base / "History", base / "Default" / "History"] if base else []):
                    if f.is_file() and detect(f):
                        out.append(("chromium", f, f"{name} ({user.name})"))
            base = child(roam, "Mozilla", "Firefox", "Profiles") if roam else None
            for prof in sorted(base.iterdir()) if base else []:
                f = prof / "places.sqlite"
                if f.is_file() and detect(f):
                    out.append(("firefox", f, f"Firefox, {prof.name.split('.', 1)[-1]} ({user.name})"))
            for name in ("Downloads", "Desktop", "Documents"):  # history somebody saved
                base = child(user, name)
                out += [("json", f, label_for(f, "json")) for f in (walk(base, limit=20000, depth=6) if base else ()) if jsonfiles.what(f) == "history"]
        return out
    for f in walk(p, depth=10):
        if f.suffix.lower() in ("", ".sqlite", ".db", *jsonfiles.ENDS) and (k := detect(f)):
            out.append((k, f, label_for(f, k)))
    return out


def label_for(path, kind):
    low = str(path).replace("\\", "/").lower()
    if kind == "json":
        return f"JSON, {path.parent.name}/{path.name}"
    name = next((n for frag, n in BY_PATH if frag in low), {"firefox": "Firefox", "safari": "Safari"}.get(kind, "Chrome-type browser"))
    who = owner(path) if "appdata" in low else ""
    return f"{name}, {path.name}" + (f" ({who})" if who else "")


# ═══════════════════════════════════════ shared ═══════════════════════════════════════

def host(url):
    try:
        s = urlsplit(url)
        h = (s.hostname or "").lower()
    except ValueError:
        return ""
    if s.scheme == "file":
        return "Files on the computer"
    if s.scheme.endswith("extension"):
        return "Browser extensions"
    return h[4:] if h.startswith("www.") else h


def pretty(url, limit=300):
    """example.com/path without the noise, for the second line of a row."""
    try:
        s = urlsplit(url)
    except ValueError:
        return url[:limit]
    if s.scheme == "file":
        return unquote(s.path).lstrip("/")[:limit]
    if s.scheme not in ("http", "https"):
        return url[:limit]
    h = (s.hostname or "") + (f":{s.port}" if _port(s) else "")
    return (unquote((h[4:] if h.startswith("www.") else h) + s.path.rstrip("/")) + ("?" + s.query if s.query else ""))[:limit]


def _port(s):
    try:
        return s.port
    except ValueError:
        return None


SEARCH_KEYS = {"google.": "q", "bing.com": "q", "duckduckgo.com": "q", "yahoo.": "p", "ecosia.org": "q", "yandex.": "text",
               "youtube.com": "search_query", "startpage.com": "query", "search.brave.com": "q", "qwant.com": "q",
               "baidu.com": "wd", "wikipedia.org": "search"}


def search_term(url):
    """What was typed into a search engine, read from the address (Firefox and Safari don't store it separately)."""
    h = host(url)
    for frag, key in SEARCH_KEYS.items():
        if frag in h:
            try:
                s = urlsplit(url)
                if "google." in h and s.path not in ("/search", "/webhp"):
                    return None
                return next((v.strip() for v in parse_qs(s.query).get(key, []) if v.strip()), None)
            except ValueError:
                return None
    return None


def is_local(h):
    return (not h or h in ("localhost", "127.0.0.1", "::1") or h.endswith((".local", ".localhost", ".lan", ".home"))
            or re.match(r"(10|127|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254)\.", h) is not None or "." not in h)


def kinds(res):
    res.kind("search", "Searched", "search", "a")
    res.kind("typed", "Typed address", "typed", "b")
    res.kind("download", "Downloaded", "download", "c")
    res.kind("link", "Opened page", "link")
    res.kind("form", "Sent a form", "form")
    res.kind("bookmark", "Opened bookmark", "bookmark")
    res.kind("back", "Went back", "back")
    res.kind("reload", "Reloaded", "reload", dim=True)
    res.kind("hop", "Passed through", "hop", dim=True)
    res.kind("frame", "Inside another page", "frame", dim=True)
    res.kind("leftover", "Address only", "file", dim=True)


def run(paths, progress=None):
    res = Result("browsers", "Browser history", unit="events", group="Sites", explain=EXPLAIN, undated="No visit time",
                 undated_why="The browser kept these addresses but not when they were opened.")
    kinds(res)
    found = [x for p in paths for x in find(p)]
    if not found:
        raise Problem("No browser history in there. I look for Chrome's, Edge's, Brave's or Opera's History, Firefox's "
                      "places.sqlite, Safari's History.db, and history saved as JSON, also by Google Takeout.")
    flags = {"kept": [], "login": [], "plain": [], "local": [], "stopped": [], "synced": []}
    for i, (kind, path, label) in enumerate(found):
        if progress:
            progress(i / len(found), f"Reading {label}…")
        src = label if len(found) > 1 else None
        before = len(res.events)
        try:
            if kind == "json":
                jsonfiles.history(res, path, src, i, flags, lambda x: progress((i + x) / len(found), f"Reading {label}…") if progress else None)
            else:
                with sqlite_copy(path) as con:
                    {"chromium": chromium, "firefox": firefox, "safari": safari}[kind](res, con, path, src, i, flags)
        except Problem as e:
            if len(found) == 1:
                raise
            res.warn(str(e))
            continue
        res.file(path, label=label)
        if len(found) > 1:
            res.fact(label, count(len(res.events) - before, "event"))
    notes(res, flags)
    return res


def notes(res, flags):
    if flags["kept"]:
        n = len(flags["kept"])
        res.note("Downloads kept after a warning", f"The browser warned that {'this file' if n == 1 else f'these {n} files'} could be "
                 "harmful, and it was kept anyway." if n == 1 else f"The browser warned that these {n} files could be harmful, and "
                 "they were kept anyway.", flags["kept"])
    if flags["stopped"]:
        res.note("Downloads that didn't finish", "Cancelled, interrupted or failed.", flags["stopped"])
    if flags["login"]:
        res.note("Pages with a password box", "The page had a password field. It doesn't tell whether anybody signed in.", flags["login"])
    if flags["plain"]:
        res.note("Unencrypted pages", "Opened over http, so others on the same network could have read the traffic.", flags["plain"])
    if flags["local"]:
        res.note("Files opened in the browser", "Documents from the computer itself, not from the web.", flags["local"])
    if flags["synced"]:
        res.note("Visits from another device", "Made on a phone or another computer and copied here by sync.", flags["synced"])


def gaps(res, ids, last_ever, by_id, what="visit"):
    """Numbers are handed out in order and never reused, so a missing one means a record was removed."""
    if not ids:
        return
    ids = sorted(ids)
    missing, around = 0, []
    for a, b in zip(ids, ids[1:]):
        if b - a > 1:
            missing += b - a - 1
            around += [by_id[a], by_id[b]]
    tail = max(0, (last_ever or 0) - ids[-1])
    if tail:
        around.append(by_id[ids[-1]])
    if missing or tail:
        bits = ([f"{count(missing, what)} missing between records that are still here"] if missing else []) + \
               ([f"{count(tail, what)} missing after the last one"] if tail else [])
        res.note(f"Deleted {what}s", "Records are numbered in order. " + " and ".join(bits).capitalize() + ". That happens when history is "
                 "cleared, when single pages are removed, or when the browser tidies up. These are the records next to each gap.", around[:400])
    else:
        res.fact("Deleted visits", f"No sign of any: record numbers {ids[0]:,} to {ids[-1]:,} are unbroken")
    if ids[0] > 1:
        res.fact("Already forgotten", f"{count(ids[0] - 1, 'older ' + what)} no longer in the file")


# ═══════════════════════════════════════ Chrome and relatives ═══════════════════════════════════════

CORE = {0: "link", 1: "typed address", 2: "bookmark", 3: "automatic frame", 4: "manual frame", 5: "address bar suggestion or search",
        6: "start page or command line", 7: "form", 8: "reload", 9: "search keyword", 10: "search keyword (generated)"}
QUALIFIERS = [(0x00800000, "blocked"), (0x01000000, "back/forward"), (0x02000000, "from address bar"), (0x04000000, "home page"),
              (0x08000000, "from another app"), (0x10000000, "chain start"), (0x20000000, "chain end"), (0x40000000, "redirected by page"),
              (0x80000000, "redirected by server")]
DANGER = {1: "Dangerous file type", 2: "Dangerous address", 3: "Dangerous content", 4: "Possibly dangerous", 5: "Uncommon file",
          6: "Warned, but the user kept it", 7: "Dangerous site", 8: "Possibly unwanted program", 10: "Being scanned",
          11: "Blocked: password protected", 12: "Blocked: too large", 13: "Sensitive content warning", 14: "Sensitive content blocked",
          15: "Scanned, safe", 16: "Scanned, dangerous, opened anyway", 19: "Dangerous: can steal accounts"}
STATE = {0: "In progress", 1: "Finished", 2: "Cancelled", 3: "Failed", 4: "Interrupted"}


def transition_words(t):
    t &= 0xFFFFFFFF
    extra = [w for bit, w in QUALIFIERS if t & bit]
    return CORE.get(t & 0xFF, f"type {t & 0xFF}") + (f" ({', '.join(extra)})" if extra else "")


def chromium(res, con, path, src, n, flags):
    meta = dict(con.execute("SELECT key, value FROM meta")) if "meta" in tables(con) else {}
    res.fact("Format", f"Chrome-type history, version {meta.get('version', '?')}")
    urls = {r.id: r for r in rows(con, "urls", ["id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"])}
    terms = {r.url_id: r.term for r in rows(con, "keyword_search_terms", ["url_id", "term"])}
    ctx = {r.visit_id: r for r in rows(con, "context_annotations", ["visit_id", "total_foreground_duration", "response_code", "window_id", "tab_id"])}
    page = {r.visit_id: r for r in rows(con, "content_annotations", ["visit_id", "page_language", "password_state", "search_terms"])}
    by_id, used = {}, set()
    for v in rows(con, "visits", ["id", "url", "visit_time", "from_visit", "opener_visit", "transition", "visit_duration",
                                  "external_referrer_url", "originator_cache_guid"], "ORDER BY id"):
        u = urls.get(v.url)
        if not u:
            continue
        used.add(u.id)
        t, core = (v.transition or 0) & 0xFFFFFFFF, (v.transition or 0) & 0xFF
        c, p = ctx.get(v.id), page.get(v.id)
        term = terms.get(u.id) or (p.search_terms if p else None)
        if not t & 0x20000000 and t & 0x10000000 or not t & 0x30000000 and t & 0xC0000000:
            kind = "hop"
        elif t & 0x01000000:
            kind = "back"
        elif core == 8:
            kind = "reload"
        elif core in (3, 4):
            kind = "frame"
        elif term:
            kind = "search"
        else:
            kind = {1: "typed", 2: "bookmark", 5: "search" if term else "typed", 7: "form", 9: "typed", 10: "typed"}.get(core, "link")
        h = host(u.url)
        fg = c.total_foreground_duration if c and (c.total_foreground_duration or 0) > 0 else None
        code = c.response_code if c and c.response_code else None
        title = f"“{term}”" if kind == "search" else u.title or pretty(u.url, 120)
        ev = res.add(webkit(v.visit_time), kind, title, pretty(u.url), h, span(fg) or "", url=u.url, source=src,
                     key=(n, v.id), parent=(n, v.from_visit or v.opener_visit) if v.from_visit or v.opener_visit else None,
                     fields=[("Page title", u.title if kind == "search" else ""), ("Search", term if kind != "search" else ""),
                             ("In view", span(fg)), ("Open for", span(v.visit_duration)),
                             ("Came from", v.external_referrer_url), ("Answer from server", f"{code}" if code and code != 200 else ""),
                             ("Page language", p.page_language if p and p.page_language not in ("und", None) else ""),
                             ("This address", f"{count(u.visit_count, 'visit')} in all, typed {count(u.typed_count, 'time')}")],
                     raw=[("visits.id", v.id), ("visit_time", v.visit_time), ("transition", f"0x{t:08X}: {transition_words(t)}"),
                          ("from_visit", v.from_visit or ""), ("opener_visit", v.opener_visit or ""), ("urls.id", u.id),
                          ("tab / window", f"{c.tab_id} / {c.window_id}" if c and (c.tab_id or -1) > 0 else ""),
                          ("synced from", v.originator_cache_guid)])
        by_id[v.id] = ev
        if kind in ("hop", "frame"):
            continue
        if p and p.password_state == 2:
            flags["login"].append(ev)
        if u.url.startswith("http://") and not is_local(h):
            flags["plain"].append(ev)
        if u.url.startswith("file:"):
            flags["local"].append(ev)
        if v.originator_cache_guid:
            flags["synced"].append(ev)
    for u in urls.values():
        if u.id not in used:
            res.add(webkit(u.last_visit_time), "leftover", u.title or pretty(u.url, 120), pretty(u.url), host(u.url), url=u.url, source=src,
                    fields=[("Why", "The address is in the file, but none of its visits are")], raw=[("urls.id", u.id)])
    chains = defaultdict(list)
    for r in rows(con, "downloads_url_chains", ["id", "chain_index", "url"], "ORDER BY id, chain_index"):
        chains[r.id].append(r.url)
    accounts = set()
    for d in rows(con, "downloads", ["id", "current_path", "target_path", "start_time", "end_time", "received_bytes", "total_bytes", "state",
                                     "danger_type", "interrupt_reason", "opened", "last_access_time", "referrer", "tab_url", "site_url",
                                     "mime_type", "by_ext_name"]):
        where = d.target_path or d.current_path or ""
        chain = chains.get(d.id, [])
        link = chain[-1] if chain else ""
        m = re.match(r"(?i)[a-z]:\\users\\([^\\]+)\\|/(?:Users|home)/([^/]+)/", where)
        if m:
            accounts.add((m.group(1) or m.group(2), "Windows" if m.group(1) else "Mac or Linux"))
        start, end = webkit(d.start_time), webkit(d.end_time)
        state = STATE.get(d.state, f"State {d.state}")
        page_url = d.tab_url or d.referrer
        ev = res.add(start, "download", win_name(where) or pretty(link, 120), "from " + (host(page_url or link) or "an unknown site"),
                     host(page_url or link), size(d.total_bytes or d.received_bytes), url=link, source=src,
                     fields=[("Saved as", where), ("Size", size(d.total_bytes or d.received_bytes)), ("Result", state),
                             ("Warning", DANGER.get(d.danger_type, "")), ("Page", page_url), ("Took", span(end - start) if start and end else ""),
                             ("Opened from the browser", "Yes" if d.opened else "No"),
                             ("Started by extension", d.by_ext_name), ("File type", d.mime_type),
                             ("Passed through", " → ".join(chain[:-1]) if len(chain) > 1 else "")],
                     raw=[("downloads.id", d.id), ("start_time", d.start_time), ("end_time", d.end_time), ("state", d.state),
                          ("danger_type", d.danger_type), ("interrupt_reason", d.interrupt_reason or "")])
        if d.danger_type in (6, 16) and d.state == 1:
            flags["kept"].append(ev)
        if d.state in (2, 3, 4):
            flags["stopped"].append(ev)
    for name, system in sorted(accounts):
        res.fact("Came from", f"{system} computer, account “{name}”")
    seq = dict(con.execute("SELECT name, seq FROM sqlite_sequence")) if "sqlite_sequence" in tables(con) else {}
    gaps(res, list(by_id), seq.get("visits"), by_id)


# ═══════════════════════════════════════ Firefox ═══════════════════════════════════════

FX = {1: "link", 2: "typed", 3: "bookmark", 4: "frame", 5: "link", 6: "link", 7: "download", 8: "frame", 9: "reload"}
FX_WORDS = {1: "link", 2: "typed address", 3: "bookmark", 4: "embedded", 5: "permanent redirect", 6: "temporary redirect", 7: "download",
            8: "link in a frame", 9: "reload"}


def firefox(res, con, path, src, n, flags):
    res.fact("Format", f"Firefox history, version {con.execute('PRAGMA user_version').fetchone()[0]}")
    places = {r.id: r for r in rows(con, "moz_places", ["id", "url", "title", "visit_count", "typed", "last_visit_date"])}
    visits = rows(con, "moz_historyvisits", ["id", "from_visit", "place_id", "visit_date", "visit_type"], "ORDER BY id")
    hops = {v.from_visit for v in visits if v.visit_type in (5, 6)}
    by_id, used, saved = {}, set(), {}
    names = {r.id: r.name for r in rows(con, "moz_anno_attributes", ["id", "name"])}
    annos = defaultdict(dict)
    for a in rows(con, "moz_annos", ["place_id", "anno_attribute_id", "content", "dateAdded"]):
        annos[a.place_id][names.get(a.anno_attribute_id, "")] = a
    for v in visits:
        u = places.get(v.place_id)
        if not u:
            continue
        used.add(u.id)
        kind = "hop" if v.id in hops else FX.get(v.visit_type, "link")
        term, h = search_term(u.url or ""), host(u.url or "")
        if term and kind in ("link", "typed"):
            kind = "search"
        fields = [("Page title", u.title if kind == "search" else ""),
                  ("This address", f"{count(u.visit_count or 0, 'visit')} in all" + (", typed at least once" if u.typed else ""))]
        title, side = f"“{term}”" if kind == "search" else u.title or pretty(u.url, 120), ""
        if kind == "download":
            an = annos.get(u.id, {})
            dest = an.get("downloads/destinationFileURI")
            try:
                info = json.loads(an["downloads/metaData"].content) if "downloads/metaData" in an else {}
            except ValueError:
                info = {}
            where = unquote(urlsplit(dest.content).path) if dest and dest.content else ""
            title, side = win_name(where) or win_name(urlsplit(u.url).path) or title, size(info.get("fileSize"))
            fields = [("Saved as", re.sub(r"^/([A-Za-z]:)", r"\1", where)), ("Size", side),
                      ("Result", {1: "Finished", 2: "Failed", 3: "Cancelled"}.get(info.get("state"), ""))]
            saved[u.id] = True
        ev = res.add(unix((v.visit_date or 0) / 10 ** 6), kind, title, pretty(u.url), h, side, url=u.url, source=src, key=(n, v.id),
                     parent=(n, v.from_visit) if v.from_visit else None, fields=fields,
                     raw=[("moz_historyvisits.id", v.id), ("visit_date", v.visit_date), ("visit_type", f"{v.visit_type}: {FX_WORDS.get(v.visit_type, '')}"),
                          ("from_visit", v.from_visit or ""), ("moz_places.id", u.id)])
        by_id[v.id] = ev
        if kind not in ("hop", "frame"):
            if (u.url or "").startswith("http://") and not is_local(h):
                flags["plain"].append(ev)
            if (u.url or "").startswith("file:"):
                flags["local"].append(ev)
    for d in rows(con, "moz_downloads", ["id", "name", "source", "target", "startTime", "state"]):  # Firefox before version 26
        res.add(unix((d.startTime or 0) / 10 ** 6), "download", d.name or "Download", "from " + host(d.source or ""), host(d.source or ""),
                url=d.source or "", source=src, fields=[("Saved as", d.target)], raw=[("moz_downloads.id", d.id)])
    left = [u for u in places.values() if u.id not in used and u.last_visit_date]
    for u in left:
        res.add(unix(u.last_visit_date / 10 ** 6), "leftover", u.title or pretty(u.url, 120), pretty(u.url), host(u.url), url=u.url, source=src,
                fields=[("Why", "The address is in the file, but none of its visits are. The time is the last visit.")], raw=[("moz_places.id", u.id)])
    gaps(res, list(by_id), None, by_id)


# ═══════════════════════════════════════ Safari ═══════════════════════════════════════

def safari(res, con, path, src, n, flags):
    res.fact("Format", "Safari history")
    items = {r.id: r for r in rows(con, "history_items", ["id", "url", "visit_count"])}
    by_id = {}
    for v in rows(con, "history_visits", ["id", "history_item", "visit_time", "title", "load_successful", "http_non_get", "redirect_source",
                                          "redirect_destination", "origin"], "ORDER BY id"):
        u = items.get(v.history_item)
        if not u:
            continue
        term, h = search_term(u.url), host(u.url)
        kind = "hop" if v.redirect_destination else "search" if term else "form" if v.http_non_get else "link"
        ev = res.add(mac_absolute(v.visit_time), kind, f"“{term}”" if kind == "search" else v.title or pretty(u.url, 120), pretty(u.url), h,
                     url=u.url, source=src, key=(n, v.id), parent=(n, v.redirect_source) if v.redirect_source else None,
                     fields=[("Page title", v.title if kind == "search" else ""), ("Loaded", "No" if v.load_successful == 0 else ""),
                             ("This address", f"{count(u.visit_count or 0, 'visit')} in all")],
                     raw=[("history_visits.id", v.id), ("visit_time", v.visit_time), ("origin", v.origin), ("history_items.id", u.id)])
        by_id[v.id] = ev
        if kind != "hop":
            if u.url.startswith("http://") and not is_local(h):
                flags["plain"].append(ev)
            if u.url.startswith("file:"):
                flags["local"].append(ev)
            if v.origin:
                flags["synced"].append(ev)
    extra = path.with_name("Downloads.plist")
    if extra.is_file():
        try:
            entries = plistlib.loads(extra.read_bytes()).get("DownloadHistory", [])
        except (OSError, ValueError, plistlib.InvalidFileException):
            entries = []
        for d in entries:
            when, where = d.get("DownloadEntryDateAddedKey"), d.get("DownloadEntryPath", "")
            res.add(unix(calendar.timegm(when.timetuple())) if when else None, "download", win_name(where), "from " + host(d.get("DownloadEntryURL", "")),
                    host(d.get("DownloadEntryURL", "")), size(d.get("DownloadEntryProgressTotalToLoad")), url=d.get("DownloadEntryURL", ""), source=src,
                    fields=[("Saved as", where)])
    gaps(res, list(by_id), None, by_id)
