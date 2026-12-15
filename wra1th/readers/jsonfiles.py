"""JSON files: browser history and Google Takeout for the browser tool, and any other JSON with dates in it.

Anybody can have made such a file, so its size, depth, numbers and names are all kept within bounds."""
from __future__ import annotations

import json
import math
import re
from collections import Counter, deque, namedtuple
from functools import lru_cache
from pathlib import Path

from . import browsers
from .common import CONTROL, EPOCH_1601, EPOCH_2001, Problem, Result, _ok, clean, count, from_iso, head, iso, moment, read_all, size, walk, win_name

EXPLAIN = {
    "what": "The records in a JSON file, each at its own time: event logs, program lists and results from other tools.",
    "where": "Many programs can save JSON. In PowerShell it's what ConvertTo-Json makes, and EvtxECmd, PECmd, Hayabusa and Chainsaw write it too. "
             "Lists from tools I know get their proper names. In all others I look for the field that holds the time.",
    "careful": "Which field is the time is worked out from its name and contents, so check it under the facts. A JSON file is easy to change, "
               "so it proves less than the files it was made from.",
}
ENDS = (".json", ".jsonl", ".ndjson")
LIMIT = 600 << 20
PEEK = 1 << 17  # this much of the start says what a file is
MOST = 300000  # records from one list
FIELDS = 60  # details for one record
MINE = re.compile(r'\s*\{\s*"format"\s*:\s*"wra1th-json"')  # what scanfile.save_json writes


# ═══════════════════════════════════════ reading ═══════════════════════════════════════

def decode(raw, cut=False):
    """PowerShell's > writes UTF-16, most others UTF-8, with or without a mark at the start. cut: it's only the beginning of a file."""
    kind = json.detect_encoding(raw)
    if cut:
        return raw[:len(raw) // 4 * 4].decode(kind, "ignore")
    try:
        return raw.decode(kind)
    except UnicodeDecodeError:
        text = raw.decode(kind, "replace")
        bad = text.count("\ufffd")
        good = len(text) - len(text.encode("ascii", "ignore")) - bad
        return raw.decode("cp1252", "replace") if kind.startswith("utf-8") and bad > good else text


DECODER = json.JSONDecoder(strict=False, parse_int=lambda s: int(s) if len(s) < 40 else s, parse_constant=lambda _: None)  # a number with a million digits stays text
BETWEEN = re.compile(r"[\s,\x00\x1e\ufeff]*")


def parse(text, name, lines=False):
    """([values], [line numbers that couldn't be read]). One value for ordinary JSON, many for JSON Lines and for pieces written after each other."""
    try:
        if lines or re.match(r"\s*\{[^\n]*\}[^\S\n]*\n\s*\{", text):
            out, bad = by_line(text)
            if len(out) > len(bad):
                return out, bad
        out, at = [], BETWEEN.match(text).end()
        if at >= len(text):
            raise Problem(f"{name} is empty.")
        while at < len(text):
            v, at = DECODER.raw_decode(text, at)
            out.append(v)
            at = BETWEEN.match(text, at).end()
        return out, []
    except json.JSONDecodeError as e:
        if out:
            return out, [e.lineno]
        if e.pos >= len(text.rstrip()) or "Unterminated" in e.msg:
            raise Problem(f"{name} isn't complete: it stops in the middle of something on line {e.lineno:,}. Was it saved or copied all the way?")
        raise Problem(f"{name} isn't proper JSON. Something is wrong on line {e.lineno:,}.")
    except RecursionError:
        raise Problem(f"{name} has too many things inside each other to be read.")
    except MemoryError:
        raise Problem(f"{name} is too big for this computer's memory.")


def by_line(text):
    out, bad, at, n = [], [], 0, 0
    while at < len(text):
        end, n = text.find("\n", at), n + 1
        end = len(text) if end < 0 else end
        line = text[at:end].strip(" \t\r,\x00\x1e\ufeff")
        at = end + 1
        if line:
            try:
                out.append(DECODER.decode(line))
            except ValueError:
                bad.append(n)
    return out, bad


def load(path):
    path = Path(path)
    return parse(decode(read_all(path, LIMIT)), path.name, path.suffix.lower() in ENDS[1:])


def missed(path, bad):
    return f"{path.name}: line {bad[0]:,} couldn't be read" + (f", and {count(len(bad) - 1, 'more line')} like it." if len(bad) > 1 else ", so something may be missing.")


@lru_cache(maxsize=20000)
def norm(name):
    """last_visit, Last Visit and lastVisit are the same name."""
    return re.sub(r"[\s_\-#@$]+", "", name).lower()


def groups(values):
    """{where: [objects]} for every list of objects, at any depth. “.” is the file itself when it's one object."""
    root = values if len(values) != 1 else values[0]
    out, todo = {".": [root]} if isinstance(root, dict) else {}, deque([(root, "", 0)])
    while todo:
        v, where, deep = todo.popleft()
        if isinstance(v, dict):
            inside = [(x, f"{where}.{k}" if where else k) for k, x in v.items()] if len(v) <= 60 else [(x, where + ".*") for x in v.values()]
        else:
            found = [x for x in v if isinstance(x, dict)]
            if found:
                out.setdefault(where, []).extend(found)
            inside = [(x, where + "[]") for x in v]
        if deep < 12:
            todo.extend((x, w, deep + 1) for x, w in inside if x and isinstance(x, (dict, list)))
    return out


def objects(text, at, most=40):
    """Complete objects after each other, until something else comes."""
    out = []
    try:
        while len(out) < most:
            v, at = DECODER.raw_decode(text, at)
            if not isinstance(v, dict):
                break
            out.append(v)
            at = BETWEEN.match(text, at).end()
    except (ValueError, RecursionError):
        pass
    return out


def peek(path):
    """({where: [objects]} from the start of the file, "whole", "part" or "broken"). None when it isn't JSON."""
    raw = head(path, PEEK)
    if not raw:
        return None
    text = decode(raw, len(raw) == PEEK)
    start = BETWEEN.match(text).end()
    if text[start:start + 1] not in ("{", "["):
        return None
    state = "part"
    if len(raw) < PEEK:
        try:
            return groups(parse(text, "", str(path).lower().endswith(ENDS[1:]))[0]), "whole"
        except Problem:
            state = "broken"
    top = objects(text, start)
    out = {"" if len(top) > 1 else ".": top}
    for i, m in enumerate(re.finditer(r'(?:"([^"\\]{1,80})"\s*:\s*)?\[\s*(?=\{)', text)):
        if i == 12:
            break
        out.setdefault(m[1] or "", []).extend(objects(text, m.end()))
    return {k: v for k, v in out.items() if v}, state


def what(path, asked=False):
    """What a JSON file is, judged by its start: "result" (saved by WRA1TH), "history", "known" (a list from another tool) or "dated".
    asked: somebody picked this very file, so it can also be "other" (records without a time) or "broken". Otherwise an empty string."""
    path = Path(path)
    try:
        if not asked and path.suffix.lower() not in ENDS or not path.is_file():
            return ""
        st = path.stat()
    except OSError:
        return ""
    return _what(str(path), st.st_size, st.st_mtime_ns, asked)


@lru_cache(maxsize=8192)
def _what(path, _size, _changed, asked):
    if MINE.match(decode(head(path, 400), True)):
        return "result"
    lists, state = peek(path) or ({}, "")
    if any(norm(k) in ("browserhistory", "typedurl") for k in lists) or any(is_history(rows) for rows in lists.values()):
        return "history"
    if any(known(rows) for rows in lists.values()):
        return "known"
    if any(dated(rows) for k, rows in lists.items() if k != "." or asked):
        return "dated"
    if not asked or not path.lower().endswith(ENDS) and (state == "broken" or not lists):
        return ""
    return "broken" if state == "broken" else "other" if state == "part" or any(k != "." for k in lists) else ""


# ═══════════════════════════════════════ pieces of a record ═══════════════════════════════════════

def some(rows, most=400):
    """Rows from the whole list, to judge it by."""
    return rows[::max(1, len(rows) // most)][:most]


def say(v):
    return "" if v is None else "Yes" if v is True else "No" if v is False else v if isinstance(v, str) else str(v)


def flat(row):
    """([(name, value)], {plain name: value}) of an object, with what's inside it as a.b."""
    pairs, low = [], {}
    spread(row, "", pairs, 0)
    for k, v in pairs:
        low.setdefault(norm(k), v)
    return pairs, low


def spread(v, name, out, deep):
    if len(out) >= 400:
        return
    if isinstance(v, dict):
        inner = next((x for k, x in v.items() if k[:1] == "$" and len(v) == 1 or k == "value" and "DisplayHint" in v), v)  # {"$date": …}, and how PowerShell 5 writes some dates
        if inner is not v and deep < 8:
            spread(inner, name, out, deep + 1)
        elif deep >= 8:
            out.append((name, count(len(v), "more field")))
        else:
            for k, x in v.items():
                spread(x, f"{name}.{k[:80]}" if name else k[:80], out, deep + 1)
    elif isinstance(v, list):
        if any(isinstance(x, (dict, list)) for x in v):
            called = [next((say(x[k]) for k in ("name", "Name", "title", "Value", "value") if x.get(k) not in (None, "") and not isinstance(x[k], (dict, list))), "") for x in v[:200] if isinstance(x, dict)]
            out.append((name, ", ".join(x for x in called if x) or count(len(v), "item")))
        else:
            out.append((name, ", ".join(map(say, v[:200])) + (f"… ({len(v):,} in all)" if len(v) > 200 else "")))
    else:
        out.append((name, v))


def first(low, names):
    """(name, value) of the first of these fields that holds something."""
    return next(((k, low[k]) for k in names if low.get(k) not in (None, "", [], {})), ("", None))


def written(flats):
    """{plain name: the name as it's written}"""
    out = {}
    for pairs, _ in flats:
        for k, _v in pairs:
            out.setdefault(norm(k), k)
    return out


def detail(res, name, v):
    """(label, text) with the field's own name. A file where every record has new names doesn't get to make a million of them."""
    seen = res.__dict__.setdefault("tags", {})
    if name not in seen:
        if len(seen) >= 3000:
            return "More", f"{name}: {say(v)}"
        seen[name] = clean(" ".join(name.split()), 100) or "Field"
    return seen[name], say(v)


# ═══════════════════════════════════════ what's the time ═══════════════════════════════════════

year = lambda y: int((y - 1970) * 365.2425 * 86400) * 10 ** 6
UNITS = (  # what a number can mean, how to get to microseconds since 1970, and the years that are believable
    ("seconds since 1970", lambda v: v * 10 ** 6, 1990, 2100), ("milliseconds since 1970", lambda v: v * 1000, 1990, 2100), ("microseconds since 1970", lambda v: v, 1990, 2100),
    ("nanoseconds since 1970", lambda v: v // 1000, 2001.7, 2100), ("microseconds since 1601, like in Chrome", lambda v: v - EPOCH_1601, 1990, 2100),
    ("Windows file time", lambda v: v // 10 - EPOCH_1601, 1990, 2100), (".NET ticks", lambda v: v // 10 - 62135596800 * 10 ** 6, 1990, 2100),
)
MAC = ("seconds since 2001, like in Safari", lambda v: v * 10 ** 6 + EPOCH_2001, 2015, 2028)  # counted from 1970 the same numbers would be 1984 to 1997
HALF, ZONE = r"(?:([ap])\.?\s?m\.?)?", r"(Z|UTC|GMT|[+-]\d\d:?\d\d)?"
POWERSHELL = re.compile(r"\s*\\?/Date\((-?\d{1,17})(?:[+-]\d{4})?\)\\?/\s*$")
SLASHED = re.compile(rf"(\d\d?)([./-])(\d\d?)\2(\d{{4}})(?:,?\s+(\d\d?)[:.](\d\d)(?:[:.](\d\d)(?:[.,](\d+))?)?\s*{HALF}\s*{ZONE})?$", re.I)
NAMED = re.compile(rf"(?:[a-z]{{3,9}}\.?,?\s+)?(?:(\d\d?)\.?\s+([a-z]{{3,9}})|([a-z]{{3,9}})\.?\s+(\d\d?)(?:st|nd|rd|th)?)\.?,?\s+(\d{{4}})(?:,?\s+(?:at\s+)?(\d\d?):(\d\d)(?::(\d\d))?\s*{HALF}\s*(?:(?:GMT|UTC)(?=[+-]))?{ZONE}(?:\s*\(.*\))?)?$", re.I)
O_CLOCK = re.compile(rf"\s*\d\d?[:.]\d\d(?:[:.]\d\d(?:[.,]\d+)?)?\s*{HALF}\s*{ZONE}\s*$", re.I)
ZONED = re.compile(r"(?i)(?:Z|UTC|GMT|[+-]\d\d:?\d\d|\)|\])$")
MONTHS = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}


def number(v):
    if isinstance(v, str):
        if not re.match(r"\s*-?\d{1,20}(\.\d{1,9})?\s*$", v[:40]):
            return None
        v = float(v) if "." in v else int(v)
    return v if type(v) is int or type(v) is float and math.isfinite(v) else None


def text_time(v, utc=False, dayfirst=True):
    """A date somebody wrote as text, or None."""
    v = CONTROL.sub("", v[:100]).strip()
    if not 8 <= len(v) < 80:
        return None
    m = POWERSHELL.match(v)
    if m:
        return int(m[1]) * 1000
    if v[:4].isdigit():
        return from_iso(v, utc)
    hour = lambda h, half: int(h or 0) if not half else int(h) % 12 + (12 if half in "pP" else 0)
    m = SLASHED.match(v)
    if m:
        day, month = (int(m[1]), int(m[3])) if dayfirst else (int(m[3]), int(m[1]))
        return moment(int(m[4]), month, day, hour(m[5], m[9]), int(m[6] or 0), int(m[7] or 0), int((m[8] or "")[:6].ljust(6, "0")), m[10], utc)
    m = NAMED.match(v)
    month = MONTHS.get((m[2] or m[3])[:3].lower()) if m else None
    return moment(int(m[5]), month, int(m[1] or m[4]), hour(m[6], m[9]), int(m[7] or 0), int(m[8] or 0), 0, m[10], utc) if month else None


class Clock:
    """One field read as a time. What its numbers or dates mean is worked out once, from many rows."""

    def __init__(self, label, rows, utc=False, also=None):
        self.label, self.key, self.also, self.utc, self.unit, self.dayfirst = label, norm(label), also, utc, None, True
        seen = [v for v in map(self.value, rows) if isinstance(v, (str, int, float)) and not isinstance(v, bool) and v not in ("", 0, "0", -1)]
        numbers = [n for n in map(number, seen) if n]
        texts = [CONTROL.sub("", v[:100]).strip() for v in seen if isinstance(v, str) and number(v) is None]
        if numbers:
            fits = lambda u: sum(year(u[2]) <= u[1](n) < year(u[3]) for n in numbers)
            self.unit = MAC if fits(MAC) == len(numbers) else max(UNITS, key=fits)
        dates = [m for m in map(SLASHED.match, texts) if m]
        big = [any(int(m[i]) > 12 for m in dates) for i in (1, 3)]
        self.dayfirst = big[0] or not (big[1] or any(m[9] for m in dates))
        self.unsure = bool(dates) and dates[0][2] == "/" and not any(big)
        good = [v for v in seen if self.read(v) is not None]
        self.share, self.rows = len(good) / max(1, len(seen)), len(good) / max(1, len(rows))
        self.only_dates = bool(texts) and not numbers and not any(":" in v or "(" in v for v in texts)
        if self.unit:
            self.words = self.unit[0]
        elif any(map(POWERSHELL.match, texts)):
            self.words = "PowerShell's own way to write dates"
        elif all(ZONED.search(v[10:]) for v in texts):
            self.words = "text with its time zone"
        else:
            self.words = "text without a time zone, " + ("which is UTC in files from this tool" if utc else "read as this computer's time")

    def value(self, low):
        v = low.get(self.key)
        return f"{v} {low.get(self.also) or ''}" if self.also and isinstance(v, str) else v

    def read(self, v):
        n = number(v)
        if n is None:
            return _ok(text_time(v, self.utc, self.dayfirst)) if isinstance(v, str) else None
        t = int(round(self.unit[1](n))) if self.unit else None
        return t if t is not None and year(self.unit[2]) <= t < year(self.unit[3]) else None

    def of(self, low):
        return self.read(self.value(low))


TIME = re.compile(r"(?i)time|(?<!candi)(?<!man)(?<!vali)date(?!base)|stamp|^when$|created|modified|changed|visited|lastvisit|accessed|lastrun|lastwrite|seen|^ts$|_ts$|usec$|datum|tidpunkt|^tid$|zeit|fecha|^heure|^hora$|(?-i:[a-z](?:At|On)|[_\s](?:at|on|At|On))$")
NOT_TIME = re.compile(r"(?i)duration|elapsed|(?<!ac)count(?!ry)|size|bytes|offset|length|zone|timeout|timeline|timer|runtime|lifetime|uptime|spent|hash|version|serial|number|(?-i:[a-z]I[Dd]|_id|^id|^ID)$")
FRONT = {"timestamp", "time", "datetime", "date", "when", "ts", "eventtime", "timecreated", "visittime", "timestamputc", "starttime", "occurredat", "timegenerated", "systemtime", "utctime"}


def rank(label):
    """How much a name sounds like the moment something happened. 0: not at all."""
    part = label.split(".")[-1]
    if NOT_TIME.search(part) or not TIME.search(part):
        return 0
    n = norm(part)
    return (10 if n in FRONT else 2 if re.search(r"expir|end|finish|birth|until|valid|delete|import|export", n) else 7 if re.search(r"start|creat|open|run|visit|sent|receiv|logon|begin", n) else 5) - label.count(".") * .5


def clocks(lows, labels, utc=False, sure=False):
    """Every field that holds times, the likeliest first. Numbers only count when the name says so too: sizes and ids can look just like times.
    sure: these fields are known to be times, so one that can be read is enough."""
    out = []
    for key, label in list(labels.items())[:400]:
        r, sample = rank(label), [v for v in (low.get(key) for low in lows) if v not in (None, "", 0)][:30]
        written_out = any(text_time(v, dayfirst=d) is not None for v in sample if isinstance(v, str) and number(v) is None for d in (True, False))
        if not written_out and not (r and any(map(number, sample))):
            continue
        c = Clock(label, lows, utc)
        if c.share >= .6 or sure and c.share:
            out.append((r + 3 * c.rows, c))
    out = [c for _, c in sorted(out, key=lambda x: -x[0])]
    for i, c in enumerate(out):
        for k in labels if c.only_dates else ():  # the time of day can have a field of its own
            day = [low[k] for low in lows if low.get(k)]
            if k != c.key and re.search(r"time|clock|hour|tid|zeit|heure|hora", k) and day and all(isinstance(v, str) and O_CLOCK.match(v[:40]) for v in day):
                out[i] = Clock(c.label, lows, utc, k)
                break
    return out


def dated(rows):
    flats = [flat(r) for r in some(rows, 40)]
    return bool(clocks([low for _, low in flats], written(flats)))


def tell(res, c):
    """Says which field was used as the time, because it can be wrong."""
    res.fact("Time read from", f"“{c.label}”" + (f" and “{c.also}”" if c.also else "") + f", {c.words}")
    if c.unsure:
        res.warn(f"“{clean(c.label, 80)}” has dates like 03/04/2023, and nothing tells which number is the month. I read the {'day' if c.dayfirst else 'month'} first.")


# ═══════════════════════════════════════ browser history ═══════════════════════════════════════

URL = ("url", "titleurl", "pageurl", "uri", "href", "link", "address", "webaddress")
PAGE = re.compile(r"(?i)(https?|ftp|file|about|chrome|edge|brave|opera|vivaldi|moz|data|blob|view-source|javascript)[\w-]*:")
TITLE = ("title", "pagetitle", "name")
STRONG = ("visittime", "visitdate", "visitedon", "visitedat", "visitedtime", "visited", "timeusec", "lastvisittime", "lastvisitdate", "lastvisitedon", "lastvisitedat", "lastvisited", "lastvisit", "firstvisittime")
WEAK = ("datetime", "timestamp", "date", "time", "when")
VISITS = ("visitcount", "totalvisits", "numvisits", "visits", "numberofvisits")
TRANSITION = ("pagetransition", "transition", "transitiontype", "visittype")
BROWSER, PROFILE, PERSON = ("browser", "webbrowser", "browsername"), ("browserprofile", "profile", "profilename", "userprofile"), ("userprofile", "username", "user", "account")
VISITISH = {*VISITS, *TRANSITION, "typedcount", "visitid", "referringvisitid"}
PLAIN = {*URL, *WEAK, *TITLE, *BROWSER, *PROFILE, "id", "favicon", "faviconurl", "icon", "domain", "host", "hostname", "device", "user", "order"}
FILES = ("fullpathfilename", "filename", "targetpath", "currentpath", "savedas", "localpath", "savepath")
NUMBERS = {"id", "visitid", "referringvisitid", "clientid", "guid", "ptoken", "recordid", "urlhash", "revhost"}
MOVES = {"typed": "typed", "typedurl": "typed", "generated": "typed", "keyword": "typed", "keywordgenerated": "typed", "bookmark": "bookmark", "autobookmark": "bookmark", "autosubframe": "frame", "manualsubframe": "frame", "embed": "frame", "framedlink": "frame",
         "formsubmit": "form", "form": "form", "reload": "reload", "redirectpermanent": "hop", "redirecttemporary": "hop", "permanentredirect": "hop", "temporaryredirect": "hop"}
NICE = {"visitedfrom": "Came from", "referrer": "Came from", "subtitles": "Channel or place", "details": "Why it's here", "userprofile": "Account", "visitduration": "Open for"}


def activity(row):
    """A line from Google's My Activity or YouTube's history. The fields have English names in every language."""
    return all(isinstance(row.get(k), str) for k in ("header", "title", "time")) and any(k in row for k in ("titleUrl", "products", "activityControls"))


def visit(low):
    url = first(low, URL)[1]
    if not isinstance(url, str) or not PAGE.match(url.strip()[:40]) or first(low, FILES)[0]:
        return False
    return not low.keys().isdisjoint(STRONG + VISITS) or not low.keys().isdisjoint(WEAK) and (bool(VISITISH & low.keys()) or low.keys() <= PLAIN)


plain = lambda row: {norm(k): v for k, v in row.items()}


def is_history(rows):
    rows = some(rows, 60)
    return sum(activity(r) or visit(plain(r)) for r in rows) * 2 > len(rows)


def unwrap(url):
    """Google's lists point at google.com/url?q=… instead of at the page itself."""
    if re.match(r"https?://(www\.)?google\.[\w.]+/url\?", url[:60]):
        try:
            q = browsers.parse_qs(browsers.urlsplit(url).query)
            return next((v for k in ("q", "url") for v in q.get(k, []) if PAGE.match(v[:40])), url)
        except ValueError:
            pass
    return url


def whose(low):
    """Chrome, Default (sam)"""
    b, p, u = (say(first(low, x)[1]) for x in (BROWSER, PROFILE, PERSON))
    b = b.title() if b == b.lower() else b
    return clean(", ".join(dict.fromkeys(x for x in (b, p) if x)) + (f" ({u})" if b and u and u != p else ""), 120)


def move(low):
    """How somebody got to the page, when the file says so."""
    key, v = first(low, TRANSITION)
    n = number(v)
    if n is None:
        return MOVES.get(norm(v[:40]), "link") if isinstance(v, str) else "link"
    if key == "visittype":
        return {7: "link", 5: "hop", 6: "hop"}.get(int(n)) or browsers.FX.get(int(n), "link")
    return {1: "typed", 2: "bookmark", 3: "frame", 4: "frame", 5: "typed", 7: "form", 8: "reload", 9: "typed", 10: "typed"}.get(int(n) & 0xFF, "link")


def history(res, path, src, n, flags, step=None):
    """Adds the visits in a JSON file to a browser history."""
    path = Path(path)
    values, bad = load(path)
    lists = groups(values)
    chrome = isinstance(values[0], dict) and {"browserhistory", "typedurl"} & set(map(norm, values[0]))  # Takeout has the same pages once more under "Typed Url" and "Session"
    people, other, before = Counter(), [], len(res.events)
    for where, rows in lists.items():
        if chrome and norm(where) != "browserhistory" or where == "." and len(lists) > 1:
            continue
        if not is_history(rows):
            shape = known(rows)
            if shape and shape.kind == "download":
                records(res, shape, rows, src, step)
            elif "[]" not in where:
                other.append(f"{where or 'one list'} ({len(rows):,})")
            continue
        if len(rows) > MOST:
            res.warn(f"{path.name} has {len(rows):,} visits. Only the first {MOST:,} are here.")
        sample = some(rows)
        google = sum(map(activity, sample)) * 2 > len(sample)
        labels = {norm(k): k for r in sample for k in r}
        when = [k for k in STRONG + WEAK if k in labels]
        found = sorted(clocks(list(map(plain, sample)), {k: labels[k] for k in when}, sure=True), key=lambda c: when.index(c.key))
        if google:
            res.kind("activity", "Used a Google service", "clock")
        for i, row in enumerate(rows[:MOST]):
            if step and i % 2000 == 0:
                step(i / len(rows))
            one(res, row, found, google, src, n, flags, people)
        res.fact("Format", "Google's own list of activity, from Takeout" if google else "Chrome's history, from Google Takeout" if chrome else "Browser history saved as JSON")
        if found:
            tell(res, found[0])
            if found[0].key.startswith("last") and not labels.keys().isdisjoint(VISITS):
                res.fact("One row per address", "Only the last visit has a time. How many there were is in the details")
    for who, many in people.most_common(12):
        res.fact(who, count(many, "row"))
    if other:
        res.fact("Left out", "Lists that aren't visits: " + ", ".join(other[:8]))
    if bad:
        res.warn(missed(path, bad))
    if len(res.events) == before:
        raise Problem(f"{path.name} looks like browser history, but there are no visits in it.")


def one(res, row, found, google, src, n, flags, people):
    """One visit, search or thing done with Google."""
    low = plain(row)
    clock, t = next(((c, t) for c in found for t in [c.of(low)] if t is not None), (None, None))
    text = lambda names: next((v for v in [first(low, names)[1]] if isinstance(v, str)), "").strip()
    link, title, service = text(URL), text(TITLE), text(("header",)) if google else ""
    url = unwrap(link)
    h, who = browsers.host(url) if url else "", "" if google else whose(low)
    term = browsers.search_term(url) if url else None
    kind = move(low) if not google else "link" if url and "play.google.com" not in h else "activity"  # “Used Maps” points at the app in the store
    if term and kind in ("link", "typed"):
        kind = "search"
    much = lambda names: next((int(v) for v in [number(first(low, names)[1])] if v and 0 < v < 1 << 40), 0)
    visits, typed = much(VISITS), much(("typedcount",))
    fields = [("Page title", title if kind == "search" else ""), ("Browser", who), ("Saved in", src if who else ""), ("Google service", service),
              ("This address", f"{count(visits, 'visit')} in all" + (f", typed {count(typed, 'time')}" if typed else "") if visits else "")]
    raw = ([detail(res, clock.label, low.get(clock.key))] if clock else []) + ([("Link in the file", link)] if link != url else [])
    seen = {link and first(low, URL)[0], title and first(low, TITLE)[0], *((first(low, VISITS)[0], "typedcount") if visits or number(first(low, VISITS)[1]) == 0 else ()), *(("header", "products", "activitycontrols") if google else (*BROWSER, *PROFILE[:3])), clock and clock.key, clock and clock.also}
    for k, v in row.items():
        key = norm(k)
        if key in seen or len(fields) >= FIELDS:
            continue
        if key in TRANSITION and not google:
            raw.append(detail(res, k, browsers.transition_words(int(number(v))) if key != "visittype" and number(v) is not None else v if not isinstance(v, (dict, list)) else ""))
        elif key in NUMBERS or key in STRONG + WEAK:
            raw.append(detail(res, k, v if not isinstance(v, (dict, list)) else ""))
        else:
            more = []
            spread(v, k[:80], more, 1)
            fields += [(NICE.get(norm(a)) or detail(res, a, b)[0], detail(res, a, b)[1]) for a, b in more[:20]]
    ev = res.add(t, kind, f"“{term}”" if kind == "search" else title or (browsers.pretty(url, 120) if url else service), browsers.pretty(url) if url else service, h or service,
                 count(visits, "visit") if visits > 1 else "", url=url, source=who or src, fields=fields, raw=raw, key=(n, say(low["visitid"])) if low.get("visitid") else None,
                 parent=(n, say(low["referringvisitid"])) if low.get("referringvisitid") not in (None, "", 0, "0") else None)
    if who:
        people[who] += 1
    if kind not in ("hop", "frame"):
        if url.startswith("http://") and not browsers.is_local(h):
            flags["plain"].append(ev)
        if url.startswith("file:"):
            flags["local"].append(ev)


# ═══════════════════════════════════════ other tools' lists ═══════════════════════════════════════

Shape = namedtuple("Shape", "name needs kind times title sub side url utc group")
RAW = ("", "event.system.", "document.data.event.system.")  # where the parts of a Windows event are
SHAPES = [Shape(*x) for x in (  # needs: all of these, a|b is one of them. times: the first one that's filled in, or every one after a +
    ("Windows events from PowerShell", "timecreated id providername", "event", "timecreated", "message", "providername logname", "", "", False, "providername"),
    ("Windows events from EvtxECmd", "timecreated eventid channel provider", "event", "timecreated", "mapdescription", "provider channel", "", "", True, "channel"),
    ("Windows events from Hayabusa", "timestamp ruletitle channel", "event", "timestamp", "ruletitle", "computer channel", "level", "", False, "channel"),
    ("Windows events from Chainsaw", "timestamp name document.data.event.system.eventid|document.data.event.system.eventid.text", "event", "timestamp", "name", "document.data.event.system.computer", "level", "", False, "group"),
    ("Windows events", "event.system.eventid|event.system.eventid.text", "event", "event.system.timecreated.attributes.systemtime event.system.timecreatedattributes.systemtime event.system.timecreated.systemtime", "",
     "event.system.provider.attributes.name event.system.providerattributes.name event.system.provider.name event.system.channel", "", "", True, "event.system.channel"),
    ("Running programs from PowerShell", "processname starttime", "run", "starttime", "path processname", "path", "", "", False, "processname"),
    ("Prefetch from PECmd", "executablename lastrun runcount", "run", "+lastrun " + " ".join(f"previousrun{i}" for i in range(7)), "executablename", "sourcefilename", "", "", True, "executablename"),
    ("Jump Lists from JLECmd", "appid sourcefile path|localpath|targetidabsolutepath", "file", "lastmodified sourcemodified", "path localpath targetidabsolutepath", "path localpath targetidabsolutepath", "", "", True, "appiddescription"),
    ("Shortcuts from LECmd", "sourcefile targetcreated localpath|targetidabsolutepath|relativepath", "file", "sourcemodified sourcecreated", "localpath targetidabsolutepath networkpath relativepath sourcefile", "localpath targetidabsolutepath networkpath relativepath", "", "", True, "drivetype"),
    ("Programs from AmcacheParser", "filekeylastwritetimestamp|keylastwritetimestamp name|fullpath", "seen", "filekeylastwritetimestamp keylastwritetimestamp", "name fullpath", "fullpath", "", "", True, "productname"),
    ("Pages from a browser's network log", "starteddatetime pagetimings.onload|pagetimings.oncontentload title", "link", "starteddatetime", "title", "", "", "title", False, ""),
    ("Downloads", f"url|finalurl|downloadurl|downloadurl1|sourceurl {'|'.join(FILES)} starttime|downloadstarttime|startedat|downloadtime|downloadedat|endtime|danger|totalbytes|receivedbytes|bytesreceived", "download",
     "starttime downloadstarttime startedat downloadtime downloadedat endtime date time timestamp", " ".join(FILES), "", "", "finalurl url downloadurl downloadurl1 sourceurl", False, ""),
)]
IDS = {  # what a few well-known Windows events mean, per log
    "security": {4625: "fail", 1102: "alert", **dict.fromkeys((4697, 4698, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4738), "change")},
    "system": {104: "alert", 7045: "change", **dict.fromkeys((41, 1074, 6005, 6006, 6008), "power")},
    "defender": dict.fromkeys((1006, 1007, 1116, 1117, 5001), "alert"),
}


def known(rows):
    """The shape of a list that another tool made, or None."""
    sample = [flat(r)[1] for r in some(rows, 12)]
    for s in SHAPES:
        needs = [x.split("|") for x in s.needs.split()]
        if sum(all(any(k in low for k in either) for either in needs) for low in sample) * 2 > len(sample):
            return s
    return None


def event_id(low):
    return first(low, [r + x for r in RAW for x in ("eventid", "eventid.text")] + ["id"])[1]


def meaning(low, title):
    """What a Windows event is about, when that's certain. The rest are just Windows events."""
    if say(low.get("level")).lower() in ("critical", "crit", "high", "medium", "med"):  # Hayabusa and Chainsaw; Windows itself uses numbers
        return "alert"
    log = " ".join(say(first(low, [r + k for r in RAW])[1]) for k in ("logname", "channel", "providername", "provider")).lower()
    area = next((a for a, rx in (("defender", "defender"), ("security", r"\bsecurity\b"), ("system", r"\bsystem\b|service control manager|\beventlog\b|kernel-power|user32")) if re.search(rx, log)), "")
    eid = number(event_id(low))
    if area == "security" and eid == 4624:  # Windows signs in to itself all day, so look for a person
        m = re.search(r"(?i)logon\s?type\D{0,8}(\d+)", "\n".join([title, *(f"{k} {say(v)[:2000]}" for k, v in low.items())]))
        return "login" if m and m[1] in ("2", "7", "10", "11", "12", "13") else "event"
    return IDS.get(area, {}).get(eid, "event")


TITLES = "title name displayname subject headline eventname event action activity operation query searchterm message text body content description summary command commandline cmdline processname process app application appname program filename file filepath path fullpath domain host hostname username user type category label key id".split()
GROUPS = "type category kind eventtype app application source channel provider browser level status username user hostname host domain".split()


def study(flats):
    """Works out an unknown list: (its times, and which fields are the title, second line, address and group)."""
    lows, labels = [low for _, low in flats], written(flats)
    found = clocks(lows, labels)
    busy = {k for c in found for k in (c.key, c.also)}
    cols = {k: v for k in labels if k not in busy for v in [[low[k] for low in lows if low.get(k) not in (None, "") and not isinstance(low[k], bool)]] if len(v) * 2 >= len(lows)}
    url = next((k for k, v in cols.items() if sum(isinstance(x, str) and bool(re.match(r"(?i)(https?|ftp|file):", x[:20])) for x in v) * 2 > len(v)), "")
    last = lambda k: k.split(".")[-1]
    named = [k for want in TITLES for k in sorted((k for k in cols if last(k) == want), key=lambda k: k.count(".")) if k != url]
    named += [k for k, v in cols.items() if k not in named and k != url and all(isinstance(x, str) and number(x) is None for x in v)]
    title = named[0] if named else url
    group = next((k for want in GROUPS for k, v in cols.items() if last(k) == want and k != title and len(set(map(say, v))) <= max(3, len(lows) // 3)), "")
    return found, title, next((k for k in named[1:] if k != group), ""), url, group


def records(res, shape, rows, src=None, step=None, name="The file"):
    """Adds a list of objects. shape says how to read them, without one it's worked out. Gives back the clock it used and how many had no time."""
    flats = [flat(r) for r in some(rows)]
    if shape:
        labels, lows = written(flats), [low for _, low in flats]
        found = [c for k in shape.times.strip("+").split() if k in labels for c in [Clock(labels[k], lows, shape.utc)] if c.share]
        titles, subs, urls, sides, group, extra = shape.title.split(), shape.sub.split(), shape.url.split(), shape.side.split(), shape.group, {}
    else:
        found, title, sub, url, group = study(flats)
        titles, subs, urls, sides = [title], [sub], [url], []
        found, extra = found[:1], {c.key: c for c in found[1:] if c.unit or "PowerShell" in c.words}  # other times, written out so people can read them
    every = bool(shape) and shape.times[0] == "+"
    if len(rows) > MOST:
        res.warn(f"{name} has {len(rows):,} records. Only the first {MOST:,} are here.")
    undated = 0
    for i, row in enumerate(rows[:MOST]):
        if step and i % 1000 == 0:
            step(i / len(rows))
        pairs, low = flat(row)
        (used, title), (second, sub), (link, url), (third, side) = (first(low, x) for x in (titles, subs, urls, sides))
        title, sub, side, kind, body, more = say(title).strip(), say(sub).strip(), say(side), shape.kind if shape else "record", None, []
        url = url.strip() if isinstance(url, str) and PAGE.match(url.strip()[:40]) else ""
        host = browsers.host(url) if url else ""
        if kind == "event":
            kind, side = meaning(low, title), side or f"event {say(event_id(low))}"
            title = title or side.capitalize()
        elif kind in ("run", "file", "seen", "download"):
            if kind == "download":
                weight = number(first(low, ("totalbytes", "filesize", "downloadfilesize", "receivedbytes"))[1])
                more, sub, side = [("Saved as", title)], "from " + (host or "an unknown site"), size(weight) if weight else ""
            title = win_name(title) or title
        if "\n" in title or len(title) > 200:
            body, title = title, next((x.strip() for x in title.splitlines() if x.strip()), "")[:200]
        times = list(dict.fromkeys(t for c in found for t in [c.of(low)] if t is not None))
        times = (times if every else times[:1]) or [None]
        undated += times[0] is None
        hide = {used, second, link, third if sides else "", *(k for c in found for k in (c.key, c.also))}
        rest = [(k, v) for k, v in pairs if norm(k) not in hide and v not in (None, "")]
        more += [detail(res, k, iso(extra[norm(k)].read(v)) or v if norm(k) in extra else v) for k, v in rest[:FIELDS]]
        if len(rest) > FIELDS:
            more.append(("Not shown", count(len(rest) - FIELDS, "more field")))
        for j, t in enumerate(times):
            runs = number(low.get("runcount")) if every and j == 0 else None
            res.add(t, kind, title or (browsers.pretty(url, 120) if url else f"Record {i + 1:,}"), sub or (browsers.pretty(url) if url else ""), say(low.get(group)) if group else host, count(int(runs), "start") if runs and 0 < runs < 1 << 40 else side, url=url, source=src, body=body,
                    fields=([("This start", "The latest one" if j == 0 else f"Number {j + 1}, counting back")] if len(times) > 1 else []) + more, raw=[detail(res, c.label, low.get(c.key)) for c in found if c.of(low) == t is not None][:1])
    return found[:1], undated


def find(paths):
    """The JSON files among these, also inside folders."""
    return [f for p in map(Path, paths) for f in ([p] if p.is_file() else walk(p, depth=12)) if p.is_file() or what(f) in ("known", "dated")]


def run(paths, progress=None):
    res = Result("json", "JSON file", unit="records", group="Groups", explain=EXPLAIN, undated="No time recorded", undated_why="There's nothing in these records that I could read as a time.")
    for k in (("record", "Record", "db", "a"), ("event", "Windows event", "file", "a"), ("run", "Program started", "app", "a"), ("file", "Opened a file", "file", "c"), ("link", "Page opened", "link"), ("download", "Downloaded", "download", "c"), ("login", "Signed in", "login", "a"),
              ("fail", "Failed login", "lock", "b"), ("alert", "Security alert", "alert", "b"), ("change", "Account or system change", "gear"), ("power", "PC on or off", "power", "c")):
        res.kind(*k)
    res.kind("seen", "Noted by Windows", "file", dim=True)
    files = find(paths)
    if not files:
        raise Problem("No JSON with records in there. I look for .json, .jsonl and .ndjson files that hold a list of things.")
    for i, f in enumerate(files):
        step = lambda x, i=i, f=f: progress((i + x) / len(files), f"Reading {f.name}…") if progress else None
        step(0)
        try:
            table(res, f, len(files) > 1, step)
        except Problem as e:
            if len(files) == 1:
                raise
            res.warn(str(e))
            continue
        res.file(f)
    if not res.events:
        raise Problem("None of the JSON files could be read. " + " ".join(res.warnings[:2]))
    alerts = [e for e in res.events if res.kinds[e["k"]]["key"] == "alert"]
    if alerts:
        res.note("Alerts in a saved list", "Windows, or the tool that made the file, marks these as important.", alerts)
    return res


def table(res, path, many, step):
    """The lists in one file that are worth showing: those from tools I know and those with times, else the longest."""
    values, bad = load(path)
    lists = groups(values)
    shapes = {k: s for k, rows in lists.items() for s in [known(rows)] if s}
    take = list(shapes)
    lists = {k: lists[k] for k in sorted(lists, key=lambda k: (k == ".", -len(lists[k])))}  # the longest first, a single object last
    for k, rows in lists.items():
        if k not in shapes and len(take) < 12 and not (k == "." and take) and not any(k.startswith(x + "[]") for x in shapes) and dated(rows):
            take.append(k)
    take = take or [k for k in lists if k != "."][:1]
    if not take:
        raise Problem(f"{path.name} is fine, but there's no list of things in it.")
    for k in take:
        name = " ".join(x for x in (path.name if many else "", f"“{clean(k, 80)}”" if k not in ("", ".") and len(take) > 1 else "") if x)
        found, undated = records(res, shapes.get(k), lists[k], name or None, step, path.name)
        shown = min(len(lists[k]), MOST)
        res.fact(name or "Records", count(shown, "record") + (", none with a time" if undated == shown else f", {undated:,} without a time" if undated else ""))
        if k in shapes:
            res.fact("Recognised as", shapes[k].name)
        for c in found:
            tell(res, c)
    if bad:
        res.warn(missed(path, bad))
