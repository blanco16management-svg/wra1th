"""Files opened: shortcuts, Jump Lists and the lists of recent files in the registry."""
from __future__ import annotations

import re
import struct

from . import shortcuts
from .common import Problem, Result, count, filetime, size, unix, win_name
from .gather import gather
from .programs import log_evidence

EXPLAIN = {
    "what": "Documents, pictures and folders somebody opened, even if the file or the USB stick is long gone.",
    "where": "Windows makes a shortcut in the Recent folder for every file you open. Jump Lists are the lists you get when you right-click a "
             "program in the taskbar. NTUSER.DAT holds more: recent documents, paths typed in Explorer and the Run box.",
    "careful": "A shortcut's own date shows when the file was opened, but copying it to another disk can change that date. For loose "
               "shortcuts the timeline therefore uses the time stored inside, which can be from an earlier opening.",
}


def folder_of(path):
    return re.sub(r"[\\/][^\\/]*$", "", path or "") or "No folder recorded"


def run(paths, progress=None):
    ev = gather(paths, {"NTUSER"})
    res = Result("opened", "Files opened", unit="records", group="Folders", explain=EXPLAIN, undated="Time not recorded",
                 undated_why="Windows keeps these lists in order, but only stores a time for the newest entry.")
    res.kind("file", "Opened a file", "file", "a")
    res.kind("folder", "Opened a folder", "folder", "c")
    res.kind("typed", "Typed a path or command", "typed", "b")
    res.kind("search", "Searched in Explorer", "search", "b")
    res.kind("pinned", "Pinned or suggested", "pin", dim=True)
    removable, network = [], []

    def link_fields(k):
        return [("Full path", k["path"]), ("Size then", size(k["size"]) if k["size"] else ""), ("Drive", k["drive"]), ("Drive name", k["label"]), ("Drive serial", k["serial"]),
                ("Computer", k["machine"]), ("Network card", k["mac"]), ("File made", _iso(k["created"])), ("File changed", _iso(k["modified"])),
                ("File last read", _iso(k["accessed"])), ("Started with", k["args"])]

    def flag(e, k):
        if k.get("drive", "").startswith("removable"):
            removable.append(e)
        if k.get("drive") == "network drive" or (k.get("path") or "").startswith("\\\\"):
            network.append(e)

    for f in ev["lnk"]:
        try:
            k = shortcuts.parse_lnk(f.read_bytes())
        except (OSError, ValueError):
            res.warn(f"{f.name} isn't a readable shortcut.")
            continue
        on_drive = any(str(f).startswith(str(d)) for d in ev.drives)
        t = unix(f.stat().st_mtime) if on_drive else k["accessed"]
        e = res.add(t, "folder" if k["folder"] else "file", win_name(k["path"]) or f.stem, k["path"], folder_of(k["path"]), size(k["size"]) if k["size"] else "", source="Shortcuts",
                    fields=link_fields(k) + [("Time means", "When the shortcut was last updated, so when the file was last opened" if on_drive else "Last read, as noted inside the shortcut")],
                    raw=[("Shortcut", f.name)])
        flag(e, k)
    for f in ev["auto"]:
        app = shortcuts.app_name(f)
        try:
            found = shortcuts.parse_automatic(f)
        except Problem as e:
            res.warn(str(e))
            continue
        for x in found:
            k, path = x["link"], x["path"]
            if path.startswith("::") and k.get("path"):
                path = k["path"]
            web = path if re.match(r"https?://", path) else ""
            e = res.add(x["last"], "folder" if k.get("folder") else "file", win_name(path) if not web else web, path, folder_of(path) if not web else "Web addresses",
                        f"{count(x['count'], 'time')}" if x["count"] else "", url=web, source="Jump Lists",
                        fields=[("Opened with", app), ("Pinned", "Yes" if x["pinned"] else ""), ("Times opened", x["count"])] + (link_fields(dict(k, machine=k["machine"] or x["machine"])) if k else [("Full path", path), ("Computer", x["machine"])])
                        + [("Time means", "Last time it was opened with this program")], raw=[("Jump List", f.name)])
            flag(e, k)
    for f in ev["custom"]:
        for k in shortcuts.parse_custom(f):
            if k["path"]:
                res.add(None, "pinned", win_name(k["path"]), " ".join(x for x in (k["path"], k["args"]) if x), folder_of(k["path"]), source="Jump Lists",
                        fields=[("List belongs to", shortcuts.app_name(f))] + link_fields(k), raw=[("Jump List", f.name)])
    for h in ev["NTUSER"]:
        registry(res, h)
    if not res.events:
        raise Problem("No traces of opened files in there. I look for shortcuts (.lnk), Jump Lists (…Destinations-ms) and NTUSER.DAT.")
    log_evidence(res, ev, ("lnk", "auto", "custom"), ("NTUSER",))
    if removable:
        res.note("Opened from a USB stick or card", "The file was on a removable drive. The drive's serial number is in the details, to match with USB devices.", removable)
    if network:
        res.note("Opened over the network", "The file was on another computer or a server.", network)
    return res


def _iso(t):
    from .common import iso
    return iso(t)


def mru(key):
    """[(position, name, data)] from a most-recently-used list, newest first."""
    v = key.values()
    order = v.get("MRUListEx")
    if isinstance(order, bytes):
        seq = []
        for (x,) in struct.iter_unpack("<i", order[:len(order) // 4 * 4]):
            if x < 0:
                break
            seq.append(str(x))
    else:
        seq = list(v.get("MRUList") or "")
    return [(i, n, v[n]) for i, n in enumerate(seq) if n in v]


def wstr(d):
    if isinstance(d, str):
        return d
    end = next((i for i in range(0, len(d) - 1, 2) if d[i] == d[i + 1] == 0), len(d) // 2 * 2)
    return d[:end].decode("utf-16-le", "replace")


def registry(res, h):
    base = h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer")

    def put(kind, where, i, key, title, sub, group, extra=()):
        res.add(key.written if i == 0 else None, kind, title, sub, group, source=where,
                fields=[*extra, ("Position", "Newest in its list" if i == 0 else f"Number {i + 1} in its list"), ("Account", h.user),
                        ("Time means", "When the list last changed" if i == 0 else "")], raw=[("Registry key", key.name)])

    if base:
        key = base.sub("RecentDocs")
        for k in key.subkeys() if key else []:
            for i, _, d in mru(k):
                name = wstr(d)
                put("folder" if k.name == "Folder" else "file", "Recent documents", i, k, name, "folder not recorded" if k.name != "Folder" else "", "No folder recorded")
        for path, kind, where in (("TypedPaths", "typed", "Explorer address bar"), ("RunMRU", "typed", "Run box"), ("WordWheelQuery", "search", "Explorer search")):
            k = base.sub(path)
            if not k:
                continue
            entries = mru(k) or [(i, n, v) for i, (n, v) in enumerate(sorted(((n, v) for n, v in k.values().items() if re.match(r"url\d+$", n)), key=lambda x: int(x[0][3:])))]
            for i, _, d in entries:
                text = re.sub(r"\\1$", "", wstr(d)) if path == "RunMRU" else wstr(d)
                put(kind, where, i, k, f"“{text}”" if kind == "search" else text, where, where)
        for path, where in (("ComDlg32\\OpenSavePidlMRU", "Open and Save windows"),):
            key = base.sub(path)
            for k in key.subkeys() if key else []:
                if k.name == "*":
                    continue  # the same files again, for all types together
                for i, _, d in mru(k):
                    p = shortcuts._idlist(d) if isinstance(d, bytes) else str(d)
                    if p:
                        put("file", where, i, k, win_name(p), p, folder_of(p), [("Full path", p)])
        key = base.sub("ComDlg32\\OpenSaveMRU")  # Windows XP
        for k in key.subkeys() if key else []:
            for i, _, d in mru(k):
                if isinstance(d, str) and k.name != "*":
                    put("file", "Open and Save windows", i, k, win_name(d), d, folder_of(d), [("Full path", d)])
    office = h.key("Software\\Microsoft\\Office")
    for ver in office.subkeys() if office else []:
        for app in ver.subkeys():
            keys = [app.sub("File MRU")] + [u.sub("File MRU") for u in (app.sub("User MRU").subkeys() if app.sub("User MRU") else [])]
            for k in filter(None, keys):
                for n, d in k.values().items():
                    m = re.match(r"\[F[0-9A-F]+\]\[T([0-9A-F]{16})\].*?\*(.+)", d) if isinstance(d, str) and n.startswith("Item") else None
                    if m:
                        res.add(filetime(int(m.group(1), 16)), "file", win_name(m.group(2)), m.group(2), folder_of(m.group(2)), source="Office",
                                fields=[("Full path", m.group(2)), ("Opened with", f"Microsoft {app.name}"), ("Account", h.user), ("Time means", "Last time it was opened in Office")])
