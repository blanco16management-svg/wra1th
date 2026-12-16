"""Finds Windows evidence files: in their usual places on a drive, or by looking inside loose files and folders."""
from __future__ import annotations

import os
import re
import threading
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path

from . import common
from .common import Problem, child, head, owner, user_folders, walk, windows_root
from .registry import Hive
from system import is_live

LOGS = ("Security", "System", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell%4Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational", "Microsoft-Windows-Windows Defender%4Operational",
        "Microsoft-Windows-TaskScheduler%4Operational", "Microsoft-Windows-WLAN-AutoConfig%4Operational",
        "Microsoft-Windows-Partition%4Diagnostic", "Microsoft-Windows-Bits-Client%4Operational")


_kept = threading.local()


@contextmanager
def one_look():
    """Nine tools ask for the same folders and registry files. Inside this, each of them is read once."""
    before, _kept.seen = getattr(_kept, "seen", None), {}
    try:
        yield
    finally:
        _kept.seen = before


def once(what, fn, *args, **more):
    seen = getattr(_kept, "seen", None)
    if seen is None:
        return fn(*args, **more)
    key = (what, str(args[0]))
    if key not in seen:
        seen[key] = fn(*args, **more)
    return seen[key]


def files_in(folder):
    return once("files", common.files_in, folder)


def everything(folder, limit, depth):
    return once("walk", lambda *a, **k: list(walk(*a, **k)), folder, limit=limit, depth=depth)


class Evidence(defaultdict):
    """{'prefetch': [paths], 'SYSTEM': [Hive], …}"""

    def __init__(self):
        super().__init__(list)
        self.problems, self.drives = [], []

    def hive(self, path, want=None):
        try:
            h = once("hive", Hive, Path(path))
            h.user = owner(path) or f"owner of {Path(path).name}"
            kind = h.kind()
            if kind and (want is None or kind in want):
                self[kind].append(h)
        except Problem as e:
            self.problems.append(str(e))


def classify(path, ev, want=None):
    name, low = path.name, path.name.lower()
    if low.endswith(".pf"):
        ev["prefetch"].append(path)
    elif low.endswith(".lnk"):
        ev["lnk"].append(path)
    elif low.endswith(".automaticdestinations-ms"):
        ev["auto"].append(path)
    elif low.endswith(".customdestinations-ms"):
        ev["custom"].append(path)
    elif low.endswith(".evtx"):
        ev["evtx"].append(path)
    elif re.match(r"\$I[0-9A-Z]{6}(\.|$)", name):
        ev["recycle"].append(path)
    elif low.startswith("setupapi") and low.endswith(".log"):
        ev["setupapi"].append(path)
    elif low.endswith("_history.txt") and ("consolehost" in low or path.parent.name.lower() == "psreadline"):
        ev["typed"].append((path, owner(path) or "somebody"))
    elif low == "activitiescache.db":
        ev["activities"].append(path)
    elif path.suffix.lower() in ("", ".dat", ".hve", ".hive", ".reg", ".bak", ".old", ".sav") and head(path, 4) == b"regf":
        ev.hive(path, want)


def from_drive(root, ev, want=None):
    ev.drives.append(root)
    config = child(root, "Windows", "System32", "config")
    live, me = is_live(root), ""
    if live:  # the files are locked while Windows runs
        from .live import LiveHive
        config = None
        for name in ("SYSTEM", "SOFTWARE", "NTUSER"):
            if want is None or name in want:
                try:
                    h = LiveHive(name)
                    ev[name].append(h)
                except OSError as e:
                    ev.problems.append(f"Windows didn't let me read the {name} part of the registry ({e.strerror}).")
        import getpass
        me = getpass.getuser().lower()
    for name in ("SYSTEM", "SOFTWARE", "SAM"):
        f = child(config, name) if config else None
        if f and (want is None or name in want):
            ev.hive(f)
    f = child(root, "Windows", "AppCompat", "Programs", "Amcache.hve")
    if f and not live and (want is None or "AMCACHE" in want):
        ev.hive(f)
    ev["prefetch"] += [x for x in files_in(child(root, "Windows", "Prefetch")) if x.suffix.lower() == ".pf"]
    logs = {x.name.lower(): x for x in files_in(child(root, "Windows", "System32", "winevt", "Logs"))}
    ev["evtx"] += [logs[n.lower() + ".evtx"] for n in LOGS if n.lower() + ".evtx" in logs]
    ev["setupapi"] += [x for x in files_in(child(root, "Windows", "INF")) if x.name.lower().startswith("setupapi.dev")]
    menu = ("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    ev["startup"] += [(x, "Everyone") for x in files_in(child(root, "ProgramData", *menu)) if x.name.lower() != "desktop.ini"]
    tasks = child(root, "Windows", "System32", "Tasks")
    if tasks:
        ev["tasks"] += [(x, str(x.relative_to(tasks)).replace("/", "\\")) for x in everything(tasks, 3000, 8)]
    history = child(root, "ProgramData", "Microsoft", "Windows Defender", "Scans", "History", "Service", "DetectionHistory")
    if history:
        ev["detections"] += everything(history, 3000, 3)
    for user in user_folders(root):
        ev["startup"] += [(x, user.name) for x in files_in(child(user, "AppData", "Roaming", *menu)) if x.name.lower() != "desktop.ini"]
        ev["typed"] += [(x, user.name) for x in files_in(child(user, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine")) if x.name.lower().endswith("_history.txt")]
        f = child(user, "NTUSER.DAT")
        if f and not (live and (user.name.lower() == me or not os.access(f, os.R_OK))) and (want is None or "NTUSER" in want):
            ev.hive(f)
        recent = child(user, "AppData", "Roaming", "Microsoft", "Windows", "Recent") or child(user, "Recent")
        for x in files_in(recent):
            classify(x, ev, want)
        for sub in ("AutomaticDestinations", "CustomDestinations"):
            for x in files_in(child(recent, sub) if recent else None):
                classify(x, ev, want)
        cdp = child(user, "AppData", "Local", "ConnectedDevicesPlatform")
        for prof in sorted(cdp.iterdir()) if cdp else []:
            for x in files_in(prof) if prof.is_dir() else []:
                classify(x, ev, want)
    for name in ("$Recycle.Bin", "RECYCLER"):
        bin_ = child(root, name)
        for sid in sorted(x for x in bin_.iterdir() if x.is_dir()) if bin_ else []:
            for x in files_in(sid):
                classify(x, ev, want)


def gather(paths, want=None):
    """`want` limits which registry files get opened; everything else is only listed."""
    ev = Evidence()
    for p in map(Path, paths):
        if not p.exists():
            raise Problem(f"{p} isn't there any more.")
        root = windows_root(p)
        if root:
            from_drive(root, ev, want)
        elif p.is_dir():
            for f in everything(p, 60000, 12):
                classify(f, ev, want)
        else:
            classify(p, ev, want)
    return ev


def accounts(ev):
    """{SID: account name} from the registry files at hand."""
    out = {"S-1-5-18": "Windows itself", "S-1-5-19": "Local Service", "S-1-5-20": "Network Service"}
    for h in ev["SOFTWARE"]:
        key = h.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for k in key.subkeys() if key else []:
            path = k.get("ProfileImagePath")
            if k.name.startswith("S-1-5-21") and isinstance(path, str):
                out[k.name] = path.rstrip("\\").split("\\")[-1]
    return out
