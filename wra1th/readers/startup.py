"""Starts by itself: services, scheduled tasks, startup folders and the registry's less known places. Malware needs one of these to survive a restart."""
from __future__ import annotations

import html
import re
from datetime import datetime

from . import shortcuts
from .common import Problem, Result, unix, win_name
from .gather import gather
from .programs import log_evidence

EXPLAIN = {
    "what": "Everything that starts without anybody clicking it: services, scheduled tasks, startup folders and a few hidden places in the registry.",
    "where": "Services are in the SYSTEM part of the registry. Tasks are files in C:\\Windows\\System32\\Tasks. Each person has a Startup folder in the Start menu.",
    "careful": "A normal PC has hundreds of these. Parts of Windows itself are marked as background. The time is when the entry last changed, not when it last ran.",
}
WINDOWS_OWN = re.compile(r"(?i)^\W*(\\\?\?\\)?(%systemroot%|%windir%|\\?systemroot|[a-z]:\\windows|system32|syswow64)\\?(system32|syswow64|winsxs|servicing|microsoft\.net|system32\\drivers|immersivecontrolpanel|explorer\.exe)?\\?")
ODD = re.compile(r"(?i)\\(temp|downloads|public|perflogs|\$recycle\.bin)\\|\\appdata\\(local|roaming)\\[^\\]+\.(exe|dll|scr|bat|cmd|vbs|js|ps1)|powershell|pwsh|wscript|cscript|mshta|regsvr32|cmd(\.exe)?\"?\s+/|\.(vbs|js|jse|wsf|bat|cmd|ps1|hta)\b")
START = {0: "With the PC", 1: "With the PC", 2: "By itself", 3: "When something needs it", 4: "Turned off"}
TRIGGERS = {"LogonTrigger": "when somebody signs in", "BootTrigger": "when the PC starts", "CalendarTrigger": "on a schedule", "TimeTrigger": "at a set time", "IdleTrigger": "when the PC is idle",
            "EventTrigger": "when something happens", "RegistrationTrigger": "when it was made", "SessionStateChangeTrigger": "when the screen locks or unlocks", "WnfStateChangeTrigger": "when Windows changes state"}


def run(paths, progress=None):
    ev = gather(paths, {"SYSTEM", "SOFTWARE"})
    res = Result("startup", "Starts by itself", unit="entries", group="Places", explain=EXPLAIN, undated="No date", undated_why="Nobody wrote down when these were added.")
    res.kind("service", "Service", "gear", "a")
    res.kind("task", "Scheduled task", "clock", "b")
    res.kind("folder", "In a Startup folder", "folder", "c")
    res.kind("place", "Hidden starting place", "alert", "b")
    res.kind("own", "Part of Windows", "gear", dim=True)
    odd = []
    for h in ev["SYSTEM"]:
        services(res, h, odd)
    for h in ev["SOFTWARE"]:
        places(res, h, odd)
    for i, (f, name) in enumerate(ev["tasks"]):
        if progress and i % 20 == 0:
            progress(0.3 + 0.6 * i / max(1, len(ev["tasks"])), "Reading scheduled tasks…")
        task(res, f, name, odd)
    for f, who in ev["startup"]:
        target = ""
        if f.suffix.lower() == ".lnk":
            try:
                info = shortcuts.parse_lnk(f.read_bytes()[:1 << 20])
                target = " ".join(str(info[x]) for x in ("path", "args") if info.get(x))
            except Exception:  # a broken shortcut still starts something, so it stays in the list
                target = ""
        e = res.add(unix(f.stat().st_mtime), "folder", re.sub(r"\.lnk$", "", f.name, flags=re.I), target or str(f), who, source="Startup folder", fields=[("Starts", target or str(f)), ("Starts for", who), ("File", str(f)), ("Time means", "When the file last changed")])
        if ODD.search(target or f.name):
            odd.append(e)
    if not res.events:
        raise Problem("Nothing in there that says what starts by itself.")
    if odd:
        res.note("Starts in an unusual way", "Starts by itself from a temporary or personal folder, or through a script. Some normal programs do this, and so does malware.", odd)
    log_evidence(res, ev, (), ("SYSTEM",))
    return res


def services(res, h, odd):
    cs = h.control_set()
    root = cs.sub("Services") if cs else None
    for k in root.subkeys() if root else []:
        v = k.values()
        path, start, kind = v.get("ImagePath"), v.get("Start"), v.get("Type")
        if not isinstance(path, str) or not path or not isinstance(start, int):
            continue
        more = k.sub("Parameters")
        dll = (more.get("ServiceDll") if more else None) or ""
        dll = dll if isinstance(dll, str) else ""
        name = v.get("DisplayName")
        name = name if isinstance(name, str) and name and not name.startswith("@") else k.name
        driver = isinstance(kind, int) and kind in (1, 2, 8)
        own = bool(WINDOWS_OWN.match(path.strip('"')) or re.match(r"(?i)system32\\", path)) and (not dll or bool(WINDOWS_OWN.match(dll)))
        strange = bool(ODD.search(path + " " + dll))
        if start == 4 and not strange:
            continue
        e = res.add(k.written, "own" if own and not strange else "service", name, dll or path, "Drivers" if driver else "Services", source="Services",
                    fields=[("Name", name), ("Program", path), ("Loads", dll), ("Starts", START.get(start, str(start))), ("Runs as", v.get("ObjectName")), ("Type", "Driver" if driver else "Program"), ("About", v.get("Description") if not str(v.get("Description") or "@").startswith("@") else ""), ("Time means", "When the entry last changed")],
                    raw=[("Registry key", f"Services\\{k.name}")])
        if strange:
            odd.append(e)


def places(res, h, odd):
    nt = h.key("Microsoft\\Windows NT\\CurrentVersion\\Winlogon")
    for value, normal in (("Shell", r"(?i)^\s*explorer\.exe\s*$"), ("Userinit", r"(?i)^\s*(\S*\\)?userinit\.exe\s*,?\s*$")):
        v = nt.get(value) if nt else None
        if isinstance(v, str) and v and not re.match(normal, v):
            odd.append(res.add(nt.written, "place", f"Runs at every sign-in ({value})", v, "Sign-in", source="Registry", fields=[("Runs", v), ("Normally", "explorer.exe" if value == "Shell" else "userinit.exe")], raw=[("Registry key", "Winlogon")]))
    img = h.key("Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options")
    for k in img.subkeys() if img else []:
        v = k.get("Debugger")
        if isinstance(v, str) and v:
            odd.append(res.add(k.written, "place", f"Something else starts instead of {k.name}", v, "Replaced programs", source="Registry", fields=[("Program", k.name), ("Starts instead", v)], raw=[("Registry key", "Image File Execution Options")]))
    win = h.key("Microsoft\\Windows NT\\CurrentVersion\\Windows")
    v = win.get("AppInit_DLLs") if win else None
    if isinstance(v, str) and v.strip() and win.get("LoadAppInit_DLLs"):
        odd.append(res.add(win.written, "place", "Loaded into every program", v, "Sign-in", source="Registry", fields=[("Loads", v)], raw=[("Registry key", "AppInit_DLLs")]))


def task(res, f, name, odd):
    try:
        raw = f.read_bytes()[:400000]
    except OSError:
        return
    text = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
    if "<Task" not in text:
        return
    get = lambda tag, t=text: html.unescape(m[1].strip()) if (m := re.search(rf"<{tag}>([^<]*)</{tag}>", t)) else ""
    runs = [(get("Command", x), get("Arguments", x)) for x in re.findall(r"<Exec[ >].*?</Exec>", text, re.S)]
    what = "; ".join(" ".join(x for x in r if x) for r in runs)
    when = ", ".join(dict.fromkeys(v for k, v in TRIGGERS.items() if f"<{k}" in text))
    made = None
    try:
        made = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+|Z$", r"\1", get("Date"))).timestamp()
    except (ValueError, OverflowError, OSError):
        pass
    own = name.lower().startswith("microsoft\\") and all(not c or WINDOWS_OWN.match(c.strip('"')) for c, _ in runs)
    strange = bool(ODD.search(what)) and not own
    e = res.add(unix(made or f.stat().st_mtime), "own" if own else "task", win_name(name), what or "runs a part of Windows", "Scheduled tasks", source="Scheduled tasks",
                fields=[("Task", name), ("Runs", what), ("Starts", when), ("Made by", get("Author")), ("Runs as", get("UserId")), ("Turned off", "Yes" if re.search(r"<Settings>.*<Enabled>false</Enabled>", text, re.S) else ""), ("Hidden", "Yes" if "<Hidden>true</Hidden>" in text else ""), ("Time means", "When the task was made" if made else "When its file last changed")])
    if strange:
        odd.append(e)
