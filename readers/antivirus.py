"""Antivirus: what Windows Defender found, what it was told to ignore, and whether it was switched off."""
from __future__ import annotations

import re

from .common import Problem, Result, unix, win_name
from .gather import gather

EXPLAIN = {
    "what": "What Windows' own antivirus found on this PC, which files and folders it was told to skip, and whether somebody turned it off.",
    "where": "The history is in C:\\ProgramData\\Microsoft\\Windows Defender. The settings are in the SOFTWARE part of the registry. Both need administrator rights.",
    "careful": "An exception isn't proof of anything: games and developer tools are often excepted. A found threat may have been stopped before it did anything.",
}
THREAT = re.compile(r"^[A-Z][A-Za-z]+:[A-Za-z0-9_]+/[\w.!\-]+$")


def run(paths, progress=None):
    ev = gather(paths, {"SOFTWARE"})
    res = Result("antivirus", "Antivirus", unit="records", group="Threats", explain=EXPLAIN, undated="No date", undated_why="Settings don't say when they were made.")
    res.kind("found", "Threat found", "alert", "b")
    res.kind("skip", "Told to ignore", "lock", "a")
    res.kind("off", "Protection turned off", "power", "b")
    for f in ev["detections"]:
        d = strings(f)
        name = next((x for x in d if THREAT.match(x)), "")
        if not name:
            continue
        at = [d[i + 1] for i, x in enumerate(d[:-1]) if x.lower() in ("file", "containerfile", "process", "regkey", "webfile", "amsi")]
        path = next((x for x in at if "\\" in x), at[0] if at else "")
        who = next((x for x in d if re.match(r"^[^\\/:]+\\[^\\/:]+$", x) and "authority" not in x.lower()), "")
        res.add(unix(f.stat().st_mtime), "found", name, path, name, win_name(path), source="Defender history", fields=[("Threat", name), ("Where", path), ("Account", who), ("Time means", "When Defender wrote it down")], raw=[("Record", f.name)])
    for h in ev["SOFTWARE"]:
        for base, where in (("Microsoft\\Windows Defender", "in the settings"), ("Policies\\Microsoft\\Windows Defender", "by a rule for the whole PC")):
            for part, word in (("Paths", "folder or file"), ("Processes", "program"), ("Extensions", "type of file")):
                k = h.key(f"{base}\\Exclusions\\{part}")
                for v in k.values() if k else {}:
                    if v:
                        res.add(k.written, "skip", v, f"Defender never checks this {word}", "Exceptions", source="Defender settings", fields=[("Ignored", v), ("Type", word), ("Set", where), ("Time means", "When this list last changed")])
            for sub, value, text in (("Real-Time Protection", "DisableRealtimeMonitoring", "Live protection is off"), ("", "DisableAntiSpyware", "Defender is turned off"), ("Real-Time Protection", "DisableBehaviorMonitoring", "Behaviour checks are off")):
                k = h.key(f"{base}\\{sub}" if sub else base)
                if k and k.get(value) == 1:
                    res.add(k.written, "off", text, where, "Settings", source="Defender settings", fields=[("Setting", value), ("Set", where), ("Time means", "When these settings last changed")])
    if not res.events:
        raise Problem("No threats, exceptions or switched-off protection.")
    return res


def strings(f):
    try:
        d = f.read_bytes()[:200000]
    except OSError:
        return []
    return [m.group().decode("utf-16-le", "replace").strip() for m in re.finditer(rb"(?:[\x20-\x7e\xa0-\xff]\x00|[\x00-\xff][\x01-\x05]){3,400}", d)]
