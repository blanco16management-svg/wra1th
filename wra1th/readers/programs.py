"""Programs run: Prefetch, UserAssist, BAM, Amcache, the compatibility cache and Windows Timeline."""
from __future__ import annotations

import codecs
import json
import re
import struct

from . import prefetch
from .common import Problem, Result, ahead, count, filetime, size, span, sqlite_copy, rows, unix, win_name
from .gather import accounts, gather

EXPLAIN = {
    "what": "Programs that were started on this PC, when, how often and by whom.",
    "where": "Prefetch (C:\\Windows\\Prefetch) helps Windows start programs faster and logs the last eight starts. UserAssist, in each "
             "person's NTUSER.DAT, counts what was opened from the Start menu and desktop. BAM, in SYSTEM, has the last start per "
             "account. Amcache and the compatibility cache list programs Windows has come across.",
    "careful": "“Started” is solid. “Noted by Windows” only means the file was there and Windows looked at it, not that anybody ran it. "
               "Prefetch is often turned off on servers, and it doesn't say which account was used.",
}

FOLDERS = {
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "C:\\Windows", "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "C:\\Windows\\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "C:\\Windows\\SysWOW64", "{6D809377-6AF0-444B-8957-A3773F02200E}": "C:\\Program Files",
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": "C:\\Program Files", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "C:\\Program Files (x86)",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "Start menu (everyone)", "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "Start menu",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "Pinned", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "Desktop",
    "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads",
}
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe", "explorer.exe",
                "taskhostw.exe", "spoolsv.exe", "conhost.exe", "dllhost.exe", "rundll32.exe", "taskhost.exe"}
REMOTE = {"psexec", "psexesvc", "mimikatz", "procdump", "nc", "ncat", "netcat", "nmap", "wce", "pwdump", "fgdump", "plink", "lazagne",
          "rubeus", "sharphound", "cobaltstrike", "ngrok", "chisel", "meterpreter"}
WIPERS = {"ccleaner", "ccleaner64", "sdelete", "sdelete64", "bleachbit", "eraser", "wiper", "cipher", "privazer"}


def unguid(path):
    m = re.match(r"(\{[0-9A-Fa-f-]{36}\})(.*)", path)
    return FOLDERS.get(m.group(1).upper(), m.group(1)) + m.group(2) if m else path


def drop_volume(path):
    return re.sub(r"^\\(VOLUME\{[^}]*\}|DEVICE\\HARDDISKVOLUME\d+)", "", path, flags=re.I)


def run(paths, progress=None):
    ev = gather(paths, {"SYSTEM", "SOFTWARE", "NTUSER", "AMCACHE"})
    res = Result("programs", "Programs run", unit="records", group="Programs", explain=EXPLAIN, undated="No start time",
                 undated_why="Windows knew these programs but didn't record when, or whether, they were started.")
    res.kind("run", "Started", "app", "a")
    res.kind("used", "In use", "clock", "c")
    res.kind("counted", "Opened by a person", "user", "b")
    res.kind("seen", "Noted by Windows", "file", dim=True)
    names, programs = accounts(ev), []
    for i, (f, p) in enumerate(ahead(unpacked, ev["prefetch"])):
        if progress and i % 10 == 0:
            progress(i / max(1, len(ev["prefetch"])), "Reading Prefetch…")
        if isinstance(p, str):
            res.warn(p)
            continue
        full = drop_volume(p["full"])
        loaded = [drop_volume(x) for x in p["files"]]
        for n, t in enumerate(p["times"] or [None]):
            e = res.add(t, "run", p["name"], full or "folder not recorded", p["name"].lower(), count(p["runs"], "start") if n == 0 else "", source="Prefetch",
                        fields=[("Program", full), ("Started", f"{count(p['runs'], 'time')} in all"),
                                ("This start", "The latest one" if n == 0 else f"Number {n + 1}, counting back"),
                                ("Drive", ", ".join(f"serial {v['serial']}" for v in p["volumes"]))],
                        raw=[("File", f.name), ("Path hash", p["hash"]), ("Format version", p["version"])],
                        body="Files it loaded in its first seconds:\n" + "\n".join(loaded[:250]) if n == 0 and loaded else None)
            programs.append((e, p["name"].lower(), full.lower()))
    for h in ev["NTUSER"]:
        userassist(res, h, programs)
    for h in ev["SYSTEM"]:
        bam(res, h, names, programs)
        shimcache(res, h)
    for h in ev["AMCACHE"]:
        amcache(res, h, programs)
    for f in ev["activities"]:
        activities(res, f, programs)
    if not res.events:
        raise Problem("No traces of programs in there. I look for Prefetch files (.pf), and the registry files SYSTEM, NTUSER.DAT and Amcache.hve.")
    log_evidence(res, ev, ("prefetch", "activities"), ("SYSTEM", "NTUSER", "AMCACHE"))
    odd = [e for e, n, full in programs if n in SYSTEM_NAMES and full and not re.search(r"\\windows\\(system32|syswow64|winsxs|explorer\.exe|servicing)", full)]
    temp = [e for e, n, full in programs if re.search(r"\\(temp|downloads|\$recycle\.bin|perflogs|public)\\", full)]
    far = [e for e, n, full in programs if re.sub(r"(\.exe)?$", "", n) in REMOTE]
    wipe = [e for e, n, full in programs if re.sub(r"(\.exe)?$", "", n) in WIPERS]
    if odd:
        res.note("System name, wrong folder", "Called like a part of Windows but not in a Windows folder. Malware likes to hide this way.", odd)
    if far:
        res.note("Tools for taking over PCs", "Used by administrators and penetration testers, and also by attackers.", far)
    if wipe:
        res.note("Clean-up tools", "Programs that erase traces or files.", wipe)
    if temp:
        res.note("Started from a temporary or download folder", "Normal for installers. Worth a look for anything else.", temp)
    return res


def unpacked(f):
    """(file, what it says), or words for what's wrong with it."""
    try:
        return f, prefetch.parse(f)
    except (Problem, struct.error) as e:
        return f, str(e) if isinstance(e, Problem) else f"{f.name} is damaged."


def log_evidence(res, ev, lists, hives):
    for k in hives:
        for h in ev[k]:
            res.file(h.path, label=h.path.name + (f" ({h.user})" if k in ("NTUSER", "USRCLASS") and not h.user.startswith("owner of") else ""))
            if h.dirty:
                res.warn(f"{h.path.name} was saved while Windows was running. The newest changes may still be in its .LOG files, which aren't read.")
    for k in lists:
        if len(ev[k]) > 40 and ev[k]:
            res.evidence.append({"name": f"{len(ev[k])} files in {ev[k][0].parent.name}", "path": str(ev[k][0].parent) + "/", "size": "", "sha256": "", "modified": None})
        else:
            for f in ev[k]:
                res.file(f)
    for p in ev.problems:
        res.warn(p)


def userassist(res, h, programs):
    root = h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist")
    for k in root.subkeys() if root else []:
        c = k.sub("Count")
        for enc, d in (c.values() if c else {}).items():
            name = codecs.decode(enc, "rot13")
            if not isinstance(d, bytes) or name.startswith("UEME_CTL") or name == "UEME_RUNPATH":
                continue
            focus = None
            if len(d) >= 68:
                runs, _, focus = struct.unpack_from("<III", d, 4)
                t = filetime(struct.unpack_from("<Q", d, 60)[0])
            elif len(d) >= 16:
                runs, t = max(0, struct.unpack_from("<I", d, 4)[0] - 5), filetime(struct.unpack_from("<Q", d, 8)[0])
            else:
                continue
            path = unguid(re.sub(r"^UEME_RUN(PATH|PIDL|CPL):", "", name))
            if not runs and not t:
                continue
            e = res.add(t, "counted", re.sub(r"\.lnk$", "", win_name(path), flags=re.I), path, win_name(path).lower(), count(runs, "start") if runs else "", source="UserAssist",
                        fields=[("Program", path), ("Opened", f"{count(runs, 'time')} by this person" if runs else "Never counted as opened"),
                                ("In front for", span(focus * 1000) if focus else ""), ("Account", h.user), ("Time means", "Last time it was opened")],
                        raw=[("Value name", enc)])
            programs.append((e, win_name(path).lower(), path.lower()))


def bam(res, h, names, programs):
    cs = h.control_set()
    for svc in ("bam", "dam"):
        for base in (f"Services\\{svc}\\State\\UserSettings", f"Services\\{svc}\\UserSettings"):
            key = cs.sub(base) if cs else None
            for sid in key.subkeys() if key else []:
                for name, d in sid.values().items():
                    if isinstance(d, bytes) and len(d) >= 8 and ("\\" in name or "." in name):
                        path, t = drop_volume(name), filetime(struct.unpack_from("<Q", d)[0])
                        if t:
                            e = res.add(t, "run", win_name(path), path, win_name(path).lower(), source="BAM",
                                        fields=[("Program", path), ("Account", names.get(sid.name, sid.name)), ("Time means", "Last time it ran")], raw=[("Key", f"{base}\\{sid.name}")])
                            programs.append((e, win_name(path).lower(), path.lower()))


def shim_entries(d):
    """(path, file modified, marked as run or None) from the AppCompatCache value."""
    sig = struct.unpack_from("<I", d)[0]
    if sig == 0xBADC0FEE:  # Windows 7
        n = struct.unpack_from("<I", d, 4)[0]
        wide = struct.unpack_from("<I", d, 132)[0] == 0
        step = 48 if wide else 32
        for i in range(min(n, 2000)):
            p = 128 + i * step
            if p + step > len(d):
                return
            if wide:
                length, _, _, off, t, flags = struct.unpack_from("<HHIQQI", d, p)
            else:
                length, _, off, t, flags = struct.unpack_from("<HHIQI", d, p)
            yield d[off:off + length].decode("utf-16-le", "replace"), filetime(t), bool(flags & 2)
    elif sig in (0x30, 0x34):  # Windows 10 and 11
        p = sig
        while p + 14 <= len(d) and d[p:p + 4] == b"10ts":
            total, n = struct.unpack_from("<IH", d, p + 8)
            path = d[p + 14:p + 14 + n].decode("utf-16-le", "replace")
            yield path, filetime(struct.unpack_from("<Q", d, p + 14 + n)[0]), None
            p += 12 + total


def shimcache(res, h):
    cs = h.control_set()
    key = cs.sub("Control\\Session Manager\\AppCompatCache") if cs else None
    d = key.get("AppCompatCache") if key else None
    if not isinstance(d, bytes) or len(d) < 64:
        return
    try:
        found = list(shim_entries(d))
    except struct.error:
        found = []
    if not found:
        res.warn("The compatibility cache in SYSTEM is in a format this tool doesn't know (Windows XP or 8), so it was left out.")
    for i, (path, t, ran) in enumerate(found):
        path = re.sub(r"^\\\?\?\\", "", path)
        from .common import iso
        res.add(None, "seen", win_name(path), path, win_name(path).lower(), source="Compatibility cache",
                fields=[("Program", path), ("File last changed", iso(t)), ("Marked as run", None if ran is None else "Yes" if ran else "No"),
                        ("Position", f"{i + 1} of {len(found)}, newest first")])


def amcache(res, h, programs):
    def put(path, t, sha, fields, source="Amcache"):
        e = res.add(t, "seen", win_name(path), path, win_name(path).lower(), source=source,
                    fields=[("Program", path), *fields, ("SHA-1", sha[4:] if sha and sha.startswith("0000") else sha), ("Time means", "When Windows added it to its list")])
        programs.append((e, win_name(path).lower(), path.lower()))

    key = h.key("Root\\InventoryApplicationFile")
    for k in key.subkeys() if key else []:
        v = k.values()
        path = v.get("LowerCaseLongPath") or v.get("Name") or ""
        if path.lower().endswith((".dll", ".sys", ".mui")):
            continue
        n = v.get("Size")
        put(path, k.written, v.get("FileId", ""), [("Maker", v.get("Publisher")), ("Product", v.get("ProductName")), ("Version", v.get("Version")),
                                                  ("Built", v.get("LinkDate")), ("Size", size(n) if isinstance(n, int) else "")])
    key = h.key("Root\\File")
    for vol in key.subkeys() if key else []:
        for k in vol.subkeys():
            v = k.values()
            path = v.get("15")
            if not isinstance(path, str) or path.lower().endswith((".dll", ".sys", ".mui")):
                continue
            n = v.get("6")
            put(path, k.written, v.get("101", ""), [("Maker", v.get("1")), ("Product", v.get("0")), ("Version", v.get("5")), ("Size", size(n) if isinstance(n, int) else "")])


def activities(res, path, programs):
    with sqlite_copy(path) as con:
        for a in rows(con, "Activity", ["AppId", "ActivityType", "Payload", "StartTime", "EndTime", "Id"]):
            if a.ActivityType not in (5, 6):
                continue
            try:
                apps, info = json.loads(a.AppId or "[]"), json.loads(a.Payload if isinstance(a.Payload, str) else (a.Payload or b"{}").decode("utf-8", "replace"))
            except ValueError:
                continue
            app = unguid(next((x.get("application", "") for x in apps if x.get("platform") in ("x_exe_path", "windows_win32", "windows_universal")), ""))
            doc = info.get("displayText") or ""
            start, end = unix(a.StartTime), unix(a.EndTime)
            name = win_name(app) or info.get("appDisplayName") or "Unknown program"
            if "!" in name:  # store apps: maker.name_code!entry
                name = info.get("appDisplayName") or name.split("_")[0]
            e = res.add(start, "used" if a.ActivityType == 6 else "run", name, doc or app, name.lower(), span(end - start) if start and end and end > start else "",
                        source="Windows Timeline", fields=[("Program", app), ("Opened", doc), ("File", info.get("description") or info.get("contentUri")),
                                                          ("In use for", span(end - start) if start and end else ""), ("Computer's time zone", info.get("userTimezone"))])
            programs.append((e, name.lower(), app.lower()))
