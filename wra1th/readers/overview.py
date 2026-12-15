"""PC overview: name, Windows version, accounts, networks, installed programs and what starts by itself."""
from __future__ import annotations

import re
import struct
from datetime import datetime

from .common import Problem, Result, filetime, local_naive, size, unix, win_name
from .gather import accounts, gather
from .programs import log_evidence, unguid

EXPLAIN = {
    "what": "The basics about a Windows PC: what it's called, who uses it, which networks it has been on, what was installed and what starts by itself.",
    "where": "The Windows registry. SYSTEM and SOFTWARE describe the PC, SAM lists its local accounts, and each person has an NTUSER.DAT.",
    "careful": "Installation dates often have no time of day, so they're placed at midnight. Network dates follow the PC's own clock and are shown as if it was "
               "set to your time zone. Passwords aren't read.",
}
RUN = "Microsoft\\Windows\\CurrentVersion\\Run"


def systemtime(d):
    if isinstance(d, bytes) and len(d) >= 16:
        y, m, _, day, h, mi, s, _ = struct.unpack("<8H", d[:16])
        return local_naive(y, m, day, h, mi, s)
    return None


def run(paths, progress=None):
    ev = gather(paths, {"SYSTEM", "SOFTWARE", "SAM", "NTUSER"})
    if not any(ev[k] for k in ("SYSTEM", "SOFTWARE", "SAM", "NTUSER")):
        raise Problem("I need at least one of the registry files SYSTEM, SOFTWARE or SAM (in C:\\Windows\\System32\\config) or a person's NTUSER.DAT.")
    res = Result("overview", "PC overview", unit="records", group="Names", explain=EXPLAIN, undated="No date",
                 undated_why="These are settings. The registry doesn't say when each one was made.")
    res.kind("system", "Windows itself", "power", "c")
    res.kind("account", "Account", "user", "a")
    res.kind("network", "Network", "wifi", "b")
    res.kind("install", "Program installed", "download")
    res.kind("auto", "Starts by itself", "reload")
    names, odd = accounts(ev), []
    for h in ev["SYSTEM"]:
        cs = h.control_set()
        get = lambda path, v: (lambda k: k.get(v) if k else None)(cs.sub(path))
        res.fact("Computer name", get("Control\\ComputerName\\ComputerName", "ComputerName"))
        res.fact("Time zone", get("Control\\TimeZoneInformation", "TimeZoneKeyName") or get("Control\\TimeZoneInformation", "StandardName"))
        res.fact("Domain", get("Services\\Tcpip\\Parameters", "Domain"))
        off = get("Control\\Windows", "ShutdownTime")
        if isinstance(off, bytes) and len(off) >= 8:
            res.add(filetime(struct.unpack_from("<Q", off)[0]), "system", "Last proper shutdown", "", "Windows", source="SYSTEM")
        nics = cs.sub("Services\\Tcpip\\Parameters\\Interfaces")
        for k in nics.subkeys() if nics else []:
            v = k.values()
            ip = v.get("DhcpIPAddress") or (v.get("IPAddress") or [""])[0]
            if ip and ip != "0.0.0.0":
                res.add(unix(v["LeaseObtainedTime"]) if isinstance(v.get("LeaseObtainedTime"), int) else None, "network", f"Address {ip}", f"from {v.get('DhcpServer')}" if v.get("DhcpServer") not in (None, "", "255.255.255.255") else "", "Network cards", source="SYSTEM",
                        fields=[("Address", ip), ("Given by", v.get("DhcpServer")), ("Domain", v.get("DhcpDomain") or v.get("Domain"))], raw=[("Network card", k.name)])
    for h in ev["SOFTWARE"]:
        k = h.key("Microsoft\\Windows NT\\CurrentVersion")
        v = k.values() if k else {}
        build = str(v.get("CurrentBuild") or v.get("CurrentBuildNumber") or "")
        name = v.get("ProductName") or "Windows"
        if build.isdigit() and int(build) >= 22000:
            name = name.replace("Windows 10", "Windows 11")  # Microsoft never updated this text
        res.fact("Windows", " ".join(x for x in (name, v.get("DisplayVersion") or v.get("ReleaseId") or v.get("CSDVersion"), f"(build {build})" if build else "") if x))
        res.fact("Registered to", v.get("RegisteredOwner"))
        if isinstance(v.get("InstallDate"), int):
            res.add(unix(v["InstallDate"]), "system", f"{name} installed", "or last big upgrade", "Windows", source="SOFTWARE")
        key = h.key("Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles")
        for p in key.subkeys() if key else []:
            v = p.values()
            kind = {6: "cable", 23: "VPN", 71: "Wi-Fi", 243: "mobile"}.get(v.get("NameType"), "")
            f = [("Network", v.get("ProfileName")), ("Type", kind), ("Seen as", {0: "Public", 1: "Private", 2: "Company network"}.get(v.get("Category")))]
            for what, t in (("First connected", systemtime(v.get("DateCreated"))), ("Last connected", systemtime(v.get("DateLastConnected")))):
                if t:
                    res.add(t, "network", v.get("ProfileName") or "Unnamed network", f"{what}{', ' + kind if kind else ''}", v.get("ProfileName") or "", source="SOFTWARE", fields=f + [("Clock", "The PC's own clock")], raw=[("Profile", p.name)])
        key = h.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for p in key.subkeys() if key else []:
            if p.name.startswith("S-1-5-21") and not ev["SAM"] or p.name.startswith("S-1-5-21") and names.get(p.name):
                path = p.get("ProfileImagePath") or ""
                res.add(p.written, "account", names.get(p.name, p.name), "has a home folder on this PC", names.get(p.name, ""), source="SOFTWARE",
                        fields=[("Home folder", path), ("Time means", "Last time Windows updated the profile, usually a login or logout")], raw=[("SID", p.name)])
        for base in ("Microsoft\\Windows\\CurrentVersion\\Uninstall", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"):
            programs(res, h.key(base), "Everyone")
        for base in (RUN, RUN + "Once", "Wow6432Node\\" + RUN, "Wow6432Node\\" + RUN + "Once"):
            autostart(res, h.key(base), "Everyone", odd)
    for h in ev["NTUSER"]:
        programs(res, h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"), h.user)
        autostart(res, h.key("Software\\" + RUN), h.user, odd)
        autostart(res, h.key("Software\\" + RUN + "Once"), h.user, odd)
    for h in ev["SAM"]:
        sam(res, h)
    if not res.events and not res.facts:
        raise Problem("The registry files are readable, but hold none of the information this tool looks for.")
    log_evidence(res, ev, (), ("SYSTEM", "SOFTWARE", "SAM", "NTUSER"))
    if odd:
        res.note("Starts from an unusual place", "Starts by itself from a temporary or user folder, or through a script. Some normal programs do this, and so does malware.", odd)
    return res


def programs(res, key, who):
    for k in key.subkeys() if key else []:
        v = k.values()
        name, made = v.get("DisplayName"), str(v.get("InstallDate") or "")
        if not isinstance(name, str) or not name or v.get("SystemComponent") == 1 or v.get("ParentKeyName"):
            continue
        m = re.match(r"(\d{4})(\d\d)(\d\d)$", made)
        t = local_naive(*map(int, m.groups())) if m else k.written
        n = v.get("EstimatedSize")
        res.add(t, "install", name, " ".join(str(x) for x in (v.get("DisplayVersion"), "by", v.get("Publisher")) if x) if v.get("Publisher") else str(v.get("DisplayVersion") or ""), str(v.get("Publisher") or "Unknown maker"),
                size(n * 1024) if isinstance(n, int) else "", source="Installed programs",
                fields=[("Program", name), ("Version", v.get("DisplayVersion")), ("Maker", v.get("Publisher")), ("Folder", v.get("InstallLocation")), ("Installed for", who),
                        ("Time means", "Installation day, without a time" if m else "When its registry entry last changed")], raw=[("Registry key", k.name)])


def autostart(res, key, who, odd):
    for name, cmd in (key.values() if key else {}).items():
        if not isinstance(cmd, str) or not cmd:
            continue
        e = res.add(None, "auto", name or win_name(cmd), cmd, who, source="Autostart",
                    fields=[("Command", cmd), ("Starts for", who), ("Once only", "Yes" if key.name.lower() == "runonce" else "")], raw=[("Registry key", key.name)])
        if re.search(r"(?i)\\(temp|downloads|public|perflogs)\\|powershell|wscript|cscript|mshta|cmd(\.exe)?\"?\s+/|\.(vbs|js|bat|ps1|hta)\b", cmd):
            odd.append(e)


def sam(res, h):
    """Local accounts. Only names and dates are read, never password data."""
    users = h.key("SAM\\Domains\\Account\\Users")
    for k in users.subkeys() if users else []:
        if not re.match(r"[0-9A-Fa-f]{8}$", k.name):
            continue
        f, v = k.get("F"), k.get("V")
        if not isinstance(f, bytes) or not isinstance(v, bytes) or len(f) < 68 or len(v) < 0xCC:
            continue
        text = lambda at: (lambda off, n: v[0xCC + off:0xCC + off + n].decode("utf-16-le", "replace"))(*struct.unpack_from("<II", v, at))
        name, full, note = text(0x0C), text(0x18), text(0x24)
        login, changed, failed = (filetime(struct.unpack_from("<Q", f, at)[0]) for at in (8, 24, 40))
        flags, bad, times = struct.unpack_from("<H", f, 56)[0], struct.unpack_from("<H", f, 64)[0], struct.unpack_from("<H", f, 66)[0]
        fields = [("Account", name), ("Full name", full), ("Note", note), ("Logins", times), ("Failed in a row", bad or ""), ("Turned off", "Yes" if flags & 1 else "No"),
                  ("Needs a password", "No" if flags & 4 else "Yes")]
        raw = [("Account number", int(k.name, 16))]
        any_ = False
        for t, what in ((login, "Last login"), (changed, "Password last changed"), (failed, "Last failed login")):
            if t:
                any_ = True
                res.add(t, "account", name, what, name, f"{times} logins" if what == "Last login" else "", source="SAM", fields=fields, raw=raw)
        if not any_:
            res.add(None, "account", name, "never signed in", name, source="SAM", fields=fields, raw=raw)
