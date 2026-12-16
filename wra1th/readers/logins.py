"""Logins and events: the Windows event logs, translated."""
from __future__ import annotations

import re
import struct
from collections import Counter, defaultdict

from . import evtx
from .common import Problem, Result, count
from .gather import accounts, gather
from .programs import log_evidence

EXPLAIN = {
    "what": "Who signed in and when, when the PC was on, and what changed: new accounts, installed services, deleted logs, virus alerts.",
    "where": "Windows writes event logs to C:\\Windows\\System32\\winevt\\Logs. Logins are in Security.evtx, starts and stops in System.evtx, "
             "and many parts of Windows have a log of their own.",
    "careful": "Logs have a fixed size, so the oldest events are overwritten. Windows signs in to itself hundreds of times a day; those logins are "
               "counted but left out here. A login “over the network” is usually another PC opening a shared folder.",
}

LOGON = {"2": "at the keyboard", "3": "over the network", "4": "by a scheduled task", "5": "by a service", "7": "by unlocking the screen",
         "8": "over the network, password in plain text", "9": "with other credentials", "10": "over Remote Desktop",
         "11": "at the keyboard, without contact with the server", "12": "over Remote Desktop, without contact with the server", "13": "by unlocking the screen"}
WHY = {"0xc0000064": "no such account", "0xc000006a": "wrong password", "0xc0000234": "account locked", "0xc0000072": "account disabled",
       "0xc000006f": "outside allowed hours", "0xc0000070": "not allowed from that computer", "0xc0000193": "account expired",
       "0xc0000071": "password expired", "0xc0000133": "clocks too far apart", "0xc0000224": "password must be changed", "0xc000015b": "login type not allowed"}
# Which part of Windows writes what: {its name: (who reads it below, the numbers that mean something)}. Everything else is only counted, unless you open a single log.
HANDLERS = {
    "Microsoft-Windows-Security-Auditing": ("security", {4616, 4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4699, 4702, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4738, 4740, 4756, 4757, 4767, 4781, 4800, 4801}),
    "Microsoft-Windows-Eventlog": ("eventlog", {104, 1102}), "EventLog": ("power", {6005, 6006, 6008}), "Eventlog": ("power", {6005, 6006, 6008}),
    "Microsoft-Windows-Kernel-Power": ("kernel", {42}), "Microsoft-Windows-Power-Troubleshooter": ("kernel", {1, 42}), "User32": ("user32", {1074}), "USER32": ("user32", {1074}),
    "Service Control Manager": ("service", {7045}), "Microsoft-Windows-TerminalServices-LocalSessionManager": ("session", {21, 23, 24, 25, 1149}),
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager": ("session", {21, 23, 24, 25, 1149}), "Microsoft-Windows-Windows Defender": ("defender", {1006, 1007, 1013, 1116, 1117, 5001, 5010, 5012}),
    "Microsoft-Windows-PowerShell": ("powershell", {4104}), "Microsoft-Windows-TaskScheduler": ("task", {106, 140, 141}), "Microsoft-Windows-WLAN-AutoConfig": ("wifi", {8001, 8003}),
    "Microsoft-Windows-Partition": ("disk", {1006}), "Microsoft-Windows-UserPnp": ("driver", {20001}), "MsiInstaller": ("msi", {1033, 1034, 11707, 11724}),
}
MACHINE = {"system", "local service", "network service", "anonymous logon", "-", "", "iusr"}


def is_machine(name):
    n = (name or "").lower()
    return n in MACHINE or n.endswith("$") or re.match(r"(dwm|umfd)-\d+$", n) is not None


MATTERS = {who: numbers for who, (_, numbers) in HANDLERS.items()}


def run(paths, progress=None, since=None):
    """since: only events after this moment."""
    ev = gather(paths, {"SOFTWARE"})
    if not ev["evtx"]:
        raise Problem("No event logs in there. I look for .evtx files, such as Security.evtx and System.evtx.")
    res = Result("logins", "Logins and events", unit="events", group="Accounts and services", explain=EXPLAIN)
    for args in (("login", "Signed in", "login", "a"), ("fail", "Failed login", "lock", "b"), ("logout", "Signed out", "logout"),
                 ("power", "PC on or off", "power", "c"), ("account", "Account changed", "user"), ("install", "Service or program", "gear"),
                 ("task", "Scheduled task", "clock"), ("alert", "Security alert", "alert"), ("script", "Command or script", "text"), ("device", "Device", "usb"),
                 ("net", "Network", "wifi"), ("clock", "Clock changed", "clock")):
        res.kind(*args)
    res.kind("other", "Other event", "file", dim=True)
    names, skipped, others = accounts(ev), Counter(), []
    flags = defaultdict(list)
    ctx = Ctx(res, names, flags, skipped, others)
    damaged = routine = 0
    loose = not ev.drives and len(ev["evtx"]) <= 3
    for i, f in enumerate(ev["evtx"]):
        step = lambda x: progress((i + x) / len(ev["evtx"]), f"Reading {f.name}…") if progress else None
        step(0)
        seen = set()
        try:
            for e in evtx.events(f, step, None if loose else MATTERS, since):
                if e["record"] in seen:
                    continue  # the same record left over in an old block
                seen.add(e["record"])
                if e["data"] is None:
                    routine += 1
                else:
                    ctx.handle(e, f.name)
            damaged += evtx.events.damaged
        except Problem as p:
            if len(ev["evtx"]) == 1:
                raise
            res.warn(str(p))
    ctx.finish()
    if loose and len(others) <= 20000:
        for e, src in others:
            ctx.other(e, src)
    elif others or routine:
        res.fact("Left out", f"{count(len(others) + routine, 'technical event')} without special meaning. Open a single log file to see everything in it")
    if skipped:
        res.fact("Left out", f"{count(sum(skipped.values()), 'routine event')} where Windows signed in to itself")
    if damaged:
        res.warn(f"{count(damaged, 'damaged record')} couldn't be read.")
    log_evidence(res, ev, ("evtx",), ())
    notes(res, flags)
    if not res.events:
        raise Problem("The logs are readable, but they hold no events worth showing.")
    return res


def notes(res, flags):
    fails = sorted((e for e in flags["fail"] if e["t"]), key=lambda e: e["t"])
    burst, j = set(), 0
    for i, e in enumerate(fails):
        while e["t"] - fails[j]["t"] > 600 * 10 ** 6:
            j += 1
        if i - j >= 4:
            burst.update(range(j, i + 1))
    if burst:
        res.note("Many failed logins in a row", "Five or more within ten minutes. Somebody forgot a password, or is guessing.", [fails[i] for i in sorted(burst)])
    for key, title, text in (
            ("cleared", "Event logs were erased", "Somebody emptied a log. Windows never does this by itself."),
            ("newuser", "New accounts", "An account was created on this PC."),
            ("admin", "Somebody became administrator", "An account was added to a group with full control."),
            ("remote", "Signed in from another computer", "Over Remote Desktop. The address is in the details."),
            ("service", "Services worth checking", "Installed services that run from a user or temporary folder, or start a command prompt or PowerShell."),
            ("alert", "Antivirus alerts", "Windows Defender found something or was turned off."),
            ("crash", "Switched off without shutting down", "Power cut, crash, or somebody held the power button.")):
        if flags[key]:
            res.note(title, text, flags[key])


class Ctx:
    def __init__(self, res, names, flags, skipped, others):
        self.res, self.names, self.flags, self.skipped, self.others = res, names, flags, skipped, others
        self.later = []  # group changes only carry an account number; the name may turn up further on

    def name(self, sid):
        known = {"500": "Administrator", "501": "Guest", "512": "Domain Admins", "513": "Domain Users", "519": "Enterprise Admins"}
        return self.names.get(sid) or (known.get(sid.rsplit("-", 1)[-1]) if sid.startswith("S-1-5-21-") else None) or sid

    def learn(self, d):
        for side in ("Target", "Subject"):
            sid, who = d.get(f"{side}UserSid") or (d.get("TargetSid") if side == "Target" else None), d.get(f"{side}UserName")
            if sid and who and sid.startswith("S-1-5-21-") and not who.endswith("$"):
                self.names.setdefault(sid, who)

    def finish(self):
        for e, src, d, n, by in self.later:
            member, sid, who = d.get("MemberName", "-"), d.get("MemberSid", ""), d.get("TargetUserName", "")
            member = self.name(sid) if member in ("-", "") else re.sub(r"^CN=([^,]+).*", r"\1", member)
            gsid, joined = d.get("TargetSid", ""), n in (4728, 4732, 4756)
            full = joined and (gsid == "S-1-5-32-544" or gsid.endswith(("-512", "-519")))
            self.add(e, src, "account", f"{member} {'added to' if joined else 'removed from'} {who}", f"by {by}" if by else "", member,
                     [("Account", member), ("Account number", sid), ("Group", who), ("Done by", by)], mark="admin" if full else None)

    def add(self, e, src, kind, title, sub="", group="", extra=(), side="", body=None, mark=None):
        row = self.res.add(e["time"], kind, title, sub, group or e["provider"], side, source=src,
                           fields=[*extra, ("Computer", e["computer"])],
                           raw=[("Event number", e["id"]), ("Record", e["record"]), ("Log", e["channel"]), ("Written by", e["provider"]), *e["data"][:40]], body=body)
        for m in mark if isinstance(mark, (list, tuple)) else [mark] if mark else []:
            self.flags[m].append(row)
        return row

    def other(self, e, src):
        text = ", ".join(v for k, v in e["data"] if k != "Binary")
        self.add(e, src, "other", f"{e['provider'].replace('Microsoft-Windows-', '')} {e['id']}", text[:300], e["provider"].replace("Microsoft-Windows-", ""))

    def handle(self, e, src):
        prov, n, d = e["provider"], e["id"], dict(e["data"])
        fn = getattr(self, HANDLERS[prov][0]) if prov in HANDLERS else None
        if not (fn and fn(e, src, n, d)):
            self.others.append((e, src))

    # ── Security.evtx ──
    def security(self, e, src, n, d):
        who, by = d.get("TargetUserName", ""), d.get("SubjectUserName", "")
        if n in (4624, 4634, 4647, 4672, 4720, 4738, 4648):
            self.learn(d)
        if n == 4781 and d.get("OldTargetUserName") == d.get("NewTargetUserName"):
            return False
        ip = d.get("IpAddress", "")
        ip = "" if ip in ("-", "::1", "127.0.0.1", "") else ip.replace("::ffff:", "")
        pc = "" if d.get("WorkstationName") in ("-", None) or d.get("LogonType") not in ("3", "8", "10", "12") else d["WorkstationName"]
        how = LOGON.get(d.get("LogonType", ""), f"type {d.get('LogonType', '?')}")
        extra = [("Account", f"{d.get('TargetDomainName', '')}\\{who}".strip("\\")), ("How", how if "LogonType" in d else ""), ("From address", ip), ("From computer", pc),
                 ("Program", d.get("ProcessName") if d.get("ProcessName") != "-" else "")]
        if n in (4624, 4634, 4647, 4672):
            if n == 4672 or is_machine(who) or d.get("LogonType") in ("0", "5"):
                self.skipped[n] += 1
            elif n == 4624:
                self.add(e, src, "login", who, how + (f", from {ip or pc}" if ip or pc and pc.lower() not in e["computer"].lower() else ""), who, extra, mark="remote" if d.get("LogonType") in ("10", "12") and ip else None)
            else:
                self.add(e, src, "logout", who, how if n == 4634 else "chose to sign out", who, extra)
        elif n == 4625:
            why = WHY.get(d.get("SubStatus", "").lower()) or WHY.get(d.get("Status", "").lower()) or d.get("Status", "")
            self.add(e, src, "fail", who or "unknown account", f"{why}, {how}" + (f", from {ip or pc}" if ip or pc else ""), who or "unknown account", [("Why", why), *extra], mark="fail")
        elif n == 4648:
            if is_machine(by) and is_machine(who) or is_machine(by) and not ip and "lsass" not in d.get("ProcessName", ""):
                self.skipped[n] += 1
            else:
                self.add(e, src, "login", who, f"{by} used this account's password" + (f" to reach {d.get('TargetServerName')}" if d.get("TargetServerName") not in (None, "-", "localhost") else ""), who, [("Used by", by), *extra])
        elif n in (4720, 4722, 4723, 4724, 4725, 4726, 4740, 4767, 4781):
            words = {4720: "Account created", 4722: "Account turned on", 4723: "Changed own password", 4724: "Password reset by somebody else", 4725: "Account turned off",
                     4726: "Account deleted", 4740: "Account locked after failed logins", 4767: "Account unlocked", 4781: "Account renamed"}[n]
            who = who or d.get("NewTargetUserName", "")
            self.add(e, src, "account", f"{words}: {who}", f"by {by}" if by else "", who, [("Account", who), ("Old name", d.get("OldTargetUserName")), ("Done by", by)], mark="newuser" if n == 4720 else None)
        elif n in (4728, 4732, 4756, 4729, 4733, 4757):
            if d.get("TargetSid", "").endswith("-513"):
                return False  # every new account joins this one
            self.later.append((e, src, d, n, by))
        elif n == 4616:
            if "svchost" in d.get("ProcessName", "").lower() or is_machine(by) and "vmtoolsd" in d.get("ProcessName", "").lower():
                self.skipped[n] += 1
            else:
                self.add(e, src, "clock", "Clock changed", f"from {d.get('PreviousTime', '?')} to {d.get('NewTime', '?')}", by, [("Before", d.get("PreviousTime")), ("After", d.get("NewTime")), ("Done by", by), ("Program", d.get("ProcessName"))])
        elif n == 4688:
            prog = d.get("NewProcessName", "")
            self.add(e, src, "script", prog.split("\\")[-1], d.get("CommandLine") or prog, by, [("Program", prog), ("Command", d.get("CommandLine")), ("Started by", d.get("ParentProcessName")), ("Account", by)])
        elif n == 4697:
            self.install(e, src, d.get("ServiceName", ""), d.get("ServiceFileName", ""), by)
        elif n in (4698, 4699, 4702):
            self.add(e, src, "task", f"Task {({4698: 'created', 4699: 'deleted', 4702: 'changed'})[n]}: {d.get('TaskName', '').strip(chr(92))}", f"by {by}", by, [("Task", d.get("TaskName")), ("Done by", by)], body=d.get("TaskContent") or d.get("TaskContentNew"))
        elif n in (4800, 4801):
            self.add(e, src, "logout" if n == 4800 else "login", who, "locked the screen" if n == 4800 else "unlocked the screen", who, extra)
        else:
            return False
        return True

    def eventlog(self, e, src, n, d):
        if n not in (1102, 104):
            return False
        by, log = d.get("SubjectUserName", ""), d.get("Channel") or e["channel"]
        self.add(e, src, "alert", f"Log erased: {log}", f"by {by}" if by else "", by or "Event logs", [("Log", log), ("Done by", by)], mark="cleared")
        return True

    # ── System.evtx ──
    def power(self, e, src, n, d):
        words = {6005: ("PC started", ""), 6006: ("PC shut down", ""), 6008: ("Switched off without shutting down", "noticed at the next start")}.get(n)
        if not words:
            return False
        self.add(e, src, "power", *words, "Power", [("Went off around", " ".join(v for k, v in e["data"][:2])) if n == 6008 else ("", "")], mark="crash" if n == 6008 else None)
        return True

    def kernel(self, e, src, n, d):
        if e["provider"].endswith("Power-Troubleshooter") and n == 1:
            self.add(e, src, "power", "Woke from sleep", d.get("WakeSourceText", ""), "Power", [("Asleep since", d.get("SleepTime")), ("Woken by", d.get("WakeSourceText"))])
        elif n == 42:
            self.add(e, src, "power", "Went to sleep", "", "Power")
        else:
            return False
        return True

    def user32(self, e, src, n, d):
        if n != 1074:
            return False
        v = [x.strip() for x in (d.get("Value 1") or ", ".join(v for k, v in e["data"] if k != "Binary")).split(",")]
        what, who = (v[4], v[-1]) if len(v) >= 6 else ("restart or shutdown", "")
        who = d.get("param7") or who
        what = d.get("param5") or what
        self.add(e, src, "power", f"Asked to {what}", f"by {who}" if who else "", "Power", [("By", who), ("Program", d.get("param1") or (v[0] if v else "")), ("Reason", d.get("param3"))])
        return True

    def install(self, e, src, name, path, by=""):
        odd = re.search(r"(?i)\\(users|temp|perflogs|public|programdata)\\|powershell|cmd(\.exe)?\s+/|%comspec%|\\admin\$|base64", path)
        self.add(e, src, "install", f"Service installed: {name}", path, name, [("Service", name), ("Program", path), ("Runs as", dict(e["data"]).get("AccountName")), ("Starts", dict(e["data"]).get("StartType")), ("Done by", by or self.name(e["user"]))], mark="service" if odd else None)

    def service(self, e, src, n, d):
        if n != 7045:
            return False
        self.install(e, src, d.get("ServiceName", ""), d.get("ImagePath", ""))
        return True

    def driver(self, e, src, n, d):
        if n != 20001:
            return False
        dev = d.get("DeviceInstanceID", "")
        if not re.match(r"(?i)(USB|USBSTOR|SWD|WPD)", dev):
            return False
        self.add(e, src, "device", "Device installed", dev, "Devices", [("Device", dev), ("Driver", d.get("DriverDescription") or d.get("DriverName"))])
        return True

    def msi(self, e, src, n, d):
        words = {11707: "Program installed", 1033: "Program installed", 11724: "Program removed", 1034: "Program removed"}.get(n)
        if not words:
            return False
        name = next((v for k, v in e["data"] if k != "Binary"), "").split(" -- ")[0].replace("Product: ", "")
        self.add(e, src, "install", f"{words}: {name[:120]}", "", name[:80] or "Programs")
        return True

    # ── logs with a file of their own ──
    def session(self, e, src, n, d):
        who, ip = d.get("User", "") or d.get("Param1", ""), d.get("Address", "") or d.get("Param3", "")
        words = {21: ("login", "signed in"), 23: ("logout", "signed out"), 24: ("logout", "disconnected"), 25: ("login", "came back to an open session"), 1149: ("login", "reached this PC over Remote Desktop")}.get(n)
        if not words or (n == 1149) != e["provider"].endswith("RemoteConnectionManager"):
            return False
        far = ip not in ("", "LOCAL", "lokal", "::1", "127.0.0.1")
        self.add(e, src, words[0], who, words[1] + (f", from {ip}" if far else ""), who.split("\\")[-1], [("Account", who), ("From address", ip)], mark="remote" if far and words[0] == "login" else None)
        return True

    def defender(self, e, src, n, d):
        if n in (1116, 1117, 1006, 1007):
            name = d.get("Threat Name", "something")
            self.add(e, src, "alert", f"{'Found' if n in (1116, 1006) else 'Dealt with'}: {name}", d.get("Path", ""), "Windows Defender", [("Threat", name), ("File", d.get("Path")), ("How serious", d.get("Severity Name")), ("Action", d.get("Action Name")), ("Account", d.get("Detection User") or d.get("User"))], mark="alert")
        elif n in (5001, 5010, 5012):
            self.add(e, src, "alert", "Protection turned off", "", "Windows Defender", mark="alert")
        elif n == 1013:
            self.add(e, src, "alert", "Virus history erased", "", "Windows Defender", mark="alert")
        else:
            return False
        return True

    def powershell(self, e, src, n, d):
        if n != 4104:
            return False
        text = d.get("ScriptBlockText", "")
        self.add(e, src, "script", (text.strip().splitlines() or ["empty script"])[0][:160], d.get("Path", "") or "typed or sent to PowerShell", "PowerShell", [("File", d.get("Path")), ("Part", f"{d.get('MessageNumber')} of {d.get('MessageTotal')}" if d.get("MessageTotal", "1") != "1" else ""), ("Account", self.name(e["user"]))], body=text)
        return True

    def task(self, e, src, n, d):
        words = {106: "created", 140: "changed", 141: "deleted"}.get(n)
        if not words:
            return False
        self.add(e, src, "task", f"Task {words}: {d.get('TaskName', '').strip(chr(92))}", f"by {d.get('UserContext') or d.get('UserName') or '?'}", "Scheduled tasks", [("Task", d.get("TaskName"))])
        return True

    def wifi(self, e, src, n, d):
        if n not in (8001, 8003):
            return False
        ssid = d.get("SSID", "")
        self.add(e, src, "net", f"{'Joined' if n == 8001 else 'Left'} Wi-Fi: {ssid}", "", ssid, [("Network", ssid), ("Access point", d.get("BSSID") if n == 8001 else ""), ("Security", d.get("AuthenticationAlgorithm"))])
        return True

    def disk(self, e, src, n, d):
        if n != 1006:
            return False
        name = " ".join(x for x in (d.get("Manufacturer", "").strip(), d.get("Model", "").strip()) if x) or "Disk"
        gone = d.get("Capacity", "0") in ("0", "0x0")
        self.add(e, src, "device", f"{name} {'removed' if gone else 'connected'}", f"serial {d.get('SerialNumber', '').strip()}" if d.get("SerialNumber", "").strip() else "", name, [("Device", name), ("Serial number", d.get("SerialNumber", "").strip()), ("Size in bytes", d.get("Capacity"))])
        return True
