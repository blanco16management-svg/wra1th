"""Memory dump: what was running on a Windows PC at one moment. The heavy lifting is done by Volatility 3."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
from calendar import timegm
from datetime import datetime
from pathlib import Path

from tui import STATE_DIR
from .common import Problem, Result, count, head, win_name

OLD = [Path.home() / ".config" / n for n in ("wraith", "forensic")]  # where it was installed before this tool was called WRA1TH
HOME = next((d for d in (STATE_DIR, *OLD) if (d / "volatility").is_dir()), STATE_DIR)
VOL = HOME / "volatility" / ("Scripts/vol.exe" if os.name == "nt" else "bin/vol")
EXPLAIN = {
    "what": "The programs, connections and services that were active in the moment the memory was copied, including some that had already ended or tried to hide.",
    "where": "A copy of the PC's working memory (RAM), made with a program like DumpIt, WinPmem or FTK Imager, or taken from a virtual machine (.vmem).",
    "careful": "Memory changes while it's being copied, so a few entries may be garbled. “Code in an odd place” is a hint, not proof: browsers, .NET programs and antivirus "
               "do this too.",
}
STEPS = [("windows.info.Info", "Finding the Windows version"), ("windows.pslist.PsList", "Listing programs"), ("windows.psscan.PsScan", "Looking for hidden and ended programs"), ("windows.cmdline.CmdLine", "Reading command lines"),
         ("windows.sessions.Sessions", "Finding out who ran what"), ("windows.netscan.NetScan", "Looking for network connections"), ("windows.svcscan.SvcScan", "Listing services"), ("windows.cmdscan.CmdScan", "Reading typed commands"), ("windows.malware.malfind.Malfind", "Looking for injected code")]
PARENTS = {"svchost.exe": {"services.exe", "msmpeng.exe"}, "lsass.exe": {"wininit.exe", "winlogon.exe"}, "services.exe": {"wininit.exe", "winlogon.exe"}, "taskhostw.exe": {"svchost.exe"}, "wininit.exe": {"smss.exe"}}
HOMES = {"svchost.exe": r"\\windows\\(system32|syswow64)\\", "lsass.exe": r"\\windows\\system32\\", "services.exe": r"\\windows\\system32\\", "csrss.exe": r"\\windows\\system32\\|systemroot", "explorer.exe": r"\\windows\\(explorer|syswow64)|^\S*explorer\.exe"}


def ready():
    return os.access(VOL, os.X_OK)


def is_memory(path):
    p = Path(path)
    h = head(p, 512)
    if h[:8] in (b"PAGEDU64", b"PAGEDUMP") or h[:4] in (b"EMiL", b"hibr", b"HIBR", b"wake", b"WAKE"):
        return True
    try:
        n = p.stat().st_size
    except OSError:
        return False
    if p.suffix.lower() in (".mem", ".vmem", ".lime", ".dmp", ".vmsn") and h[:4] != b"MDMP":
        return n >= 1 << 20
    return p.suffix.lower() in (".raw", ".img", ".bin", ".dump", ".dd", ".data") and n >= 64 << 20 and n % 4096 == 0 and h[510:512] != b"\x55\xaa"


def known_windows():
    """True once Volatility has fetched a description of some Windows version."""
    return any((HOME / "symbols").rglob("*.json.xz")) if (HOME / "symbols").exists() else False


def plugin(path, name, offline):
    for d in ("symbols", "cache"):
        (HOME / d).mkdir(parents=True, exist_ok=True)
    cmd = [str(VOL), "-q", "-r", "json", "-s", str(HOME / "symbols"), "--cache-path", str(HOME / "cache"), *(["--offline"] if offline else []), "-f", str(path), name]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=3600, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "took too long"
    text = p.stdout.decode("utf-8", "replace")
    at = text.find("[")
    try:
        return json.loads(text[at:]) if at >= 0 else None, p.stderr.decode("utf-8", "replace")
    except ValueError:
        return None, p.stderr.decode("utf-8", "replace")


def when(v):
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", str(v or ""))
    if not m or not 1990 < int(m.group(1)) < 2100:
        return None
    try:
        return timegm(datetime(*map(int, m.groups())).timetuple()) * 10 ** 6
    except ValueError:
        return None


def unhide(cmd):
    """PowerShell commands are often wrapped in Base64."""
    m = re.search(r"(?i)\s-e(?:nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})", cmd or "")
    if not m:
        return ""
    try:
        return base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", "replace").rstrip("\0")
    except ValueError:
        return ""


def flat(rows):
    for r in rows or []:
        yield r
        yield from flat(r.get("__children"))


def run(paths, progress=None, offline=True):
    files = [Path(p) for p in paths if Path(p).is_file() and is_memory(p)] or [f for p in paths if Path(p).is_dir() for f in sorted(Path(p).iterdir()) if f.is_file() and is_memory(f)]
    if not files:
        raise Problem("No memory dumps in there. I look for .mem, .vmem, .dmp, .raw and .lime files.")
    if not ready():
        raise Problem("This needs Volatility, which isn't installed. Choose Setup in the menu to install it.")
    f, got, errors = files[0], {}, {}
    for i, (name, text) in enumerate(STEPS):
        if progress:
            progress(i / len(STEPS), f"{text}…")
        got[name], errors[name] = plugin(f, name, offline)
        if i == 0 and not got[name]:
            why = errors[name]
            if re.search(r"(?i)symbol|kernel\.(layer_name|symbol_table_name)|unsatisfied", why):
                raise Problem("Volatility didn't recognise this memory. It works with Windows XP to 11. " + ("The description of this exact Windows version may be missing: run the tool again and allow the download." if offline else "The copy may be damaged or incomplete, or not from Windows."))
            raise Problem("Volatility couldn't read that file. " + (why.strip().splitlines() or ["It gave no reason."])[-1][:200])
    res = report(got)
    if len(files) > 1:
        res.warn(f"There were {len(files)} memory dumps. This is {f.name}; open the others one at a time.")
    for name, text in STEPS:
        if got[name] is None:
            res.warn(f"{text} didn't work on this memory.")
    res.file(f)
    return res


def report(got):
    """Builds the result from Volatility's answers: {plugin name: rows}."""
    res = Result("memory", "Memory dump", unit="records", group="Programs", explain=EXPLAIN, undated="Active at that moment", undated_why="Memory doesn't say when these started.")
    for k in (("start", "Program started", "app", "a"), ("hidden", "Program not in the normal list", "alert", "b"), ("end", "Program ended", "logout"), ("net", "Network connection", "wifi", "c"), ("typed", "Typed command", "typed", "c"), ("code", "Code in an odd place", "x", "b"), ("service", "Service", "gear", "", True)):
        res.kind(*k)
    rows = lambda n: list(flat(got.get(n)))
    info = {r.get("Variable"): r.get("Value") for r in rows("windows.info.Info")}
    args = {r["PID"]: r.get("Args") or "" for r in rows("windows.cmdline.CmdLine") if r.get("PID") is not None}
    users = {r["Process ID"]: r.get("User Name") or "" for r in rows("windows.sessions.Sessions") if r.get("Process ID") is not None}
    listed = {r["PID"] for r in rows("windows.pslist.PsList") if r.get("PID") is not None}
    procs, seen = {}, set()
    for r in rows("windows.pslist.PsList") + rows("windows.psscan.PsScan"):
        key = (r.get("PID"), r.get("CreateTime"))
        if r.get("PID") is None or key in seen:
            continue
        seen.add(key)
        procs.setdefault(r["PID"], r)
    names = {pid: (r.get("ImageFileName") or "?") for pid, r in procs.items()}
    hidden, odd, power, seen = [], [], [], set()
    for r in rows("windows.pslist.PsList") + rows("windows.psscan.PsScan"):
        pid, name, cmd = r.get("PID"), r.get("ImageFileName") or "?", args.get(r.get("PID"), "")
        if pid is None or (pid, r.get("CreateTime")) in seen:
            continue
        seen.add((pid, r.get("CreateTime")))
        up, plain = names.get(r.get("PPID"), ""), unhide(cmd)
        gone = when(r.get("ExitTime"))
        secret = bool(listed) and pid not in listed and not gone and pid > 4
        fields = [("Program", name), ("Command", cmd), ("Hidden command", plain), ("Process number", pid), ("Started by", f"{up or 'a program that has ended'} ({r.get('PPID')})"), ("Account", users.get(pid)), ("Ended", r.get("ExitTime")), ("Threads", r.get("Threads"))]
        e = res.add(when(r.get("CreateTime")), "hidden" if secret else "start", name, cmd or f"started by {up}" if up or cmd else "", name.lower(), f"PID {pid}", source=users.get(pid) or None, fields=fields, body=plain or None, key=("p", pid))
        if gone:
            res.add(gone, "end", name, "", name.lower(), f"PID {pid}", fields=fields)
        low = name.lower()
        if secret:
            hidden.append(e)
        if low in PARENTS and up and up.lower() not in PARENTS[low] or low in HOMES and cmd and not re.search(HOMES[low], cmd.lower().replace("\\??\\", "").replace("%systemroot%", "\\windows")):
            odd.append(e)
        if plain or re.search(r"(?i)powershell.*(-w\w*\s+hid|downloadstring|iex|bypass)|mshta|certutil.*(-urlcache|-decode)|bitsadmin.*/transfer|rundll32.*javascript", cmd):
            power.append(e)
    far, seen = [], set()
    for r in rows("windows.netscan.NetScan"):
        key = tuple(r.get(k) for k in ("Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "PID", "State"))
        if key in seen:
            continue
        seen.add(key)
        who, there = r.get("Owner") or names.get(r.get("PID"), ""), r.get("ForeignAddr") or ""
        listening = there in ("", "*", "0.0.0.0", "::") or r.get("State") == "LISTENING"
        e = res.add(when(r.get("Created")), "net", who or "unknown program", f"waiting for connections on port {r.get('LocalPort')}" if listening else f"to {there}, port {r.get('ForeignPort')}", (who or "unknown program").lower(), (r.get("State") or "").lower().replace("_", " "),
                    fields=[("Program", who), ("Process number", r.get("PID")), ("Here", f"{r.get('LocalAddr')}, port {r.get('LocalPort')}"), ("There", "" if listening else f"{there}, port {r.get('ForeignPort')}"), ("Kind", r.get("Proto")), ("State", r.get("State"))], parent=("p", r.get("PID")))
        if not listening and not re.match(r"(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|fe80|::1|f[cd])", there):
            far.append(e)
    inject = []
    for r in rows("windows.malware.malfind.Malfind") or rows("windows.malfind.Malfind"):
        raw = (r.get("Hexdump") or "").replace("\n", " ")
        mz = raw.startswith("4d 5a")
        start = r.get("Start VPN")
        name = r.get("Process") or names.get(r.get("PID"), "?")
        e = res.add(None, "code", name, "a whole program in its memory" if mz else "memory that can be both written and run", name.lower(), f"PID {r.get('PID')}", fields=[("Program", name), ("Process number", r.get("PID")), ("Address", hex(start) if isinstance(start, int) else start), ("Protection", r.get("Protection")), ("Notes", r.get("Notes"))], raw=[("First bytes", raw[:400])], body=(r.get("Disasm") or "").replace("\\n", "\n") or None, parent=("p", r.get("PID")))
        if mz:
            inject.append(e)
    for r in rows("windows.cmdscan.CmdScan"):
        if re.search(r"(?i)command\s*\d|CommandHistory.*Command_\d", r.get("Property") or "") and r.get("Data") and not re.fullmatch(r"(0x)?[0-9a-fA-F]+|None", str(r["Data"])):
            res.add(None, "typed", str(r["Data"]), f"typed in {r.get('Process')}", (r.get("Process") or "").lower(), f"PID {r.get('PID')}", fields=[("Command", r["Data"]), ("Window", r.get("Process"))])
    bad, seen = [], set()
    for r in rows("windows.svcscan.SvcScan"):
        path = r.get("Binary") or r.get("Binary (Registry)") or ""
        if not r.get("Name") or (r["Name"], path) in seen:
            continue
        seen.add((r["Name"], path))
        e = res.add(None, "service", r.get("Display") or r["Name"], path, "services", (r.get("State") or "").replace("SERVICE_", "").lower(), fields=[("Service", r["Name"]), ("Name shown", r.get("Display")), ("Program", path), ("Library", r.get("Dll")), ("State", r.get("State")), ("Starts", r.get("Start")), ("Process number", r.get("PID"))])
        if re.search(r"(?i)\\(users|temp|perflogs|public)\\|powershell|%comspec%|cmd(\.exe)? /", path):
            bad.append(e)
    build = re.match(r"(\d+)", str(info.get("Major/Minor", "")).split(".")[-1])
    if info:
        res.fact("Windows", " ".join(x for x in (f"build {build.group(1)}" if build else "", "64-bit" if str(info.get("Is64Bit")) == "True" else "32-bit") if x))
        res.fact("Copied at", info.get("SystemTime"))
    res.fact("Programs running", f"{len(listed):,}")
    if hidden:
        res.note("Programs hidden from the normal list", "Found in memory, but missing from the list Windows keeps. Rootkits hide this way. It can also be a program that had just ended.", hidden)
    if odd:
        res.note("System programs that don't add up", "Named like a part of Windows, but started by the wrong program or from the wrong folder.", odd)
    if inject:
        res.note("A program hidden inside another", "A complete program sits in memory that belongs to something else. This is how much malware runs.", inject)
    if power:
        res.note("Suspicious commands", "Hidden windows, scrambled text, or downloads from the command line. Open an entry to read it unscrambled.", power)
    if bad:
        res.note("Services worth checking", "They run from a user or temporary folder, or through a command prompt.", bad)
    if far:
        res.note("Connections to the internet", f"{count(len(far), 'connection')} to addresses outside the local network.", far)
    return res
