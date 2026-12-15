"""Commands typed: what somebody wrote in PowerShell. Windows keeps the last 4,096 lines per person, without times."""
from __future__ import annotations

import re

from .common import Problem, Result, iso, unix
from .gather import gather

EXPLAIN = {
    "what": "Commands somebody typed in PowerShell, in the order they were typed.",
    "where": "A plain text file per person, ConsoleHost_history.txt, in AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine.",
    "careful": "The file has no times, only an order. It also has commands that failed or were never finished. The normal Command Prompt keeps no history. Passwords are blanked out.",
}
SECRET = re.compile(r"""(?i)((?:-p(?:assword|wd|ass)?|-token|-apikey|-secret|--password|/p(?:ass)?:|/user:\S+|asplaintext|convertto-securestring|password|passwd|pwd|token|secret|api[_-]?key)["']?\s*[:= ]\s*)("[^"]*"|'[^']*'|[^\s"';|]+)""")


def run(paths, progress=None):
    ev = gather(paths, set())
    res = Result("typed", "Commands typed", unit="commands", group="People", explain=EXPLAIN, undated="No time recorded", undated_why="PowerShell only remembers the order.")
    res.kind("command", "Typed a command", "text", "a")
    for f, who in ev["typed"]:
        try:
            lines = f.read_bytes()[-2000000:].decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        whole, buf = [], ""
        for ln in lines:  # a ` at the end means the command goes on
            buf += ln[:-1] + "\n" if ln.endswith("`") else ln
            if not ln.endswith("`"):
                whole.append(buf)
                buf = ""
        changed = iso(unix(f.stat().st_mtime))
        for i, cmd in enumerate(whole):
            cmd = hide(cmd.strip())
            if cmd:
                res.add(None, "command", cmd.split("\n")[0][:200], "PowerShell", who, source="PowerShell history", fields=[("Command", cmd), ("Account", who), ("Place in the list", f"{i + 1} of {len(whole)}, oldest first"), ("List last changed", changed)])
        res.file(f, label=f"{f.name} ({who})")
    if not res.events:
        raise Problem("Nobody typed anything in PowerShell, or the list was emptied.")
    return res


def hide(cmd):
    return SECRET.sub(lambda m: m[1] + "•••", cmd)
