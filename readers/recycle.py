"""Reads the Recycle Bin's $I files: what was deleted, from where, and when."""
from __future__ import annotations

import struct

from .common import Problem, filetime, read_all


def parse(path):
    d = read_all(path, 1 << 20)
    version = struct.unpack_from("<Q", d)[0] if len(d) >= 24 else 0
    if version == 1:
        name = d[24:].decode("utf-16-le", "replace").split("\0")[0]
    elif version == 2 and len(d) >= 28:
        n = struct.unpack_from("<I", d, 24)[0]
        name = d[28:28 + n * 2].decode("utf-16-le", "replace").split("\0")[0]
    else:
        raise Problem(f"{path.name} isn't a Recycle Bin record.")
    length, when = struct.unpack_from("<QQ", d, 8)
    return {"path": name, "size": length, "deleted": filetime(when), "version": version}


# ═══════════════════════════════════════ the tool ═══════════════════════════════════════

def run(paths, progress=None):
    from pathlib import Path

    from .common import Result, count, size, win_name
    from .gather import accounts, gather
    from .programs import log_evidence
    ev = gather(paths, {"SOFTWARE"})
    res = Result("recycle", "Recycle Bin", unit="files", group="Folders", undated="No date", explain={
        "what": "Files that were thrown in the Recycle Bin: where they were, how big, and when they were deleted.",
        "where": "The hidden folder C:\\$Recycle.Bin has one folder per account. Each deleted file becomes a pair: $I… with the name and date, "
                 "and $R… with the file's content.",
        "careful": "Emptying the bin removes both. Files deleted with Shift+Delete never end up here; try Deleted files for those."})
    res.kind("there", "Deleted, still in the bin", "trash", "a")
    res.kind("gone", "Deleted, content not here", "trash")
    res.kind("folder", "Deleted folder", "folder", "c")
    names, total = accounts(ev), 0
    for f in ev["recycle"]:
        try:
            r = parse(f)
        except (Problem, struct.error):
            res.warn(f"{f.name} is damaged or isn't a Recycle Bin record.")
            continue
        twin = f.with_name("$R" + f.name[2:])
        sid = f.parent.name
        who = names.get(sid, sid if sid.startswith("S-1-") else "")
        kind = "folder" if twin.is_dir() else "there" if twin.exists() else "gone"
        total += r["size"]
        res.add(r["deleted"], kind, win_name(r["path"]), r["path"], re_folder(r["path"]), size(r["size"]), source=who or None,
                fields=[("Was in", r["path"]), ("Size", size(r["size"])), ("Deleted by", who), ("Content", f"Still there, in {twin.name}" if twin.exists() else "Not among these files")],
                raw=[("Record", f.name), ("Format", "Windows 10 or later" if r["version"] == 2 else "Windows Vista to 8.1")])
    if not res.events:
        raise Problem("Nothing from a Recycle Bin in there. I look for files called $I followed by six letters or numbers.")
    res.fact("In all", f"{count(len(res.events), 'file')}, {size(total)}")
    log_evidence(res, ev, ("recycle",), ())
    return res


def re_folder(path):
    import re
    return re.sub(r"[\\/][^\\/]*$", "", path) or "No folder recorded"
