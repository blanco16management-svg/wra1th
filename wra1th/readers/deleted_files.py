"""Deleted files: names, dates and content of files removed from a Windows disk, USB stick or image."""
from __future__ import annotations

import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from . import ntfs
from system import is_device
from .common import Problem, Result, count, exact, head, iso, local_naive, size, unix, walk
from .disk import Disk, is_image, spool
from .recover import Recovery

EXPLAIN = {
    "what": "Files that were deleted for good, skipping or emptying the Recycle Bin. With the whole disk at hand, many can be saved again.",
    "where": "A Windows disk keeps a table of all files ($MFT). Deleting a file only marks its entry as free, and the content stays until something new is written "
             "there. The change journal ($UsnJrnl) notes each deletion with the exact time.",
    "careful": "Windows doesn't store a deletion time in the file table, so those files are placed at their last change. Only journal entries show when something was deleted. "
               "On SSD drives the content is usually wiped within minutes, even when the name is still there.",
}
LIMIT = 60000
CACHES = re.compile(r"(?i)\\(temporary internet files|inetcache|cache2?|code cache|gpucache|winsxs|softwaredistribution|prefetch|installer|assembly|servicing|\$txf)\\")


def new(title="Deleted files"):
    res = Result("deleted", title, unit="files", group="Folders", explain=EXPLAIN, undated="No date left")
    res.kind("journal", "Deleted at this time", "clock", "b")
    res.kind("whole", "Deleted, can be saved", "trash", "a")
    res.kind("partly", "Deleted, partly overwritten", "alert", "c")
    res.kind("name", "Deleted, only the name is left", "trash")
    res.kind("folder", "Deleted folder", "folder")
    res.kind("cache", "Deleted temporary file", "gear", dim=True)
    return res


def mft_result(res, table, bitmap, cluster, items, where="", keep=None):
    """Adds the deleted entries of an NTFS table. `bitmap` says which clusters are in use now."""
    def free(runs):
        have = lost = 0
        for at, n in runs or []:
            if at is None:
                continue
            for c in range(at, at + min(n, 200000), max(1, n // 64)):
                have += 1
                lost += c // 8 >= len(bitmap) or bool(bitmap[c // 8] >> (c % 8) & 1)
        return have, lost

    dropped = 0
    for e in table.entries.values():
        if e.used or not e.name or e.n < 24:
            continue
        path, sure = table.path(e)
        if path.startswith("\\$Extend"):
            continue
        kind, state = "name", "Only the name and dates are left"
        if e.folder:
            kind, state = "folder", ""
        elif not e.size:
            state = "The file was empty"
        elif e.data is not None and len(e.data) == e.size:
            kind, state = "whole", "Small enough to be kept in the file table itself"
        elif bitmap is not None and e.runs:
            have, lost = free(e.runs)
            kind, state = ("whole", "Its space hasn't been given to another file") if have and not lost else ("partly", f"About {lost * 100 // have}% of its space is used by other files now") if have and lost < have else ("name", "All of its space is used by other files now")
        elif bitmap is None and e.runs:
            state = "The file table alone doesn't hold the content. Load the whole disk or an image of it to save the file"
        if len(res.events) >= LIMIT:
            dropped += 1
            continue
        shown = "cache" if CACHES.search(path) and kind in ("name", "folder", "partly", "whole") else kind
        folder = path.rsplit("\\", 1)[0]
        res.add(e.modified or e.created, shown, e.name, path if sure else "folder no longer known", (where + folder if sure else "Folder no longer known") or "\\", size(e.size) if not e.folder else "", source=where or None,
                fields=[("Was in", path if sure else ""), ("Size", exact(e.size) if not e.folder else ""), ("Content", state), ("Created", iso(e.created)), ("Last changed", iso(e.modified)), ("Entry changed", iso(e.changed)), ("Last opened", iso(e.read)),
                        ("Time means", "Last change to the content. When it was deleted isn't stored here"), *ntfs.origin(e)],
                raw=[("Entry in the file table", e.n), ("Times reused", e.seq), ("Extra streams", ", ".join(s[0] for s in e.streams))])
        if kind in ("whole", "partly") and keep:
            items.append({"name": e.name, "path": path, "size": e.size, "state": "All there" if kind == "whole" else state, "good": kind == "whole", "time": e.modified, "get": keep(e)})
    if dropped:
        res.warn(f"Only the first {LIMIT:,} deleted files are shown. {dropped:,} more were left out.")


def journal_result(res, data, table=None, where=""):
    n, last = 0, {}
    for t, why, ref, up, upseq, name, seq in ntfs.journal(data):
        if why & 0x1000:
            last[ref] = name
        if not why & 0x200 or n >= LIMIT:
            continue
        folder, sure = table.folder(up, upseq) if table else ("", False)
        n += 1
        quiet = CACHES.search(folder + "\\") or re.search(r"(?i)\.(tmp|temp|log|etl|lock)$|^~", name)
        res.add(t, "cache" if quiet else "journal", name, f"{folder}\\{name}" if sure else "folder not known", folder if sure and folder else "Folder no longer known", source=where or "Change journal",
                fields=[("Was in", f"{folder}\\{name}" if sure else ""), ("Earlier name", last.get(ref) if last.get(ref) != name else ""), ("Time means", "The moment it was deleted, from the change journal")], raw=[("Entry in the file table", ref), ("Parent entry", up)])
    return n


def from_ntfs(res, vol, items, progress, where):
    info = vol.info()
    f, n = spool(vol.pipe("icat", tail=["0"]), progress, "Copying the file table…")
    if n < 1024:
        raise Problem("The file table on that drive couldn't be read.")
    with f:
        table = ntfs.Table(f, n, progress)
    bitmap = vol.output("icat", tail=["6"])

    def keep(e):
        if e.data is not None and len(e.data) == e.size:
            return lambda data=e.data: iter([data])
        return lambda inode=e.n: stream(vol, inode)

    mft_result(res, table, bitmap, info["cluster"], items, where, keep)
    log = next((e for e in table.entries.values() if e.used and e.name == "$UsnJrnl"), None)
    attr = next((s[3] for s in log.streams if s[0] == "$J"), None) if log else None
    if attr is not None:
        f, n = spool(vol.pipe("icat", "-h", tail=[f"{log.n}-128-{attr}"]), progress, "Reading the change journal…")
        with f:
            f.seek(max(0, n - (256 << 20)))
            found = journal_result(res, f.read(), table, where)
        res.fact("Change journal", f"{count(found, 'deletion')} with an exact time")
    elif log is None:
        res.fact("Change journal", "turned off on this disk, so no deletion times")
    return info


def stream(vol, inode):
    p = vol.pipe("icat", "-r", tail=[str(inode)])
    try:
        for block in iter(lambda: p.stdout.read(1 << 20), b""):
            yield block
    finally:
        p.stdout.close()
        p.stderr.close()
        p.kill()
        p.wait()


class ExfatTimes:
    """exFAT notes the time zone with each date, but The Sleuth Kit doesn't use it. So read the dates straight from the folder entry."""

    def __init__(self, vol):
        self.vol, self.chunks = vol, {}
        boot = vol.output("blkcat", tail=["0", "1"])
        self.first = struct.unpack_from("<I", boot, 88)[0] if boot[3:8] == b"EXFAT" else 0

    def of(self, inode):
        """(created, changed, opened) or None"""
        if not self.first or not str(inode).isdigit() or int(inode) < 3:
            return None
        n = int(inode) - 3
        sector, slot = self.first + n // 16, n % 16
        at = sector // 64 * 64
        if at not in self.chunks:
            self.chunks[at] = self.vol.output("blkcat", tail=[str(at), "64"])
        d = self.chunks[at][(sector - at) * 512 + slot * 32:][:32]
        if len(d) < 32 or d[0] & 0x7F != 5:
            return None
        return tuple(self.when(struct.unpack_from("<I", d, p)[0], d[z]) for p, z in ((8, 22), (12, 23), (16, 24)))

    @staticmethod
    def when(v, zone):
        parts = (v >> 25) + 1980, v >> 21 & 15, v >> 16 & 31, v >> 11 & 31, v >> 5 & 63, (v & 31) * 2
        if not zone & 0x80:
            return local_naive(*parts)
        try:
            off = (zone & 0x7F) - (128 if zone & 0x40 else 0)  # quarters of an hour
            return int(datetime(*parts, tzinfo=timezone.utc).timestamp() - off * 900) * 10 ** 6
        except ValueError:
            return None


def from_other(res, vol, items, where):
    """FAT, exFAT and the rest, as on most USB sticks and memory cards."""
    exact_times = ExfatTimes(vol) if vol.kind == "exfat" else None
    out = vol.output("fls", "-r", "-d", "-p", "-m", "").decode("utf-8", "replace")
    for line in out.splitlines():
        v = line.split("|")
        if len(v) < 11:
            continue
        v = [v[0], "|".join(v[1:len(v) - 9]), *v[-9:]]
        name, inode, mode = v[1], v[2], v[3]
        taken = "(deleted-realloc)" in name
        path = re.sub(r" \(deleted(-realloc)?\)$", "", name).lstrip("/")
        if not path or path.startswith("$") and "/" not in path or "($FILE_NAME)" in path or path.rsplit("/", 1)[-1].startswith("._"):  # the last ones are macOS's own little helpers
            continue
        n = int(v[6]) if v[6].isdigit() else 0
        atime, mtime, _, born = (unix(int(x)) if x.isdigit() and int(x) else None for x in v[7:11])
        better = exact_times.of(inode) if exact_times else None
        if better:
            born, mtime, atime = better
        folder = mode.startswith(("d", "-/d"))
        kind = "folder" if folder else "name" if not n else "partly" if taken else "whole"
        base = path.rsplit("/", 1)[-1]
        res.add(mtime or born, kind, base, path, where + ("\\" + path.rsplit("/", 1)[0].replace("/", "\\") if "/" in path else "\\"), size(n) if not folder else "", source=where or None,
                fields=[("Was in", path), ("Size", size(n) if not folder else ""), ("Content", "" if folder else "Its space has been reused" if taken else "Probably still there. It can't be told for sure on this kind of disk" if n else "Nothing left"), ("First letter", "Lost. This kind of disk replaces it when a file is deleted" if base.startswith("_") and vol.kind.startswith("fat") else ""), ("Created", iso(born)), ("Last changed", iso(mtime)), ("Last opened", iso(atime)),
                        ("Time means", "Last change to the content. This kind of disk doesn't store when something was deleted")], raw=[("Entry", inode)])
        if kind in ("whole", "partly"):
            items.append({"name": base, "path": path, "size": n, "state": "Probably all there" if kind == "whole" else "Space reused", "good": kind == "whole", "time": mtime, "get": lambda i=inode: stream(vol, i)})


def is_journal(path):
    h = head(path, 1 << 16)
    m = re.search(rb"[^\0]", h)
    if not m or m.start() % 8 or m.start() + 60 > len(h):
        return False
    n, major, minor = struct.unpack_from("<IHH", h, m.start())
    return major in (2, 3) and minor == 0 and 60 <= n <= 700 and n % 8 == 0


def sources(paths):
    """(images, loose $MFT files, loose journals)"""
    images, tables, logs = [], [], []
    for p in paths:
        if is_device(p):
            images.append(p)
            continue
        p = Path(p)
        for f in [p] if p.is_file() else walk(p, depth=6):
            h = head(f, 48)
            if h[:4] == b"FILE" and len(h) == 48 and struct.unpack_from("<H", h, 4)[0] in (42, 48):
                tables.append(f)
            elif is_image(f):
                images.append(f)
            elif re.search(r"(?i)usnjrnl|^\$?j$", f.name) and is_journal(f):
                logs.append(f)
    return images, tables, logs


def run(paths, progress=None, sudo=False):
    images, tables, logs = sources(paths)
    if not images and not tables and not logs:
        raise Problem("I need a disk image, a plugged-in drive, or a copy of the file table ($MFT) to find deleted files.")
    res, items = new(), []
    table = None
    for f in tables:
        with open(f, "rb") as fh:
            table = ntfs.Table(fh, f.stat().st_size, progress)
        mft_result(res, table, None, 0, items, "", lambda e: (lambda data=e.data: iter([data])))
        res.fact("File table", f"{table.count:,} entries")
    for f in logs:
        with open(f, "rb") as fh:
            fh.seek(max(0, os.path.getsize(f) - (256 << 20)))
            journal_result(res, fh.read(), table)
    for f in images:
        try:
            disk = Disk(f, sudo)
            vols = disk.volumes()
        except Problem as e:
            if len(images) == 1 and not tables:
                raise
            res.warn(f"{Path(f).name}: {e}")
            continue
        for i, v in enumerate(vols):
            where = f"Partition {i + 1}" if len(vols) > 1 else ""
            try:
                if v.kind == "ntfs":
                    info = from_ntfs(res, v, items, progress, where)
                else:
                    info = v.info()
                    from_other(res, v, items, where)
                res.fact(where or "File system", " ".join(x for x in (info["type"] or v.kind.upper(), f"“{info['label']}”" if info["label"] else "") if x))
            except Problem as e:
                res.warn(f"{where or Path(f).name}: {e}")
    if not res.events:
        raise Problem("Nothing deleted was found. The disk may be new or freshly formatted, or everything has been overwritten.")
    good = sum(i["good"] for i in items)
    res.fact("Can be saved", f"{good:,} of {sum(1 for e in res.events if res.kinds[e['k']]['key'] not in ('folder', 'journal')):,}")
    by = lambda pat: [e for e in res.events if re.search(pat, e["title"], re.I) and res.kinds[e["k"]]["key"] not in ("cache", "folder") and not re.search(r"(?i)\\cookies\\", e["sub"])]
    docs, tools = by(r"\.(docx?|xlsx?|pptx?|pdf|odt|txt|rtf|jpe?g|png|heic|mp4|mov|zip|rar|7z|pst|kdbx)$"), by(r"^(ccleaner|sdelete|eraser|bleachbit|mimikatz|psexec|procdump|lazagne|nc|ncat)\w*\.exe$")
    if docs:
        res.note("Personal files", "Deleted documents, pictures, videos and archives.", docs)
    if tools:
        res.note("Deleted tools", "Programs for erasing traces or taking over PCs, removed afterwards.", tools)
    for f in (*tables, *logs, *images):
        if not is_device(f):
            res.file(f)
        else:
            res.evidence.append({"name": str(f), "path": str(f), "size": "drive", "sha256": "", "modified": None})
    if items:
        res.recover = Recovery(sorted(items, key=lambda i: (not i["good"], -(i["time"] or 0))), lambda it: it["get"]())
    return res
