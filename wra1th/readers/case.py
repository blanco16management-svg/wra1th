"""Works out what's in the evidence, and which tools can use it."""
from __future__ import annotations

import os
import re
import struct
from collections import namedtuple
from importlib import import_module
from pathlib import Path

from system import WINDOWS, is_admin, is_device, is_live, volume
from .common import Problem, SQLITE_MAGIC, child, count, head, size, user_folders, walk, windows_root
from .disk import device_of, is_image
from .filetypes import identify, pictures
from .gather import accounts, gather
from .memory import is_memory
from .network import is_capture

Tool = namedtuple("Tool", "id module name desc words group scan")
TOOLS = [
    Tool("browsers", "browsers", "Browser history", "Sites, searches and downloads from Chrome, Edge, Firefox, Safari and more, also saved as JSON", "history web chrome safari firefox edge search download internet takeout youtube", "Windows and web", True),
    Tool("programs", "programs", "Programs run", "What was started, when, how often and by whom", "execution prefetch userassist amcache shimcache bam exe started", "Windows and web", True),
    Tool("opened", "opened", "Files opened", "Documents and folders somebody opened, even if they're gone now", "lnk recent jumplist shortcuts documents", "Windows and web", True),
    Tool("usb", "usb", "USB devices", "Sticks, disks and phones that were plugged in", "usbstor stick drive devices setupapi", "Windows and web", True),
    Tool("logins", "logins", "Logins and events", "Who signed in, failed logins, new accounts, erased logs", "evtx event log security logon rdp powershell", "Windows and web", True),
    Tool("overview", "overview", "PC overview", "Name, accounts, networks, programs and what starts by itself", "registry system software sam autostart run wifi", "Windows and web", True),
    Tool("startup", "startup", "Starts by itself", "Services, scheduled tasks and startup folders", "persistence service task autostart startup", "Windows and web", True),
    Tool("antivirus", "antivirus", "Antivirus", "What Windows Defender found, and what it was told to ignore", "defender virus malware threat exclusion", "Windows and web", True),
    Tool("typed", "typed", "Commands typed", "What somebody wrote in PowerShell", "powershell history command psreadline", "Windows and web", True),
    Tool("connections", "connections", "Open connections", "Who this PC is talking to right now", "netstat tcp live port", "Windows and web", True),
    Tool("recycle", "recycle", "Recycle Bin", "What was thrown away, from where and when", "trash bin deleted $i", "Deleted data", True),
    Tool("deleted", "deleted_files", "Deleted files", "Find and save files deleted for good, from a disk, image or file table", "recover undelete mft ntfs carve restore usnjrnl", "Deleted data", True),
    Tool("records", "deleted_records", "Deleted records", "Rows erased from databases of browsers, phones and apps", "sqlite database sms freelist wal recover", "Deleted data", True),
    Tool("hidden", "hidden", "Hidden files", "Files buried inside other files. Saves them for you", "binwalk stego carve embedded zip ctf extract", "Files and photos", False),
    Tool("files", "inspect_files", "File inspector", "What files really are, fingerprints, authors, disguises", "hash sha256 md5 magic type metadata pdf office exe entropy", "Files and photos", False),
    Tool("photos", "photos", "Photo details", "When, where and with which camera pictures were taken", "exif gps camera location jpeg heic map", "Files and photos", True),
    Tool("json", "jsonfiles", "JSON file", "Any JSON with dates in it: event logs, program lists and results from other tools", "json jsonl ndjson convertto-json evtxecmd pecmd hayabusa chainsaw", "Files and photos", True),
    Tool("text", "textfind", "Text finder", "Addresses, e-mail, commands and CTF flags inside any file", "strings base64 flag url email ip", "Files and photos", False),
    Tool("memory", "memory", "Memory dump", "Programs, connections and hidden code in a copy of a PC's memory", "ram volatility vmem malware process dump", "Memory and network", True),
    Tool("network", "network", "Network traffic", "Sites, name lookups, downloads and passwords in a recording", "pcap wireshark tcpdump dns http packets", "Memory and network", True),
]
BY_ID = {t.id: t for t in TOOLS}
PERSONAL = ("Desktop", "Documents", "Downloads", "Pictures", "Videos")


def load(tool):
    return import_module(f"{__package__}.{BY_ID[tool].module}")


class Case:
    """The evidence somebody loaded. `found` says per tool what there is; `inputs` which paths it gets."""

    def __init__(self, paths, progress=None, want=None):
        """want: the tools it's for, when that's known. Then nothing is counted for the others."""
        self.paths = [p if is_device(p) else Path(p).expanduser().resolve() for p in paths]
        for p in self.paths:
            if not os.path.exists(p):
                raise Problem(f"{p} isn't there.")
        self.found, self.inputs, self.sudo, self.want = {}, {}, False, want
        first = self.paths[0]
        self.name = Path(first).name or str(first)
        self.kind, self.note = "", ""
        if len(self.paths) == 1 and Path(first).is_dir():
            root = windows_root(first)
            if root:
                self.drive(root, progress)
            else:
                self.folder(progress)
        else:
            self.folder(progress)
        if not self.found:
            raise Problem("There's nothing in there that any of the tools can use.")

    def put(self, tool, text, paths=None):
        self.found[tool] = text
        self.inputs[tool] = paths if paths is not None else self.paths

    # ── a Windows drive, or a copy of one ──
    def drive(self, root, progress):
        from . import browsers
        step = lambda x, t: progress(x, t) if progress else None
        self.kind = "Windows drive"
        step(0.1, "Looking for Windows evidence…")
        ev = gather([root])
        step(0.5, "Looking for browsers…")
        self.windows(ev, [root])
        web = browsers.find(root)
        if web:
            self.put("browsers", count(len(web), "profile"), [root])
        people = accounts(ev)
        self.note = ", ".join(sorted({v for k, v in people.items() if k.startswith("S-1-5-21")} or {u.name for u in user_folders(root)})[:5])
        mine = [x for u in user_folders(root) for n in PERSONAL for x in [child(u, n)] if x and x.is_dir()]
        if self.want is None or self.want & {"photos", "files", "hidden", "text"}:
            step(0.7, "Looking through personal folders…")
            self.files(mine, True)
        dbs = [f for k, f, _ in web if k != "json"] + ev["activities"]
        if dbs:
            self.put("records", count(len(dbs), "database"), dbs)
        self.mounted(root)

    def mounted(self, folder):
        """Deleted files need the drive itself, not the folder macOS shows for it."""
        if WINDOWS:
            root = str(folder)
            if re.fullmatch(r"[A-Za-z]:\\", root) and not is_live(root) and is_admin() and re.search(r"(?i)ntfs|fat", volume(root)[1]):
                self.put("deleted", "the whole drive", ["\\\\.\\" + root[:2]])
            return
        if not str(folder).startswith("/Volumes/") or not os.path.ismount(folder):
            return
        dev, info = device_of(folder)
        if dev and re.search(r"(?i)ntfs|msdos|fat", f"{info.get('FilesystemType')} {info.get('FilesystemName')}"):
            self.name = info.get("VolumeName") or self.name
            self.sudo = not os.access(dev, os.R_OK)
            self.put("deleted", "the whole drive" + (", asks for your Mac password" if self.sudo else ""), [dev])

    def windows(self, ev, paths):
        n = {k: len(v) for k, v in ev.items()}
        g = lambda *ks: sum(n.get(k, 0) for k in ks)
        hives = [k for k in ("SYSTEM", "SOFTWARE", "SAM", "NTUSER") if n.get(k)]
        if g("prefetch", "activities", "AMCACHE", "NTUSER", "SYSTEM"):
            self.put("programs", ", ".join(x for x in (count(n["prefetch"], "Prefetch file") if n.get("prefetch") else "", "Timeline" if n.get("activities") else "", "registry" if g("AMCACHE", "NTUSER", "SYSTEM") else "") if x), paths)
        if g("lnk", "auto", "custom", "NTUSER"):
            self.put("opened", ", ".join(x for x in (count(n["lnk"], "shortcut") if n.get("lnk") else "", count(g("auto", "custom"), "Jump List") if g("auto", "custom") else "", "registry" if n.get("NTUSER") else "") if x), paths)
        if g("SYSTEM", "setupapi"):
            self.put("usb", "registry" if n.get("SYSTEM") else "installation log", paths)
        if n.get("evtx"):
            self.put("logins", count(n["evtx"], "event log"), paths)
        if hives:
            self.put("overview", ", ".join(hives), paths)
        if g("SYSTEM", "tasks", "startup"):
            self.put("startup", ", ".join(x for x in ("services" if n.get("SYSTEM") else "", count(n["tasks"], "task") if n.get("tasks") else "", count(n["startup"], "startup file") if n.get("startup") else "") if x), paths)
        if g("SOFTWARE", "detections"):
            self.put("antivirus", count(n["detections"], "record") if n.get("detections") else "settings", paths)
        if n.get("typed"):
            self.put("typed", count(n["typed"], "list"), paths)
        if any(is_live(d) for d in ev.drives):
            self.put("connections", "right now", paths)
        if n.get("recycle"):
            self.put("recycle", count(n["recycle"], "deleted item"), paths)

    def files(self, folders, trust=False):
        """Pictures and other files for the tools that take anything. trust: go by their endings, for a whole PC."""
        found = [f for p in folders for f in ([p] if p.is_file() else walk(p, limit=20000, depth=12))]
        n, pics = len(found), sum(1 for _ in pictures(found, trust, True))
        if pics:
            self.put("photos", count(pics, "picture"), folders)
        if n:
            for t in ("files", "hidden", "text"):
                self.put(t, count(n, "file"), folders)

    # ── loose files and folders ──
    def folder(self, progress):
        from . import browsers, jsonfiles
        ev = gather([p for p in self.paths if not is_device(p)]) if any(not is_device(p) for p in self.paths) else None
        everything, images, dumps, caps, tables, dbs, lists, web = [], [], [], [], [], [], [], []
        for p in self.paths:
            if is_device(p):
                images.append(p)
                self.kind, self.sudo = "Drive", not os.access(p, os.R_OK)
                continue
            for f in [p] if p.is_file() else walk(p, depth=12):
                everything.append(f)
                h = head(f, 48)
                says = jsonfiles.what(f, asked=f == p)
                if h[:16] == SQLITE_MAGIC:
                    dbs.append(f)
                elif says:
                    lists += [f] if says not in ("history", "result") else []
                elif is_capture(f):
                    caps.append(f)
                elif is_memory(f):
                    dumps.append(f)
                elif h[:4] == b"FILE" and len(h) == 48 and struct.unpack_from("<H", h, 4)[0] in (42, 48) or re.search(r"(?i)usnjrnl|^\$?j$", f.name):
                    tables.append(f)
                elif is_image(f):
                    images.append(f)
        if ev is not None:
            self.windows(ev, self.paths)
            web = [x for p in self.paths for x in browsers.find(p)]
            if web:
                self.put("browsers", count(len(web), "history file"))
        if images or tables:
            self.put("deleted", ", ".join(x for x in (count(len(images), "disk image") if images and self.kind != "Drive" else "the whole drive" if images else "", "file table" if tables else "") if x), images + tables)
        if dbs:
            self.put("records", count(len(dbs), "database"))
        if lists:
            self.put("json", count(len(lists), "file"), lists)
        if dumps:
            self.put("memory", count(len(dumps), "memory dump"), dumps)
        if caps:
            self.put("network", count(len(caps), "recording"), caps)
        if everything:
            self.files([p for p in self.paths if not is_device(p)])
        if len(self.paths) == 1 and not is_device(self.paths[0]):
            self.mounted(self.paths[0])
        if not self.kind:
            one = len(self.paths) == 1 and self.paths[0].is_file()
            self.kind = identify(head(self.paths[0], 1024))[0] if one else ("Drive" if os.path.ismount(self.paths[0]) else "Folder") if len(self.paths) == 1 else f"{len(self.paths)} items"
            if one:
                special = "Disk image" if images else "Memory dump" if dumps else "Network recording" if caps else "File table" if tables else "Browser history" if web and not dbs else "JSON file" if lists else ""
                self.kind = special or {"Unknown": "File"}.get(self.kind, self.kind)
                self.note = size(self.paths[0].stat().st_size)
            else:
                self.note = count(len(everything), "file")

    def run(self, tool, progress=None, **more):
        if tool not in self.found:
            raise Problem(f"There's nothing for {BY_ID[tool].name} in this evidence.")
        if tool == "deleted" and self.sudo:
            more["sudo"] = True
        if tool == "photos" and self.kind == "Windows drive":
            more["trust"] = True
        return load(tool).run(self.inputs[tool], progress, **more)

    def scan(self, progress=None, days=None, watch=None, **more):
        """days: only look at the last so many days. watch(tool, state, result or reason): called as each tool starts and ends."""
        from . import fullscan
        return fullscan.run(self, progress, days=days, watch=watch, **more)
