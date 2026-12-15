"""Talks to disk images and drives through The Sleuth Kit. It only ever reads them."""
from __future__ import annotations

import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from system import WINDOWS, is_device
from tui import STATE_DIR
from .common import Problem, head

IMAGE_EXT = {".dd", ".raw", ".img", ".e01", ".ex01", ".001", ".vhd", ".vmdk", ".bin", ".iso", ".dmg", ".aff"}


def tool(name):
    if WINDOWS:
        own = sorted(f for d in (*(Path.home() / ".config" / n for n in ("forensic", "wraith")), STATE_DIR) for f in (d / "sleuthkit").glob(f"*/bin/{name}.exe"))
        return str(own[-1]) if own else shutil.which(name)
    for d in ("/opt/homebrew/bin", "/usr/local/bin"):
        if os.access(f"{d}/{name}", os.X_OK):
            return f"{d}/{name}"
    return shutil.which(name)


def ready():
    return bool(tool("fls") and tool("icat") and tool("mmls"))


def is_image(path):
    p = Path(path)
    if is_device(p):
        return True
    if not p.is_file():
        return False
    h = head(p, 1024)
    if h[:3] == b"EVF" or h[:4] == b"KDMV" or h[3:11] in (b"NTFS    ", b"EXFAT   ", b"-FVE-FS-", b"MSDOS5.0", b"MSWIN4.1", b"mkfs.fat"):
        return True
    if h[510:512] == b"\x55\xaa" and h[:2] not in (b"\xff\xd8", b"PK", b"MZ"):
        return True
    return p.suffix.lower() in IMAGE_EXT and h[:8] != b"\x89PNG\r\n\x1a\n" and p.stat().st_size >= 1 << 16


def device_of(mount):
    """/dev/diskNsM behind a folder in /Volumes."""
    try:
        out = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", str(mount)], capture_output=True, timeout=20).stdout
        info = plistlib.loads(out)
        return info.get("DeviceNode", ""), info
    except (OSError, subprocess.TimeoutExpired, plistlib.InvalidFileException, ValueError):
        return "", {}


class Volume:
    """One file system inside an image or on a drive."""

    def __init__(self, disk, start, size, kind, name=""):
        self.disk, self.start, self.size, self.kind, self.name = disk, start, size, kind, name

    def args(self):
        return ["-o", str(self.start)] if self.start else []

    def pipe(self, name, *args, tail=()):
        return self.disk.pipe(name, *self.args(), *args, self.disk.path, *tail)

    def output(self, name, *args, tail=(), timeout=3600):
        p = self.pipe(name, *args, tail=tail)
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            raise Problem("That took too long.")
        return out

    def info(self):
        text = self.output("fsstat", timeout=300).decode("utf-8", "replace")
        get = lambda pat: (re.search(pat, text) or [None, ""])[1].strip()
        return {"type": get(r"File System Type: (.+)"), "label": get(r"Volume (?:Name|Label[^:]*): (.+)"), "cluster": int(get(r"Cluster Size: (\d+)") or 0), "serial": get(r"Volume Serial Number: (.+)")}


class Disk:
    def __init__(self, path, sudo=False):
        if not ready():
            raise Problem("This needs The Sleuth Kit, which isn't installed. Choose Setup in the menu to install it.")
        self.path, self.sudo = str(path), sudo
        if self.path.startswith("/dev/disk"):
            self.path = "/dev/r" + self.path[5:]  # the fast way in

    def pipe(self, name, *args):
        cmd = (["/usr/bin/sudo", "-n"] if self.sudo else []) + [tool(name), *map(str, args)]
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)

    def call(self, name, *args):
        p = self.pipe(name, *args)
        out, err = p.communicate()
        err = err.decode("utf-8", "replace")
        if p.returncode and re.search(r"Permission denied|password is required|Operation not permitted", err):
            raise Problem("Windows didn't let me read that drive. Open cmd as administrator and try again." if WINDOWS else "macOS didn't let me read that drive. Unlock it with your Mac password when asked, and give your terminal app Full Disk Access in System Settings › Privacy & Security.")
        return out, err

    def volumes(self):
        out, err = self.call("mmls", self.path)
        vols = []
        for m in re.finditer(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", out.decode("utf-8", "replace"), re.M):
            if m.group(1) in ("Meta", "-------") or "Unallocated" in m.group(5) or "Table" in m.group(5):
                continue
            vols.append((int(m.group(2)), int(m.group(4)), m.group(5)))
        found = [self.probe(s, n, d) for s, n, d in vols] or [self.probe(0, 0, "")]
        good = [v for v in found if v]
        if not good:
            locked = any(self.boot(s)[3:11] == b"-FVE-FS-" for s in [v[0] for v in vols] or [0])
            raise Problem("This drive is locked with BitLocker. Unlock it on a Windows PC first, or make an image of it while it's unlocked." if locked
                          else "There's no file system in there that I can read. It may be encrypted, damaged, or not a disk image.")
        return good

    def boot(self, start):
        try:
            if self.sudo:
                return subprocess.run(["/usr/bin/sudo", "-n", "/bin/dd", f"if={self.path}", "bs=4096", f"skip={start // 8}", "count=1"], capture_output=True, timeout=60).stdout[start % 8 * 512:]
            with open(self.path, "rb") as f:
                f.seek(start * 512)
                return f.read(4096)
        except (OSError, subprocess.TimeoutExpired):
            return b""

    def probe(self, start, size, name):
        out, _ = self.call("fsstat", *(["-o", start] if start else []), "-t", self.path)
        kind = out.decode("utf-8", "replace").strip()
        return Volume(self, start, size, kind, name) if kind else None


def spool(proc, progress=None, text="", total=0):
    """Send a program's output to a temporary file, which can be bigger than memory."""
    f = tempfile.TemporaryFile(prefix="wra1th-")
    n = 0
    for block in iter(lambda: proc.stdout.read(1 << 20), b""):
        f.write(block)
        n += len(block)
        if progress:
            progress(min(0.98, n / total) if total else None, text)
    proc.stdout.close()
    proc.stderr.close()
    proc.wait()
    f.seek(0)
    return f, n
