"""The parts that differ between macOS and Windows: drives, the desktop, opening files, administrator rights."""
from __future__ import annotations

import os
import platform
import plistlib
import re
import subprocess
import sys
from pathlib import Path

WINDOWS = os.name == "nt"


def is_device(path):
    return str(path).startswith(("/dev/", "\\\\.\\"))


def computer():
    return re.sub(r"\.(local|lan|home)$", "", platform.node()) or "computer"


def this_pc():
    """The drive Windows is running from, or None on a Mac."""
    return Path(os.environ.get("SystemDrive", "C:") + "\\") if WINDOWS else None


def is_live(root):
    return WINDOWS and os.path.normcase(os.path.abspath(str(root))) == os.path.normcase(str(this_pc()))


def is_admin():
    if not WINDOWS:
        return os.geteuid() == 0
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def restart_as_admin(args):
    """Windows asks for permission and opens a new window. True when the answer was yes."""
    import ctypes
    script = str(Path(__file__).with_name("forensic.py"))
    line = subprocess.list2cmdline(["-X", "utf8", script, *args])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, line, None, 1) > 32


def desktop():
    if WINDOWS:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf) == 0 and os.path.isdir(buf.value):
            return Path(buf.value)
    p = Path.home() / "Desktop"
    return p if p.is_dir() else Path.home()


def denied(name):
    if WINDOWS:
        return f"Windows won't let me read {name}. Run the scan as administrator to include it."
    return (f"macOS won't let me read {name}. Give your terminal app Full Disk Access in System Settings › Privacy & Security, "
            "or copy the file to Downloads first.")


def sticks():
    """USB sticks and other removable drives that can be written to."""
    out = []
    if WINDOWS:
        import ctypes
        k = ctypes.windll.kernel32
        for i in range(26):
            root = f"{chr(65 + i)}:\\"
            if k.GetLogicalDrives() >> i & 1 and k.GetDriveTypeW(ctypes.c_wchar_p(root)) == 2 and os.path.isdir(root):
                out.append((Path(root), volume(root)[0] or f"drive {root[:2]}"))
    else:
        for d in drives():
            if not is_device(d["path"]) and os.access(d["path"], os.W_OK):
                out.append((d["path"], d["name"]))
    return out


def volume(root):
    """(name, file system) of a Windows drive."""
    import ctypes
    name, kind = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261)
    if not ctypes.windll.kernel32.GetVolumeInformationW(ctypes.c_wchar_p(str(root)), name, 261, None, None, None, kind, 261):
        return "", ""
    return name.value, kind.value


def drives():
    """Plugged-in drives, and on a Mac also Windows drives it can't open (often locked with BitLocker)."""
    from readers.common import size, windows_root
    out = []
    if WINDOWS:
        import ctypes
        for i in range(26):
            root = f"{chr(65 + i)}:\\"
            if ctypes.windll.kernel32.GetLogicalDrives() >> i & 1 and os.path.isdir(root):
                live = is_live(root)
                out.append({"path": Path(root), "name": f"{volume(root)[0] or 'Drive'} ({root[:2]})", "what": "This PC" if live else "Windows drive" if windows_root(root) else "Drive", "where": "in use now" if live else "plugged in"})
        return out
    try:
        for v in sorted(Path("/Volumes").iterdir()):
            if v.is_symlink() or v.name in ("Recovery", "Preboot", "VM", "Update") or not os.path.ismount(v) or os.path.samefile(v, "/"):
                continue
            out.append({"path": v, "name": v.name, "what": "Windows drive" if windows_root(v) else "Drive", "where": "plugged in"})
    except OSError:
        pass
    try:
        info = plistlib.loads(subprocess.run(["/usr/sbin/diskutil", "list", "-plist", "external"], capture_output=True, timeout=15).stdout)
        for d in info.get("AllDisksAndPartitions", []):
            for p in d.get("Partitions", []):
                if not p.get("MountPoint") and p.get("Content") in ("Microsoft Basic Data", "Windows_NTFS", "Windows_FAT_32", "DOS_FAT_32") and p.get("Size", 0) > 100 << 20:
                    out.append({"path": f"/dev/{p['DeviceIdentifier']}", "name": p.get("VolumeName") or p["DeviceIdentifier"], "what": "Drive macOS can't open", "where": size(p["Size"])})
    except (OSError, subprocess.TimeoutExpired, ValueError, plistlib.InvalidFileException):
        pass
    return out


def trash(paths):
    """Windows: to the Recycle Bin."""
    import ctypes
    from ctypes import wintypes

    class Op(ctypes.Structure):
        _fields_ = [("hwnd", wintypes.HWND), ("func", wintypes.UINT), ("src", wintypes.LPCWSTR), ("dst", wintypes.LPCWSTR), ("flags", ctypes.c_uint16),
                    ("aborted", wintypes.BOOL), ("maps", wintypes.LPVOID), ("title", wintypes.LPCWSTR)]
    names = ctypes.create_unicode_buffer("\0".join(map(str, paths)) + "\0")
    op = Op(None, 3, ctypes.cast(names, wintypes.LPCWSTR), None, 0x40 | 0x10 | 0x4 | 0x400, False, None, None)
    code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    return code == 0, "" if code == 0 else "Windows couldn't move it to the Recycle Bin"
