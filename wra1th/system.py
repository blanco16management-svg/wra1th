"""The parts that differ between macOS and Windows: drives, the desktop, opening files, administrator rights."""
from __future__ import annotations

import os
import platform
import plistlib
import subprocess
import sys
import time
from pathlib import Path

WINDOWS = os.name == "nt"


def is_device(path):
    return str(path).startswith(("/dev/", "\\\\.\\"))


if WINDOWS:
    os.environ.pop("PSModulePath", None)  # started from PowerShell 7, this makes the older PowerShell lose half its commands. Without it, it finds its own


def computer():
    return platform.node().split(".")[0] or "computer"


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


def command(args=()):
    return [sys.executable, "-X", "utf8", str(Path(__file__).with_name("main.py")), *args]


def restart_as_admin(args):
    """Windows asks for permission and opens the big menu in a new window. True when the answer was yes."""
    import shutil
    line = command(["--here", "menu", *args])
    wt = shutil.which("wt")
    if wt:
        line = [wt, "-w", "new", "new-tab", *(["-p", "WRA1TH"] if has_profile() else []), "--title", "WRA1TH", *line]
    return run_as_admin(line[0], line[1:])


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
    op = Op(None, 3, ctypes.cast(names, wintypes.LPCWSTR), None, 0x40 | 0x10 | 0x4 | 0x400 | 0x4000, False, None, None)
    code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    good = code == 0 and not op.aborted  # 0x4000: Windows asks before it deletes something the bin can't hold
    return good, "" if good else "Windows couldn't move it to the Recycle Bin"


# ═══════════════════════════════════════ the WRA1TH window on Windows ═══════════════════════════════════════

PROFILE_ID = "{7d3f5a52-6c1b-4b0e-9a6e-3f0d5c9e1a77}"


def profile_file():
    return Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "Windows Terminal" / "Fragments" / "WRA1TH" / "wra1th.json"


def has_profile():
    return WINDOWS and profile_file().is_file()


def add_profile(command):
    """A see-through profile of its own in Windows Terminal. The person's settings file isn't changed."""
    import json
    f = profile_file()
    text = json.dumps({"profiles": [{"guid": PROFILE_ID, "name": "WRA1TH", "commandline": command, "opacity": 50, "useAcrylic": True, "useAcrylicInTabRow": True, "startingDirectory": "%USERPROFILE%",
                                     "background": "#191D27", "foreground": "#EBE5E7", "cursorColor": "#FF3B4E", "selectionBackground": "#5A0F1C", "padding": "10", "scrollbarState": "hidden", "font": {"size": 11}}]}, indent=1)
    try:
        if f.is_file() and f.read_text(encoding="utf-8") == text:
            return True
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
        for s in Path(os.environ.get("LOCALAPPDATA", "")).glob("Packages/Microsoft.WindowsTerminal*/LocalState/settings.json"):
            os.utime(s)  # a running Windows Terminal looks for new profiles when the date of this file changes
        return True
    except OSError:
        return False


def remove_profile():
    import shutil
    shutil.rmtree(profile_file().parent, ignore_errors=True)


def run_as_admin(program, args):
    import ctypes
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", program, subprocess.list2cmdline(args), None, 1) > 32


def glass(on=True):
    """The old console window can be made see-through as a whole. Windows Terminal uses the profile instead."""
    import ctypes
    u, hwnd = ctypes.windll.user32, ctypes.windll.kernel32.GetConsoleWindow()
    if not hwnd or os.environ.get("WT_SESSION"):
        return
    style = u.GetWindowLongW(hwnd, -20)
    if on:
        u.SetWindowLongW(hwnd, -20, style | 0x80000)
        u.SetLayeredWindowAttributes(hwnd, 0, 222, 2)
    else:
        u.SetLayeredWindowAttributes(hwnd, 0, 255, 2)


# ═══════════════════════════════════════ the clipboard on Windows ═══════════════════════════════════════

def clipboard():
    import ctypes
    from ctypes import wintypes
    u, k = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    k.GlobalAlloc.restype = k.GlobalLock.restype = u.GetClipboardData.restype = u.SetClipboardData.restype = ctypes.c_void_p
    k.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k.GlobalLock.argtypes = k.GlobalUnlock.argtypes = k.GlobalFree.argtypes = [ctypes.c_void_p]
    u.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    for _ in range(20):  # another program can have it open for a moment
        if u.OpenClipboard(None):
            return u, k
        time.sleep(0.05)
    return None, None


def copy(text):
    import ctypes
    u, k = clipboard()
    if not u:
        return False
    try:
        data = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16-le", "replace") + b"\0\0"
        u.EmptyClipboard()
        block = k.GlobalAlloc(2, len(data))
        at = block and k.GlobalLock(block)
        if not at:
            return False
        ctypes.memmove(at, data, len(data))
        k.GlobalUnlock(block)
        if u.SetClipboardData(13, block):
            return True
        k.GlobalFree(block)
        return False
    finally:
        u.CloseClipboard()


def paste():
    import ctypes
    u, k = clipboard()
    if not u:
        return ""
    try:
        block = u.GetClipboardData(13)
        at = block and k.GlobalLock(block)
        if not at:
            return ""
        text = ctypes.wstring_at(at)
        k.GlobalUnlock(block)
        return text.replace("\r\n", "\n")
    finally:
        u.CloseClipboard()


# ═══════════════════════════════════════ run once, then leave nothing behind ═══════════════════════════════════════

HERE = Path(__file__).resolve().parent
ONCE = HERE.parent if (HERE / ".once").exists() else None  # the temporary folder of a copy that removes itself
_open = []


def stay():
    """Says that this window still uses the temporary folder. Windows doesn't let anybody delete a file that's open."""
    if ONCE and WINDOWS:
        _open.append(open(ONCE / f"open-{os.getpid()}", "w"))


def leave(closing=False):
    """The last window to close removes the folder. Python can't delete itself, so a hidden command does it a moment later."""
    if not (ONCE and WINDOWS and _open):
        return
    _open.pop().close()
    while closing and _open:
        _open.pop().close()
    if _open:  # the arrow menu was opened from the number menu, and that one goes on
        return
    for f in ONCE.glob("open-*"):
        try:
            f.unlink()
        except OSError:
            return  # another window is still open
    if (ONCE / "profile").exists():
        remove_profile()
    subprocess.Popen(f'cmd /d /c "for /l %i in (1,1,20) do @(if exist "{ONCE}" (ping -n 2 127.0.0.1 >nul & rd /s /q "{ONCE}" 2>nul))"', cwd=os.environ.get("SystemRoot", "C:\\"),
                     creationflags=0x08000000 | 0x00000200, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def take_console():
    """Goes on in the window it was started from, when only the typing and the answers were sent somewhere else. False when there's no window to see."""
    import ctypes
    import msvcrt
    k, u = ctypes.windll.kernel32, ctypes.windll.user32
    k.GetConsoleWindow.restype = ctypes.c_void_p
    hwnd = k.GetConsoleWindow()
    if not hwnd or not (os.environ.get("WT_SESSION") or u.IsWindowVisible(ctypes.c_void_p(hwnd))):  # PowerShell ISE has a console too, but a hidden one
        return False
    try:
        into, out = os.open("CONIN$", os.O_RDWR | os.O_BINARY), os.open("CONOUT$", os.O_RDWR | os.O_BINARY)
        sys.stdout.flush()
        for f, fds in ((into, [0]), (out, [1, 2])):
            for fd in fds:
                os.dup2(f, fd)
                k.SetStdHandle(ctypes.c_ulong((-10 - fd) & 0xFFFFFFFF), ctypes.c_void_p(msvcrt.get_osfhandle(fd)))
        sys.stdin = open(0, encoding="utf-8", errors="replace", closefd=False)
        sys.stdout = open(1, "w", encoding="utf-8", errors="replace", buffering=1, closefd=False)
        sys.stderr = open(2, "w", encoding="utf-8", errors="replace", buffering=1, closefd=False)
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (OSError, ValueError):
        return False


def new_window(args):
    """A plain new console window, for when this one only shows text and can't be typed in (like PowerShell ISE)."""
    try:
        subprocess.Popen(command(["--here", *args]), creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)
        return True
    except OSError:
        return False


def own_window(args):
    """Opens WRA1TH in a window of its own, with the see-through profile. False when this computer has no Windows Terminal."""
    import shutil
    wt = shutil.which("wt")
    if not wt:
        return False
    if not has_profile() and add_profile(subprocess.list2cmdline(command(["--here"]))):
        if ONCE:
            (ONCE / "profile").touch()  # so it's removed again
        time.sleep(1.2)  # a Windows Terminal that's open already needs a moment to notice it
    try:
        subprocess.Popen([wt, "-w", "new", "new-tab", *(["-p", "WRA1TH"] if has_profile() else []), "--title", "WRA1TH", *(x.replace(";", "\\;") for x in command(["--here", *args]))], close_fds=True)  # a ; would start a second tab
        return True
    except OSError:
        return False
