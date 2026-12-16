"""What runs on a Windows PC, asked straight from Windows in a few milliseconds. Starting PowerShell for it takes a second or more."""
from __future__ import annotations

import ctypes
import struct
from functools import lru_cache


def snapshot():
    """The list Task Manager uses, as one block of bytes and where that was in memory. None when Windows doesn't want to."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    ask, size = ctypes.WinDLL("ntdll").NtQuerySystemInformation, ctypes.c_ulong(1 << 20)
    for _ in range(6):
        buf = ctypes.create_string_buffer(size.value)
        state = ask(5, buf, size, ctypes.byref(size)) & 0xFFFFFFFF
        if state == 0:
            return buf.raw[:size.value], ctypes.addressof(buf)
        if state != 0xC0000004:  # anything but "that's not enough room"
            return None
        size = ctypes.c_ulong(size.value + (1 << 18))
    return None


def parse(data, base):
    """[{pid, ppid, name, threads, made, time, mem}]. base: the address the bytes came from, because names are pointed at."""
    out, p = [], 0
    while p + 152 <= len(data):
        step, threads = struct.unpack_from("<II", data, p)
        made, user, kernel, n, _, _, at = struct.unpack_from("<QQQHHIQ", data, p + 32)
        pid, up = struct.unpack_from("<QQ", data, p + 80)
        at -= base
        out.append({"pid": pid, "ppid": up, "name": data[at:at + n].decode("utf-16-le", "replace") if n and 0 <= at < len(data) else "System Idle Process" if not pid else "",
                    "threads": threads, "made": made, "time": (user + kernel) / 10 ** 7, "mem": struct.unpack_from("<Q", data, p + 144)[0]})
        if not step:
            break
        p += step
    return out


@lru_cache(maxsize=4096)
def path(pid, made=0):
    """Where a program is, or nothing when Windows won't say. `made` is when it started, because numbers get reused."""
    if pid in (0, 4):
        return ""
    k = ctypes.WinDLL("kernel32")
    k.OpenProcess.restype = ctypes.c_void_p
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return ""
    buf, n = ctypes.create_unicode_buffer(32768), ctypes.c_ulong(32768)
    good = k.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(n))
    k.CloseHandle(ctypes.c_void_p(h))
    return buf.value if good else ""


def processes():
    """Like the rows parse_windows_processes() makes, or nothing when it has to be done another way."""
    try:
        got = snapshot()
        return [{"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "path": path(p["pid"], p["made"]), "time": p["time"], "cpu": None, "mem": p["mem"]} for p in parse(*got)] if got else []
    except (OSError, AttributeError, struct.error):
        return []


def alive(pid):
    """None when Windows doesn't want to say."""
    try:
        got = snapshot()
        return any(p["pid"] == pid and p["threads"] for p in parse(*got)) if got else None
    except (OSError, AttributeError, struct.error):
        return None
