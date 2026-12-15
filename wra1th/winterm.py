"""The Windows console: switches it to the same key and colour codes a Mac terminal uses."""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.GetStdHandle.restype = wintypes.HANDLE
k.CreateFileW.restype = wintypes.HANDLE
k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
for _f in (k.GetConsoleMode, k.SetConsoleMode, k.ReadConsoleInputW, k.GetNumberOfConsoleInputEvents, k.WriteConsoleW, k.FlushConsoleInputBuffer):
    _f.restype = wintypes.BOOL
GLYPHS = str.maketrans({"❯": "►", "⌕": "»", "✓": "√", "✗": "x", "↗": "", "★": "*", "◆": "♦", "◇": "◊", "┊": "│", **dict(zip("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", "|/-\\|/-\\|/"))})  # not in every Windows font


class KeyEvent(ctypes.Structure):
    _fields_ = [("down", wintypes.BOOL), ("repeat", wintypes.WORD), ("vk", wintypes.WORD), ("scan", wintypes.WORD), ("char", wintypes.WCHAR), ("state", wintypes.DWORD)]


class Event(ctypes.Union):
    _fields_ = [("key", KeyEvent), ("room", ctypes.c_byte * 16)]


class Record(ctypes.Structure):
    _fields_ = [("type", wintypes.WORD), ("event", Event)]


HANDLER = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
_kept = []


def on_close(fn):
    """Called when somebody closes the window with the X, or when Windows shuts down."""
    def handler(kind):
        if kind in (2, 5, 6):
            fn()
        return False
    _kept.append(HANDLER(handler))
    k.SetConsoleCtrlHandler(_kept[-1], True)


class Console:
    def __init__(self):
        self.hin, self.hout = wintypes.HANDLE(k.GetStdHandle(wintypes.DWORD(-10 & 0xFFFFFFFF))), wintypes.HANDLE(k.GetStdHandle(wintypes.DWORD(-11 & 0xFFFFFFFF)))
        self.old, self.text = None, ""

    def mode(self, h):
        m = wintypes.DWORD()
        return m.value if k.GetConsoleMode(h, ctypes.byref(m)) else None

    def raw(self):
        if self.old is None:
            self.old = (self.mode(self.hin), self.mode(self.hout))
        if not k.SetConsoleMode(self.hout, 0x1 | 0x2 | 0x4 | 0x8) or not k.SetConsoleMode(self.hin, 0x200 | 0x80):
            for h, m in zip((self.hin, self.hout), self.old):
                if m is not None:
                    k.SetConsoleMode(h, m)
            return False
        return True

    def restore(self):
        self.write("\x1b]9;4;0;0\x07")  # take the progress off the taskbar
        if self.old:
            k.SetConsoleMode(self.hin, self.old[0])
            k.SetConsoleMode(self.hout, self.old[1])

    def write(self, s):
        s, n = s.translate(GLYPHS), wintypes.DWORD()
        for i in range(0, len(s), 8000):
            part = s[i:i + 8000]
            k.WriteConsoleW(self.hout, ctypes.c_wchar_p(part), len(part.encode("utf-16-le")) // 2, ctypes.byref(n), None)

    def drain(self):
        count = wintypes.DWORD()
        while k.GetNumberOfConsoleInputEvents(self.hin, ctypes.byref(count)) and count.value:
            buf, got = (Record * min(count.value, 512))(), wintypes.DWORD()
            if not k.ReadConsoleInputW(self.hin, buf, len(buf), ctypes.byref(got)):
                return
            for r in buf[:got.value]:
                e = r.event.key
                if r.type == 1 and e.char != "\0" and (e.down or e.vk == 0x12):
                    self.text += e.char * max(1, e.repeat)

    def wait(self, timeout):
        end = time.time() + timeout
        while not self.text:
            left = end - time.time()
            if left <= 0 or k.WaitForSingleObject(self.hin, int(left * 1000) + 1) != 0:
                return False
            self.drain()
        return True

    def read(self):
        self.drain()
        data, self.text = self.text, ""
        return data.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace").encode("utf-8")
