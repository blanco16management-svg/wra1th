"""
Terminal UI toolkit for `wra1th`, grown from the one in `mac`: colour, layout, keyboard + mouse input, and the reusable screens
(menus, lists, dashboards, question flows, live command output) every tool is built from.
Standard library only, so it runs on the python3 that ships with macOS, and in cmd on Windows.
"""
from __future__ import annotations

import codecs
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
from functools import lru_cache
from pathlib import Path

import system
from system import WINDOWS

if WINDOWS:
    from winterm import Console
else:
    import select
    import termios

HOME = Path.home()
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
BODY_TOP = 4  # frame row where a screen's body starts (blank, header, rule, blank)
STATE_DIR = Path(os.environ.get("WRA1TH_HOME") or HOME / ".config" / "wra1th")  # a run-once copy keeps its things in its own folder


# ═══════════════════════════════════════ colour ═══════════════════════════════════════

def _supports_truecolor():
    forced = os.environ.get("MAC_COLOR", os.environ.get("PROJECTS_COLOR", "")).lower()
    if forced in ("truecolor", "24bit"):
        return True
    if forced == "256":
        return False
    if WINDOWS:
        return True
    if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return True
    prog = os.environ.get("TERM_PROGRAM", "")
    if prog == "Apple_Terminal":  # Terminal.app has 24-bit colour since macOS 26
        try:
            return int(os.uname().release.split(".")[0]) >= 25
        except ValueError:
            return False
    return prog in ("iTerm.app", "vscode", "WezTerm", "ghostty", "WarpTerminal", "Hyper", "Tabby", "rio", "zed")


TRUECOLOR = _supports_truecolor()


def _cube(v):
    return 0 if v < 48 else 1 if v < 115 else (v - 35) // 40


def _to256(r, g, b):
    if max(r, g, b) - min(r, g, b) < 12:
        if r < 8:
            return 16
        if r > 246:
            return 231
        return 232 + min(23, (r - 8) // 10)
    return 16 + 36 * _cube(r) + 6 * _cube(g) + _cube(b)


def fg(col):
    r, g, b_ = col
    return f"\x1b[38;2;{r};{g};{b_}m" if TRUECOLOR else f"\x1b[38;5;{_to256(r, g, b_)}m"


def bg(col):
    """Only for the soft bar on the row you're on. Nothing else may be painted."""
    r, g, b_ = col
    return f"\x1b[48;2;{r};{g};{b_}m" if TRUECOLOR else f"\x1b[48;5;{_to256(r, g, b_)}m"


def rgb(h):
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def mix(a, b_, t):
    return tuple(round(a[i] + (b_[i] - a[i]) * t) for i in range(3))


def gradient_at(stops, t):
    t = min(max(t, 0.0), 1.0)
    seg = t * (len(stops) - 1)
    i = min(int(seg), len(stops) - 2)
    return mix(stops[i], stops[i + 1], seg - i)


BLACK, INK = rgb("070507"), rgb("ebe5e7")
FG_OFF, BG_OFF = "\x1b[39m", "\x1b[49m"  # the terminal's own colours: the background is never painted, so it stays see-through
BOLD, BOLD_OFF = "\x1b[1m", "\x1b[22m"
INV, INV_OFF = "\x1b[7m", "\x1b[27m"
UNDER, UNDER_OFF = "\x1b[4m", "\x1b[24m"
SOFT_RESET = "\x1b[22;23;24;27m" + FG_OFF  # everything except the background


class Theme:
    """Blood red on whatever is behind the window. Red is the accent here, so trouble is shown in amber instead."""

    def __init__(self, dark=True):
        self.dark = dark
        if dark:
            self.grad = [rgb("ffffff"), rgb("ff5a69"), rgb("d40f2b")]
            self.accent, self.muted, self.faint, self.sel = rgb("ff3b4e"), rgb("b5a9ae"), rgb("75636a"), rgb("3d1c24")
            self.green, self.yellow, self.red, self.blue = rgb("f4eff1"), rgb("ffb224"), rgb("ffb224"), rgb("c9bfc3")
            self.cyan, self.pink, self.orange, self.glow = rgb("6fb7c4"), rgb("ff7d8a"), rgb("ff8a4c"), rgb("ffffff")
        else:
            self.grad = [rgb("3a0810"), rgb("c40d27"), rgb("ff3347")]
            self.accent, self.muted, self.faint, self.sel = rgb("c40d27"), rgb("6b5a60"), rgb("a8989d"), rgb("ffe7ea")
            self.green, self.yellow, self.red, self.blue = rgb("1d1417"), rgb("9a5b00"), rgb("9a5b00"), rgb("4c4146")
            self.cyan, self.pink, self.orange, self.glow = rgb("1b6f7d"), rgb("b3263a"), rgb("a8480f"), rgb("000000")


T = Theme(True)


def set_theme(dark):
    """Switch palettes in place, so every module's `T` sees the change."""
    T.__dict__.update(Theme(dark).__dict__)


def system_is_dark():
    try:
        out = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"], capture_output=True, text=True, timeout=2)
        return out.stdout.strip() == "Dark"
    except Exception:
        return True


def c(text, col):
    return f"{fg(col)}{text}{FG_OFF}"


def b(text):
    return f"{BOLD}{text}{BOLD_OFF}"


def muted(text):
    return c(text, T.muted)


def faint(text):
    return c(text, T.faint)


def accent(text):
    return c(text, T.accent)


def grad(text, bold=False, stops=None):
    stops = stops or T.grad
    n = max(1, len(text) - 1)
    body = "".join(fg(gradient_at(stops, i / n)) + ch for i, ch in enumerate(text))
    return (BOLD if bold else "") + body + FG_OFF + (BOLD_OFF if bold else "")


def spinner():
    return SPIN[int(time.time() * 12) % len(SPIN)]


def ok(text):
    return c("✓", T.green) + " " + text


def bad(text):
    return c("✗", T.red) + " " + text


# ═══════════════════════════════════════ text width ═══════════════════════════════════════

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


@lru_cache(maxsize=8192)
def chw(ch):
    o = ord(ch)
    if o < 32 or 0x7F <= o < 0xA0:
        return 0
    if unicodedata.combining(ch) or 0x200B <= o <= 0x200F or 0xFE00 <= o <= 0xFE0F:
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def strip_ansi(s):
    return ANSI_RE.sub("", s)


def vlen(s):
    return sum(chw(ch) for ch in strip_ansi(s))


def fit(s, width, pad=True):
    """Cut a (possibly coloured) string to `width` columns, adding … if it was too long."""
    if width <= 0:
        return ""
    n = vlen(s)
    if n <= width:
        return s + (" " * (width - n) if pad else "")
    out, w, i = [], 0, 0
    while i < len(s):
        m = ANSI_RE.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        cw = chw(s[i])
        if w + cw > width - 1:
            break
        out.append(s[i])
        w += cw
        i += 1
    out.append("…")
    w += 1
    return "".join(out) + SOFT_RESET + (" " * (width - w) if pad else "")


def rjust(s, width):
    return " " * max(0, width - vlen(s)) + s


def wrap(text, width):
    if width < 8:
        return [text]
    lines, cur = [], ""
    for word in text.split(" "):
        if not cur:
            cur = word
        elif vlen(cur) + 1 + vlen(word) <= width:
            cur += " " + word
        else:
            lines.append(cur)
            cur = word
        while vlen(cur) > width:
            lines.append(cur[:width])
            cur = cur[width:]
    if cur:
        lines.append(cur)
    return lines or [""]


def short(path):
    p = str(path)
    h = str(HOME)
    icloud = h + "/Library/Mobile Documents/com~apple~CloudDocs"
    if p == icloud or p.startswith(icloud + "/"):
        return "iCloud Drive" + p[len(icloud):]
    return "~" + p[len(h):] if p == h or p.startswith(h + os.sep) else p


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else (many or word + 's')}"


def human_size(n, binary=False):
    """Bytes as Finder shows them (1 KB = 1000 bytes). binary=True for memory (16 GB of RAM, not 17.2)."""
    if n is None:
        return "—"
    n = float(n)
    step = 1024 if binary else 1000
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < step or unit == "TB":
            if unit in ("B", "KB") or abs(n) >= 100:
                return f"{n:.0f} {unit}"
            return f"{n:.1f} {unit}"
        n /= step
    return "—"


def ago(ts):
    if not ts:
        return ""
    d = max(0, time.time() - ts)
    for limit, div, unit in ((60, 1, "s"), (3600, 60, "m"), (86400, 3600, "h"), (86400 * 7, 86400, "d"),
                             (86400 * 30, 86400 * 7, "w"), (86400 * 365, 86400 * 30, "mo")):
        if d < limit:
            return "now" if unit == "s" else f"{int(d // div)}{unit}"
    return f"{int(d // (86400 * 365))}y"


def ago_long(ts):
    if not ts:
        return "never"
    d = max(0, time.time() - ts)
    if d < 60:
        return "just now"
    if d < 3600:
        return plural(int(d // 60), "minute") + " ago"
    if d < 86400:
        return plural(int(d // 3600), "hour") + " ago"
    if d < 86400 * 2:
        return "yesterday"
    if d < 86400 * 14:
        return f"{int(d // 86400)} days ago"
    if d < 86400 * 60:
        return f"{int(d // (86400 * 7))} weeks ago"
    if d < 86400 * 365:
        return f"{int(d // (86400 * 30))} months ago"
    return plural(int(d // (86400 * 365)), "year") + " ago"


def duration(sec):
    sec = int(sec)
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


EIGHTHS = " ▏▎▍▌▋▊▉"


def level_color(frac):
    return T.green if frac < 0.7 else T.yellow if frac < 0.9 else T.red


def bar(frac, width, col=None):
    """A smooth horizontal gauge, e.g. ███████▌░░░."""
    frac = min(max(frac or 0.0, 0.0), 1.0)
    cells = frac * width
    full = int(cells)
    part = int((cells - full) * 8)
    s = "█" * full
    rest = width - full
    if rest and part:
        s += EIGHTHS[part]
        rest -= 1
    return c(s, col or level_color(frac)) + c("█" * rest, T.faint)


def sparkline(values, width):
    ticks = "▁▂▃▄▅▆▇█"
    vals = [v for v in values if v is not None][-width:]
    if not vals:
        return ""
    lo, hi = min(vals), max(vals)
    span = (hi - lo) or 1
    return "".join(ticks[min(7, int((v - lo) / span * 7.99))] for v in vals)


def run(args, timeout=10, cwd=None, env=None):
    """Run a command, return stdout text ('' on any failure)."""
    try:
        r = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
                           cwd=cwd, env=env)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def run_ok(args, timeout=20, cwd=None):
    """Run a command, return (succeeded, combined output)."""
    try:
        r = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=cwd)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)


def run_detached(args):
    try:
        subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def which(name):
    found = shutil.which(name)
    if found:
        return found
    for d in ("/opt/homebrew/bin", "/usr/local/bin", str(HOME / ".local/bin")):
        p = Path(d) / name
        if p.exists():
            return str(p)
    return None


def app_installed(name):
    return any((Path(d) / f"{name}.app").exists()
               for d in ("/Applications", HOME / "Applications", "/System/Applications", "/Applications/Utilities",
                         "/System/Applications/Utilities"))


def read_json(p):
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


# ═══════════════════════════════════════ file actions ═══════════════════════════════════════

def move_to_trash(paths):
    """Move files to the Trash (Finder's 'Put Back' still works). Returns (ok, message)."""
    paths = [str(p) for p in paths]
    if not paths:
        return True, ""
    if WINDOWS:
        return system.trash(paths)
    if Path("/usr/bin/trash").exists():
        good, out = run_ok(["/usr/bin/trash", *paths], timeout=120)
        if good:
            return True, ""
    script = "on run argv\n tell application \"Finder\"\n repeat with p in argv\n delete (POSIX file p as alias)\n end repeat\n end tell\nend run"
    good, out = run_ok(["osascript", "-e", script, *paths], timeout=120)
    return good, out


def open_path(path):
    if WINDOWS:
        try:
            os.startfile(str(path))
            return True
        except OSError:
            return False
    return run_detached(["open", str(path)])


def reveal(path):
    return run_detached(f'explorer /select,"{path}"' if WINDOWS else ["open", "-R", str(path)])


def quick_look(path):
    return run_detached(["qlmanage", "-p", str(path)])


def copy_text(text):
    if WINDOWS:
        return system.copy(text)
    try:
        return subprocess.run(["pbcopy"], input=text, encoding="utf-8", timeout=20, env={**os.environ, "LC_CTYPE": "UTF-8"}).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def paste_text():
    if WINDOWS:
        return system.paste()
    return run(["pbpaste"], env={**os.environ, "LC_CTYPE": "UTF-8"})


def terminal_app():
    prog = os.environ.get("TERM_PROGRAM", "")
    return {"iTerm.app": "iTerm", "WarpTerminal": "Warp", "ghostty": "Ghostty", "WezTerm": "WezTerm"}.get(prog, "Terminal")


# ═══════════════════════════════════════ terminal ═══════════════════════════════════════

class Terminal:
    """Raw mode + alternate screen + mouse reporting. Restores everything on exit, even after a crash."""

    ENTER = "\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?1000h\x1b[?1006h\x1b[H\x1b[2J"
    LEAVE = "\x1b[?1006l\x1b[?1000l\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l"

    def __init__(self):
        self.fd = sys.stdin.fileno()
        self.out = sys.stdout.fileno()
        self.saved = None
        self.pending = b""

    def _raw(self):
        mode = termios.tcgetattr(self.fd)
        mode[0] &= ~(termios.IXON | termios.ICRNL | termios.INLCR | termios.IGNCR)
        mode[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN | termios.ISIG)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSAFLUSH, mode)

    def __enter__(self):
        self.saved = termios.tcgetattr(self.fd)
        self._raw()
        self.write(self.ENTER)
        return self

    def __exit__(self, *exc):
        self.write(self.LEAVE)
        termios.tcsetattr(self.fd, termios.TCSAFLUSH, self.saved)

    def suspend(self):
        self.write(self.LEAVE)
        termios.tcsetattr(self.fd, termios.TCSADRAIN, self.saved)

    def resume(self):
        self._raw()
        self.write(self.ENTER)

    def write(self, s):
        data = s.encode("utf-8")
        while data:
            try:
                n = os.write(self.out, data)
                data = data[n:]
            except InterruptedError:
                continue
            except BlockingIOError:
                time.sleep(0.002)

    def size(self):
        try:
            sz = os.get_terminal_size(self.out)
            return sz.columns, sz.lines
        except OSError:
            return 80, 24

    def background_is_dark(self):
        """Ask the terminal for its background colour (OSC 11). None if it doesn't answer."""
        self.write("\x1b]11;?\x07")
        buf, end = b"", time.time() + 0.15
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], max(0.0, end - time.time()))
            if not r:
                break
            buf += os.read(self.fd, 1024)
            if b"\x07" in buf or b"\x1b\\" in buf:
                break
        m = re.search(rb"\x1b\]11;rgb:([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)(\x07|\x1b\\)?", buf)
        if not m:
            self.pending = buf
            return None
        self.pending = buf[:m.start()] + buf[m.end():]
        r_, g_, b_ = (int(x, 16) / (16 ** len(x) - 1) for x in m.groups()[:3])
        return 0.2126 * r_ + 0.7152 * g_ + 0.0722 * b_ < 0.5


class NoScreen(Exception):
    pass


class WinTerminal(Terminal):
    """The same, for cmd and PowerShell."""

    def __init__(self):
        self.console, self.fd, self.out, self.pending = Console(), self, sys.stdout.fileno(), b""

    def __enter__(self):
        if not self.console.raw():
            raise NoScreen
        self.write(self.ENTER)
        return self

    def __exit__(self, *exc):
        self.suspend()

    def suspend(self):
        self.write(self.LEAVE)
        self.console.restore()

    def resume(self):
        self.console.raw()
        self.write(self.ENTER)

    def write(self, s):
        self.console.write(s)


class Mouse:
    __slots__ = ("b", "x", "y", "down")

    def __init__(self, b_, x, y, down):
        self.b, self.x, self.y, self.down = b_, x, y, down


KEYSEQ = {
    "[A": "up", "[B": "down", "[C": "right", "[D": "left", "OA": "up", "OB": "down", "OC": "right", "OD": "left",
    "[H": "home", "[F": "end", "OH": "home", "OF": "end", "[1~": "home", "[4~": "end", "[7~": "home", "[8~": "end",
    "[5~": "pgup", "[6~": "pgdn", "[3~": "delete", "[Z": "shift-tab",
    "[1;2A": "up", "[1;2B": "down", "[1;5A": "up", "[1;5B": "down",
    "[1;3C": "word-right", "[1;3D": "word-left", "[1;5C": "word-right", "[1;5D": "word-left",
    "[1;9C": "end", "[1;9D": "home", "[1;2C": "right", "[1;2D": "left",
}
CTRL = {"\r": "enter", "\n": "enter", "\x7f": "backspace", "\x08": "backspace", "\t": "tab", "\x03": "ctrl-c",
        "\x15": "ctrl-u", "\x17": "ctrl-w", "\x01": "home", "\x05": "end", "\x0e": "down", "\x10": "up",
        "\x12": "ctrl-r", "\x04": "ctrl-d", "\x0b": "ctrl-k"}
CSI_RE = re.compile(r"\x1b[\[O][0-9;]*[A-Za-z~]")
OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)")
MOUSE_RE = re.compile(r"\x1b\[<(\d+);(\d+);(\d+)([Mm])")


class Keys:
    def __init__(self, fd, pending=b""):
        self.fd = fd
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.buf = self.dec.decode(pending)

    def _wait(self, timeout):
        return self.fd.console.wait(timeout) if WINDOWS else bool(select.select([self.fd], [], [], timeout)[0])

    def _take(self):
        return self.fd.console.read() if WINDOWS else os.read(self.fd, 4096)

    def read(self, timeout):
        fresh = False
        if self._wait(timeout):
            data = self._take()
            if not data:
                raise SystemExit(0)
            self.buf += self.dec.decode(data)
            fresh = True
            if self.buf.endswith("\x1b"):  # maybe the start of an arrow key; give it a moment
                if self._wait(0.03):
                    self.buf += self.dec.decode(self._take())
        keys = []
        while self.buf:
            key, used = self._parse(self.buf, fresh)
            if used == 0:
                break
            self.buf = self.buf[used:]
            if key:
                keys.append(key)
        return keys

    @staticmethod
    def _parse(s, fresh):
        ch = s[0]
        if ch == "\x1b":
            if len(s) == 1:
                return "esc", 1
            if s.startswith("\x1b[<"):
                m = MOUSE_RE.match(s)
                if m:
                    return Mouse(int(m.group(1)), int(m.group(2)) - 1, int(m.group(3)) - 1, m.group(4) == "M"), m.end()
                return (None, 0) if fresh and len(s) < 24 else ("esc", 1)
            if s[1] == "]":  # terminal reply (e.g. a late colour answer): swallow it
                m = OSC_RE.match(s)
                if m:
                    return None, m.end()
                return (None, 0) if fresh and len(s) < 64 else ("esc", 1)
            if s[1] in "[O":
                m = CSI_RE.match(s)
                if m:
                    return KEYSEQ.get(m.group()[1:]), m.end()
                return (None, 0) if fresh and len(s) < 8 else ("esc", 1)
            if s[1] == "b":
                return "word-left", 2
            if s[1] == "f":
                return "word-right", 2
            if s[1] == "\x7f":
                return "ctrl-w", 2
            return "esc", 1
        if ch in CTRL:
            if ch == "\r" and s[1:2] == "\n":
                return "enter", 2
            return CTRL[ch], 1
        if ord(ch) < 32:
            return None, 1
        return ch, 1


# ═══════════════════════════════════════ state ═══════════════════════════════════════

class State:
    """Small JSON memory: recent projects, pins, tool usage. Lives in state.json in STATE_DIR."""

    def __init__(self, path=None):
        self.path = Path(path) if path else STATE_DIR / "state.json"
        self.data = read_json(self.path) or {}
        for k, v in (("recent", {}), ("pinned", []), ("tools", {})):
            if not isinstance(self.data.get(k), type(v)):
                self.data[k] = v

    def save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value
        self.save()

    # projects
    def touch(self, rel):
        self.data["recent"][rel] = int(time.time())
        self.save()

    def opened(self, rel):
        return self.data["recent"].get(rel)

    def is_pinned(self, rel):
        return rel in self.data["pinned"]

    def toggle_pin(self, rel):
        if rel in self.data["pinned"]:
            self.data["pinned"].remove(rel)
        else:
            self.data["pinned"].append(rel)
        self.save()
        return rel in self.data["pinned"]

    def moved(self, old, new):
        if old in self.data["recent"]:
            self.data["recent"][new] = self.data["recent"].pop(old)
        self.data["pinned"] = [new if r == old else r for r in self.data["pinned"]]
        self.save()

    # tools
    def used_tool(self, tool_id):
        t = self.data["tools"].get(tool_id, {"n": 0})
        t["n"] = t.get("n", 0) + 1
        t["last"] = int(time.time())
        self.data["tools"][tool_id] = t
        self.save()

    def recent_tools(self, n=5):
        items = sorted(self.data["tools"].items(), key=lambda kv: -kv[1].get("last", 0))
        return [k for k, _ in items[:n]]


# ═══════════════════════════════════════ layout pieces ═══════════════════════════════════════

class Body(list):
    """Lines of a screen's body. `add(line, click=fn)` also makes that row clickable."""

    def __init__(self, app, top=BODY_TOP):
        super().__init__()
        self.app, self.top = app, top

    def add(self, line="", click=None, x0=0, x1=10 ** 6):
        if click:
            self.app.hit(self.top + len(self), x0, x1, click)
        self.append(line)
        return self


@lru_cache(maxsize=16)
def _glow(w, dark):
    n, out = max(0, w - 2), []
    for i in range(0, n, 3):  # red that cools down along the line
        out.append(fg(gradient_at([T.accent, mix(T.accent, T.faint, 0.6), T.faint, T.faint], i / max(1, n))) + "─" * min(3, n - i))
    return " " + "".join(out) + FG_OFF


def rule(w):
    return _glow(w, T.dark)


# Footer hints you can click: shown key -> key sent to the screen
HINT_KEYS = {"←": "left", "→": "enter", "esc": "esc", "q": "q", "tab": "tab", "enter": "enter", "space": " ",
             "?": "?", "/": "/", "del": "delete", "s": "s", "r": "r", "o": "o", ".": ".", "a": "a", "f": "f",
             "c": "c", "x": "x", "p": "p", "n": "n", "g": "g", "i": "i", "u": "u", "t": "t"}


def footer(app, w, hints, row):
    toast = app.current_toast()
    room = w - 4 - (vlen(toast) + 3 if toast else 0)
    hints = list(hints)
    while hints and vlen("   ".join(k + " " + l for k, l in hints)) > room:
        hints.pop()
    line, x = "  ", 2
    for i, (k, label) in enumerate(hints):
        part = b(accent(k)) + " " + muted(label)
        width = vlen(part)
        key = HINT_KEYS.get(k)
        if key:
            app.hit(row, x, x + width, lambda key=key: app.dispatch(key))
        line += part
        x += width
        if i < len(hints) - 1:
            line += "   "
            x += 3
    if toast:
        return line + " " * max(2, w - vlen(line) - vlen(toast) - 2) + toast
    return line


def chrome(app, w, h, crumbs, body, hints, right=""):
    """Header (brand + breadcrumbs), body, footer with clickable key hints."""
    head = " " + accent("░▒▓") + b("WRA1TH")
    app.hit(1, 0, 11, app.home)
    for cr in crumbs:
        head += accent("  /  ") + cr
    if right:
        gap = w - vlen(head) - vlen(right) - 2
        if gap > 1:
            head += " " * gap + right
    rows = h - 6
    app.drop_hits(BODY_TOP + rows, h)
    body = list(body[:rows]) + [""] * max(0, rows - len(body))
    return ["", head, rule(w), ""] + body + [rule(w), footer(app, w, hints, h - 1)]


def item(key, icon, label, hint="", **extra):
    d = {"kind": "item", "key": key, "icon": icon, "label": label, "hint": hint}
    d.update(extra)
    return d


def section(label):
    return {"kind": "section", "label": label}


def beside(text, badge, room):
    """Text on the left, a short note on the right, never touching. The note gives way when the window is narrow."""
    if room - vlen(badge) < 50:
        badge = ""
    space = room - vlen(badge)
    return fit(fit(text, space - 3, pad=False), space, pad=True) + badge


class Menu:
    """A vertical list you move through with the arrow keys (wraps at the ends) or click."""

    def __init__(self, items, sel_key=None, on_pick=None):
        self.items = items
        self.on_pick = on_pick
        self.top = 0
        keys = [i for i, it in enumerate(items) if it["kind"] == "item"]
        self.sel = keys[0] if keys else 0
        for i in keys:
            if items[i]["key"] == sel_key:
                self.sel = i

    @property
    def current(self):
        return self.items[self.sel] if self.items else None

    def move(self, d):
        n = len(self.items)
        i = self.sel
        for _ in range(n):
            i = (i + d) % n
            if self.items[i]["kind"] == "item":
                self.sel = i
                return

    def jump(self, last):
        order = range(len(self.items) - 1, -1, -1) if last else range(len(self.items))
        for i in order:
            if self.items[i]["kind"] == "item":
                self.sel = i
                return

    def pick(self):
        if self.on_pick and self.current:
            self.on_pick(self.current)

    def click(self, i):
        self.sel = i
        self.pick()

    def key(self, k):
        """Handles movement and picking. Returns 'back' when the user wants to leave."""
        if k in ("up", "k", "shift-tab"):
            self.move(-1)
        elif k in ("down", "j", "tab"):
            self.move(1)
        elif k == "pgup":
            for _ in range(5):
                self.move(-1)
        elif k == "pgdn":
            for _ in range(5):
                self.move(1)
        elif k == "home":
            self.jump(False)
        elif k == "end":
            self.jump(True)
        elif k in ("enter", "right", "l", " "):
            self.pick()
        elif k in ("left", "esc", "h", "backspace"):
            return "back"
        elif len(k) == 1 and k.isdigit() and k != "0":  # 1-9 picks the nth item
            idx = [i for i, it in enumerate(self.items) if it["kind"] == "item"]
            n = int(k) - 1
            if n < len(idx):
                self.click(idx[n])
        return None

    def render(self, body, w, rows, indent=2, hints=True):
        n = len(self.items)
        if rows <= 0 or not n:
            return
        label_w = max((vlen(it["label"]) for it in self.items if it["kind"] == "item"), default=8) + 4
        overflow = n > rows
        view = max(1, rows - 2 if overflow else rows)
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + view:
            self.top = self.sel - view + 1
        if self.top > 0 and self.items[self.top - 1]["kind"] == "section" and self.sel == self.top:
            self.top -= 1
        self.top = max(0, min(self.top, n - view))
        if overflow:
            body.add(" " * (indent + 3) + (faint("↑ more") if self.top > 0 else ""),
                     click=(lambda: self.key("pgup")) if self.top > 0 else None)
        for i in range(self.top, min(n, self.top + view)):
            it = self.items[i]
            if it["kind"] == "section":
                body.add(" " * (indent + 3) + b(muted(it["label"])))
                continue
            label, hint, icon = it["label"], it.get("hint", "") if hints else "", it.get("icon", "•")
            icol = it.get("color") or T.accent
            gap = " " * max(2, label_w - vlen(label))
            badge = it.get("badge", "")
            if i == self.sel:
                text = " " + accent("❯") + " " + (c(icon, icol) + "  " if icon else "") + b(label) + gap + muted(hint)
                if badge:
                    text = beside(text, badge, w - indent - 4)
                line = " " * indent + bg(T.sel) + fit(text, w - indent - 2) + BG_OFF
            else:
                text = "   " + ((c(icon, icol) if it.get("color") else muted(icon)) + "  " if icon else "") + label + gap + muted(hint)
                if badge:
                    text = beside(text, badge, w - indent - 4)
                line = " " * indent + fit(text, w - indent - 2, pad=False)
            body.add(line, click=lambda i=i: self.click(i))
        if overflow:
            more = self.top + view < n
            body.add(" " * (indent + 3) + (faint("↓ more") if more else ""),
                     click=(lambda: self.key("pgdn")) if more else None)


class Screen:
    def __init__(self, app):
        self.app = app

    def render(self, w, h):
        return []

    def key(self, k):
        pass

    def tick(self):
        pass

    def animating(self):
        return False

    def on_reload(self):
        pass

    def on_show(self):
        """Called when the screen comes back to the top (after a pop)."""
        pass


class MenuScreen(Screen):
    """A titled menu of choices, optionally with info lines above it."""

    def __init__(self, app, crumbs, items, on_pick, intro=None, question="What do you want to do?", right=""):
        super().__init__(app)
        self.crumbs, self.intro, self.question, self.right = crumbs, intro, question, right
        self.menu = Menu(items, on_pick=on_pick)

    def render(self, w, h):
        body = Body(self.app)
        intro = self.intro(w) if callable(self.intro) else (self.intro or [])
        for ln in intro:
            body.add(ln)
        if intro:
            body.add()
        if self.question:
            body.add("   " + b(self.question))
            body.add()
        self.menu.render(body, w, h - 6 - len(body))
        return chrome(self.app, w, h, self.crumbs, body,
                      [("↑↓", "move"), ("→", "select"), ("←", "back"), ("q", "quit")],
                      self.right() if callable(self.right) else self.right)

    def animating(self):
        return callable(self.intro)

    def key(self, k):
        if k == "q":
            self.app.quit()
            return
        if self.menu.key(k) == "back":
            self.app.pop()


# ═══════════════════════════════════════ generic screens ═══════════════════════════════════════

class Pager(Screen):
    """Scrollable text: command output, READMEs, help."""

    def __init__(self, app, crumbs, producer, hints=None):
        super().__init__(app)
        self.crumbs, self.producer, self.top = crumbs, producer, 0
        self.lines, self.width = None, None
        self.hints = hints

    def render(self, w, h):
        if self.width != w:
            try:
                self.lines = self.producer(w - 6) or [muted("Nothing to show.")]
            except Exception as e:  # never crash the menu over a viewer
                self.lines = [c(f"Couldn't load this: {e}", T.red)]
            self.width = w
        rows = h - 6
        self.top = max(0, min(self.top, len(self.lines) - rows))
        body = ["   " + fit(ln, w - 5, pad=False) for ln in self.lines[self.top:self.top + rows]]
        right = ""
        if len(self.lines) > rows:
            pct = 100 if self.top + rows >= len(self.lines) else int(100 * (self.top + rows) / len(self.lines))
            right = muted(f"{pct}%")
        return chrome(self.app, w, h, self.crumbs, body,
                      self.hints or [("↑↓", "scroll"), ("space", "page"), ("←", "back")], right)

    def key(self, k):
        _, h = self.app.size
        page = max(1, h - 8)
        if k in ("up", "k"):
            self.top -= 1
        elif k in ("down", "j"):
            self.top += 1
        elif k in ("pgup", "b"):
            self.top -= page
        elif k in ("pgdn", " "):
            self.top += page
        elif k == "home":
            self.top = 0
        elif k == "end":
            self.top = 10 ** 9
        elif k in ("left", "esc", "q", "backspace", "h", "enter"):
            self.app.pop()
        self.top = max(0, self.top)


class Action:
    """One thing you can do to an item. fn(item) may return 'reload' (refresh the list), 'pop' (go back) or None."""

    def __init__(self, icon, label, fn, hint="", danger=False):
        self.icon, self.label, self.fn, self.hint, self.danger = icon, label, fn, hint, danger


class ActionScreen(Screen):
    """'What do you want to do with X?' A card about the item plus a menu of actions."""

    def __init__(self, app, crumbs, card, actions, parent=None, it=None):
        super().__init__(app)
        self.crumbs, self.card, self.parent, self.it = crumbs, card, parent, it
        self.actions_fn = actions
        self.menu = None
        self.rebuild()

    def rebuild(self):
        acts = self.actions_fn() if callable(self.actions_fn) else self.actions_fn
        items = []
        for i, a in enumerate(acts):
            if a is None:
                continue
            if isinstance(a, str):
                items.append(section(a))
            else:
                items.append(item(i, a.icon, a.label, a.hint, act=a, color=T.red if a.danger else None))
        sel = self.menu.current["key"] if self.menu and self.menu.current else None
        self.menu = Menu(items, sel, on_pick=self.pick)

    def pick(self, it):
        res = it["act"].fn(self.it)
        if res == "reload":
            self.app.pop_to(self.parent)
            if self.parent and hasattr(self.parent, "reload"):
                self.parent.reload()
        elif res == "pop":
            self.app.pop_to(self.parent)
        elif res == "stay":
            self.rebuild()

    def render(self, w, h):
        body = Body(self.app)
        card = self.card(w) if callable(self.card) else self.card
        for ln in card:
            body.add("   " + fit(ln, w - 5, pad=False))
        body.add()
        body.add("   " + b("What do you want to do?"))
        body.add()
        self.menu.render(body, w, h - 6 - len(body))
        return chrome(self.app, w, h, self.crumbs, body, [("↑↓", "move"), ("→", "do it"), ("←", "back")])

    def animating(self):
        return callable(self.card)

    def key(self, k):
        if k == "q":
            self.app.quit()
        elif self.menu.key(k) == "back":
            self.app.pop()


class Col:
    """A column in a ListScreen. get(item) -> text (may be coloured). width=None means 'take what's left'."""

    def __init__(self, title, get, width=None, align="<"):
        self.title, self.get, self.width, self.align = title, get, width, align


class ListScreen(Screen):
    """
    The workhorse: a table of items loaded in the background, with search-as-you-type,
    an optional details pane, checkboxes for bulk actions, auto-refresh and mouse support.
    """

    def __init__(self, app, crumbs, columns, load, *, ident=None, on_open=None, actions=None, detail=None,
                 summary=None, empty="Nothing here.", loading="Loading…", filterable=True, refresh=0,
                 checkable=False, bulk=None, extra_keys=None, hints=None, search_text=None, card=None, side=None):
        super().__init__(app)
        self.side = side  # fn(item): the ··· at the end of a row
        self.crumbs, self.columns, self.load_fn = crumbs, columns, load
        self.ident = ident or (lambda it: id(it))
        self.on_open, self.actions, self.detail = on_open, actions, detail
        self.summary, self.empty, self.loading = summary, empty, loading
        self.filterable, self.refresh, self.checkable, self.bulk = filterable, refresh, checkable, bulk
        self.extra_keys = extra_keys or {}
        self.extra_hints = hints
        self.search_text = search_text
        self.card = card
        self.items, self.error = None, None
        self.q, self.sel_id, self.top = "", None, 0
        self.checked = set()
        self.loaded_at = 0
        self._loading = False
        self.reload()

    # data ------------------------------------------------------------------
    def reload(self):
        if self._loading:
            return
        self._loading = True

        def work():
            try:
                items = self.load_fn()
                self.items, self.error = list(items or []), None
            except Exception as e:  # show the problem instead of crashing
                self.items, self.error = self.items or [], str(e)
            self.loaded_at = time.time()
            self._loading = False
            self.app.dirty = True

        threading.Thread(target=work, daemon=True).start()

    def tick(self):
        if self.refresh and not self._loading and self.items is not None and time.time() - self.loaded_at > self.refresh:
            self.reload()

    def animating(self):
        return self.items is None or self._loading

    def on_reload(self):
        self.reload()

    def text_of(self, it):
        if self.search_text:
            return self.search_text(it)
        return " ".join(strip_ansi(str(col.get(it))) for col in self.columns)

    def visible(self):
        items = self.items or []
        if not self.q.strip():
            return items
        terms = self.q.lower().split()
        out = []
        for it in items:
            t = self.text_of(it).lower()
            if all(term in t for term in terms):
                out.append(it)
        return out

    def current(self, vis=None):
        vis = self.visible() if vis is None else vis
        if not vis:
            return None
        for it in vis:
            if self.ident(it) == self.sel_id:
                return it
        self.sel_id = self.ident(vis[0])
        return vis[0]

    def move(self, d):
        vis = self.visible()
        if not vis:
            return
        cur = self.current(vis)
        i = next((k for k, it in enumerate(vis) if it is cur), 0)
        i = (i + d) % len(vis) if abs(d) == 1 else max(0, min(len(vis) - 1, i + d))
        self.sel_id = self.ident(vis[i])

    def open(self, it):
        if it is None:
            return
        if self.on_open:
            res = self.on_open(it)
            if res == "reload":
                self.reload()
            return
        if self.actions:
            acts = self.actions(it)
            card = self.card(it) if self.card else [b(strip_ansi(str(self.columns[0].get(it))))]
            self.app.push(ActionScreen(self.app, self.crumbs + [b(fit(strip_ansi(str(self.columns[0].get(it))), 40, pad=False))],
                                       card, acts, parent=self, it=it))

    def toggle(self, it):
        k = self.ident(it)
        if k in self.checked:
            self.checked.discard(k)
        else:
            self.checked.add(k)

    def checked_items(self):
        return [it for it in (self.items or []) if self.ident(it) in self.checked]

    # drawing ---------------------------------------------------------------
    def render(self, w, h):
        app = self.app
        body = Body(app)
        vis = self.visible()
        cur = self.current(vis)
        if self.summary and self.items is not None:
            try:
                for ln in (self.summary(self.items) or []):
                    body.add("   " + fit(ln, w - 5, pad=False))
                body.add()
            except Exception:
                pass
        if self.filterable:
            cursor = INV + " " + INV_OFF
            if self.q:
                body.add("   " + accent("⌕") + "  " + self.q + cursor)
            else:
                body.add("   " + muted("⌕") + "  " + cursor + muted("type to filter"))
            body.add()
        wide = self.detail is not None and w >= 110
        lw = (w * 58 // 100) if wide else w - 2
        # column widths
        cols = self.columns
        mark_w = 4 if self.checkable else 0
        fixed = sum(col.width for col in cols if col.width) + 2 * (len(cols) - 1)
        flex = max(8, (lw - 4 - mark_w - fixed) // max(1, sum(1 for col in cols if not col.width)))
        widths = [col.width or flex for col in cols]
        if any(col.title for col in cols):
            head = " " * (3 + mark_w) + "  ".join(fit(col.title, wd) if col.align == "<" else rjust(col.title, wd)
                                                  for col, wd in zip(cols, widths))
            body.add(b(muted(fit(head, lw, pad=False))))
        rows = h - 6 - len(body) - (0 if wide or not self.detail or not cur else 3)
        lines = []
        if self.items is None:
            lines.append(("   " + accent(spinner()) + " " + muted(self.loading() if callable(self.loading) else self.loading), None))
        elif self.error:
            lines.append(("   " + bad(self.error), None))
        elif not vis:
            lines.append(("   " + muted(f"Nothing matches “{self.q}”." if self.q else self.empty), None))
        else:
            sel_i = next((k for k, it in enumerate(vis) if it is cur), 0)
            if sel_i < self.top:
                self.top = sel_i
            if sel_i >= self.top + rows:
                self.top = sel_i - rows + 1
            self.top = max(0, min(self.top, max(0, len(vis) - rows)))
            for it in vis[self.top:self.top + rows]:
                cells = []
                for col, wd in zip(cols, widths):
                    v = str(col.get(it))
                    cells.append(fit(v, wd) if col.align == "<" else rjust(fit(v, wd, pad=False), wd))
                mark = ""
                if self.checkable:
                    mark = (accent("■") if self.ident(it) in self.checked else faint("□")) + "   "
                selected = it is cur
                if self.side:
                    cells[-1] = fit(str(cols[-1].get(it)), widths[-1] - 5) + "  " + (accent("···") if selected else faint("···"))
                text = " " + (accent("❯") if selected else " ") + " " + mark + "  ".join(cells)
                text = bg(T.sel) + fit(text, lw) + BG_OFF if selected else fit(text, lw, pad=False)
                if self.checkable:
                    lines.append((text, lambda it=it: (self.toggle(it), setattr(self, "sel_id", self.ident(it)))))
                else:
                    lines.append((text, lambda it=it: (setattr(self, "sel_id", self.ident(it)), self.open(it))))
        if wide and cur:
            dw = w - lw - 6
            det = self.detail(cur, dw) or []
            for i in range(max(rows, 0)):
                left, click = lines[i] if i < len(lines) else ("", None)
                right = det[i] if i < len(det) else ""
                body.add(fit(left, lw) + "  " + faint("│") + "  " + fit(right, dw, pad=False), click=click, x1=lw)
        else:
            for text, click in lines:
                body.add(text, click=click)
            if self.side and vis:
                for i, it in enumerate(vis[self.top:self.top + rows]):
                    app.hits.setdefault(body.top + len(body) - len(lines) + i, []).insert(0, (w - 9, w, lambda it=it: (setattr(self, "sel_id", self.ident(it)), self.side(it))))
            if self.detail and cur and not wide:
                while len(body) < h - 6 - 3:
                    body.add()
                det = [ln for ln in (self.detail(cur, w - 6) or []) if strip_ansi(ln).strip()]
                body.add()
                for ln in det[:2]:
                    body.add("   " + fit(ln, w - 6, pad=False))
        n = len(vis)
        total = len(self.items or [])
        right = ""
        if self.items is not None:
            right = muted(f"{n} of {total}" if self.q else f"{total}")
            if self._loading:
                right = muted(spinner() + " ") + right
            if self.checkable and self.checked:
                right = accent(f"{len(self.checked)} selected  ") + right
        hints = [("↑↓", "move")]
        if self.checkable:
            hints += [("space", "select"), ("enter", self.bulk[0] if self.bulk else "go")]
        elif self.on_open or self.actions:
            hints.append(("→", "open"))
        hints += list(self.extra_hints or [])
        hints.append(("esc", "clear") if self.q else ("←", "back"))
        return chrome(app, w, h, self.crumbs, body, hints, right)

    def key(self, k):
        if k in self.extra_keys and not (self.filterable and self.q and len(k) == 1):
            res = self.extra_keys[k](self.current())
            if res == "reload":
                self.reload()
            return
        if k == "up":
            self.move(-1)
        elif k == "down":
            self.move(1)
        elif k == "pgup":
            self.move(-10)
        elif k == "pgdn":
            self.move(10)
        elif k == "home":
            vis = self.visible()
            if vis:
                self.sel_id = self.ident(vis[0])
        elif k == "end":
            vis = self.visible()
            if vis:
                self.sel_id = self.ident(vis[-1])
        elif k == " " and self.checkable:
            cur = self.current()
            if cur is not None:
                self.toggle(cur)
                self.move(1)
        elif k in ("enter", "right"):
            if self.checkable:
                if self.bulk:
                    chosen = self.checked_items()
                    if not chosen and self.current() is not None:
                        chosen = [self.current()]
                    res = self.bulk[1](chosen)
                    if res == "reload":
                        self.checked.clear()
                        self.reload()
            else:
                self.open(self.current())
        elif k == "left":
            self.app.pop()
        elif k == "esc":
            if self.q:
                self.q, self.sel_id = "", None
            else:
                self.app.pop()
        elif k == "backspace":
            self.q, self.sel_id = self.q[:-1], None
        elif k == "ctrl-u":
            self.q, self.sel_id = "", None
        elif self.filterable and len(k) == 1 and k.isprintable() and not (k == " " and not self.q):
            self.q, self.sel_id, self.top = self.q + k, None, 0


class DashScreen(Screen):
    """A live information panel (built in the background), optionally with actions below it."""

    def __init__(self, app, crumbs, load, refresh=0, actions=None, loading="Gathering info…", hints=None):
        super().__init__(app)
        self.crumbs, self.load_fn, self.refresh = crumbs, load, refresh
        self.loading = loading
        self.lines, self.err, self.width = None, None, None
        self.loaded_at, self._busy = 0, False
        self.actions_fn = actions
        self.menu = None
        self.extra_hints = hints
        self.rebuild_menu()

    def rebuild_menu(self):
        if not self.actions_fn:
            return
        acts = self.actions_fn()
        items = []
        for i, a in enumerate(acts):
            if isinstance(a, str):
                items.append(section(a))
            elif a is not None:
                items.append(item(i, a.icon, a.label, a.hint, act=a, color=T.red if a.danger else None))
        sel = self.menu.current["key"] if self.menu and self.menu.current else None
        self.menu = Menu(items, sel, on_pick=self.pick)

    def pick(self, it):
        res = it["act"].fn(None)
        if res in ("reload", "stay"):
            self.rebuild_menu()
            self.reload()

    def reload(self):
        if self._busy or self.width is None:
            return
        self._busy = True
        width = self.width

        def work():
            try:
                self.lines, self.err = self.load_fn(width), None
            except Exception as e:
                self.err = str(e)
            self.loaded_at = time.time()
            self._busy = False
            self.app.dirty = True

        threading.Thread(target=work, daemon=True).start()

    def tick(self):
        if self.width and not self._busy and (self.lines is None and self.err is None
                                              or self.refresh and time.time() - self.loaded_at > self.refresh):
            self.reload()

    def on_reload(self):
        self.reload()

    def animating(self):
        return self.lines is None or self._busy

    def render(self, w, h):
        if self.width != w:
            self.width = w
            if self.lines is not None:
                self.reload()
            else:
                self.reload()
        body = Body(self.app)
        if self.lines is None and not self.err:
            body.add("   " + accent(spinner()) + " " + muted(self.loading))
        else:
            if self.err:
                body.add("   " + bad(self.err))
            for ln in self.lines or []:
                if isinstance(ln, tuple):
                    body.add("   " + fit(ln[0], w - 5, pad=False), click=ln[1])
                else:
                    body.add("   " + fit(ln, w - 5, pad=False))
        if self.menu:
            body.add()
            self.menu.render(body, w, h - 6 - len(body))
        right = muted(spinner()) if self._busy and self.lines is not None else ""
        hints = [("↑↓", "move"), ("→", "do it")] if self.menu else []
        hints += list(self.extra_hints or []) + [("r", "refresh"), ("←", "back")]
        return chrome(self.app, w, h, self.crumbs, body, hints, right)

    def key(self, k):
        if k == "r":
            self.reload()
            return
        if k == "q":
            self.app.quit()
            return
        if self.menu:
            if self.menu.key(k) == "back":
                self.app.pop()
        elif k in ("left", "esc", "backspace", "enter"):
            self.app.pop()


class RunScreen(Screen):
    """Runs a command and shows its output live (handles progress lines that rewrite themselves)."""

    def __init__(self, app, crumbs, args, summary=None, cwd=None, title=None, extras=None, on_done=None):
        super().__init__(app)
        self.crumbs, self.args, self.summary_fn, self.cwd = crumbs, args, summary, cwd
        self.title = title
        self.extras = extras or []  # [(key, label, fn)]
        self.on_done = on_done
        self._done_called = False
        self.lines, self.partial = [], ""
        self.proc, self.code = None, None
        self.started = 0
        self.follow, self.top = True, 0
        self.start()

    def start(self):
        self.lines, self.partial, self.code = [], "", None
        self._done_called = False
        self.started = time.time()
        self.follow = True
        try:
            self.proc = subprocess.Popen(self.args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.cwd,
                                         stdin=subprocess.DEVNULL, start_new_session=True)
        except OSError as e:
            self.lines, self.code = [bad(str(e))], -1
            return
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            chunk = self.proc.stdout.read1(4096) if hasattr(self.proc.stdout, "read1") else self.proc.stdout.read(1)
            if not chunk:
                break
            text = dec.decode(chunk)
            text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
            for ch_line in re.split(r"(\n)", text):
                if ch_line == "\n":
                    self.lines.append(self.partial)
                    self.partial = ""
                else:
                    if "\r" in ch_line:
                        self.partial = ch_line.split("\r")[-1] or self.partial
                    else:
                        self.partial += ch_line
            self.app.dirty = True
        self.code = self.proc.wait()
        if self.partial:
            self.lines.append(self.partial)
            self.partial = ""
        self.app.dirty = True

    def tick(self):
        if self.code is not None and self.on_done and not self._done_called:
            self._done_called = True
            self.on_done(self.code)

    def stop(self):
        if self.proc and self.code is None:
            try:
                os.killpg(self.proc.pid, 15)
            except OSError:
                pass

    def animating(self):
        return self.code is None

    def render(self, w, h):
        body = Body(self.app)
        out = self.lines + ([self.partial] if self.partial else [])
        if self.summary_fn:
            try:
                for ln in self.summary_fn(out, self.code is not None) or []:
                    body.add("   " + fit(ln, w - 5, pad=False))
            except Exception:
                pass
            body.add()
        status = (accent(spinner()) + " " + muted(f"running… {int(time.time() - self.started)}s")) if self.code is None else \
            (ok("finished") if self.code == 0 else bad(f"stopped (exit {self.code})"))
        body.add("   " + status + "   " + faint(" ".join(shlex.quote(a) for a in self.args)))
        body.add()
        rows = h - 6 - len(body)
        if self.follow:
            self.top = max(0, len(out) - rows)
        self.top = max(0, min(self.top, max(0, len(out) - rows)))
        for ln in out[self.top:self.top + rows]:
            body.add("   " + muted("│ ") + fit(ln, w - 7, pad=False))
        hints = [("↑↓", "scroll")] + [(k, label) for k, label, _ in self.extras]
        hints.append(("esc", "stop" if self.code is None else "back"))
        if self.code is not None:
            hints.insert(1, ("r", "run again"))
        return chrome(self.app, w, h, self.crumbs, body, hints)

    def key(self, k):
        if k in ("up", "pgup"):
            self.follow = False
            self.top -= 1 if k == "up" else 10
        elif k in ("down", "pgdn"):
            self.top += 1 if k == "down" else 10
            out_len = len(self.lines) + (1 if self.partial else 0)
            if self.top >= out_len - 5:
                self.follow = True
        elif k == "r" and self.code is not None:
            self.start()
        elif any(k == ek for ek, _, _ in self.extras):
            next(fn for ek, _, fn in self.extras if ek == k)()
        elif k in ("esc", "left", "q", "backspace"):
            if self.code is None:
                self.stop()
                if k == "esc":
                    return
            self.app.pop()

    def on_leave(self):
        self.stop()


# ═══════════════════════════════════════ question flows ═══════════════════════════════════════

class Step:
    def __init__(self, kind, key, prompt, options=None, default=None, placeholder="", validate=None, when=None,
                 show=None, run=None, note=None, done_prompt=None, final=False, secret=False):
        self.kind, self.key, self.prompt = kind, key, prompt
        self.options, self.default, self.placeholder = options, default, placeholder
        self.validate, self.when, self.show, self.run = validate, when, show, run
        self.note, self.done_prompt, self.final, self.secret = note, done_prompt, final, secret  # secret: only dots on the screen


def yesno(v):
    return "Yes" if v else "No"


class Flow(Screen):
    """A short conversation: one question at a time, earlier answers stay visible above."""

    def __init__(self, app, title, steps, done, crumbs=None):
        super().__init__(app)
        self.title, self.steps, self.done = title, steps, done
        self.crumbs = crumbs or [b(title)]
        self.answers, self.history, self.shown = {}, [], {}
        self.err, self.i = None, 0
        self.buf, self.cur = "", 0
        self.opts, self.osel = [], 0
        self.yes = True
        self.task_result, self.finished = None, False
        self.go(0)

    def prompt(self, s):
        return s.prompt(self.answers) if callable(s.prompt) else s.prompt

    def go(self, i, skip=True):
        while skip and i < len(self.steps) and self.steps[i].when and not self.steps[i].when(self.answers):
            i += 1
        if i >= len(self.steps):
            self.finished = True
            self.done(self, self.answers)
            return
        self.i, self.err = i, None
        s = self.steps[i]
        if s.kind == "text":
            d = s.default(self.answers) if callable(s.default) else s.default
            self.buf = str(self.answers.get(s.key, d or ""))
            self.cur = len(self.buf)
        elif s.kind == "select":
            self.opts = s.options(self.answers) if callable(s.options) else s.options
            prev = self.answers.get(s.key, s.default)
            self.osel = next((j for j, o in enumerate(self.opts) if o[0] == prev), 0)
        elif s.kind == "confirm":
            self.yes = bool(self.answers.get(s.key, True if s.default is None else s.default))
        elif s.kind == "task":
            self.task_result = None

            def work():
                try:
                    lines = s.run(self.answers)
                except Exception as e:
                    lines = [c(f"✗ {e}", T.red)]
                self.task_result = lines
                self.app.dirty = True

            threading.Thread(target=work, daemon=True).start()

    def submit(self, value, shown=None):
        s = self.steps[self.i]
        if s.validate:
            err = s.validate(value, self.answers)
            if err:
                self.err = err
                return
        self.answers[s.key] = value
        self.shown[self.i] = shown if shown is not None else "••••••••" if s.secret else (s.show(value) if s.show else str(value))
        self.history.append(self.i)
        self.go(self.i + 1)

    def back(self):
        s = self.steps[self.i]
        if s.final or not self.history:
            self.app.pop()
            return
        i = self.history.pop()
        self.shown.pop(i, None)
        if self.steps[i].kind == "task":
            self.app.pop()
            return
        self.go(i, skip=False)

    def tick(self):
        s = self.steps[self.i] if not self.finished else None
        if s and s.kind == "task" and self.task_result is not None:
            lines, self.task_result = self.task_result, None
            self.app.reload()
            self.submit(True, shown=lines)

    def animating(self):
        return not self.finished and self.steps[self.i].kind == "task"

    def render(self, w, h):
        bar_ = faint("│")
        top = ["   " + faint("┌") + "  " + b(self.title), "   " + bar_]
        hist = []
        for j in self.history:
            s = self.steps[j]
            if s.kind == "task":
                hist.append("   " + c("◇", T.green) + "  " + (s.done_prompt or self.prompt(s)))
                hist += ["   " + bar_ + "  " + ln for ln in self.shown[j]]
            else:
                hist.append("   " + c("◇", T.green) + "  " + muted(self.prompt(s)))
                hist.append("   " + bar_ + "  " + self.shown[j])
            hist.append("   " + bar_)
        cur, clicks = [], {}
        if not self.finished:
            s = self.steps[self.i]
            col = T.yellow if self.err else T.accent
            abar = c("│", col)
            icon = c("▲", T.yellow) if self.err else c(spinner(), T.accent) if s.kind == "task" else c("◆", T.accent)
            cur.append("   " + icon + "  " + b(self.prompt(s)))
            if s.note:
                for ln in wrap(s.note(self.answers) if callable(s.note) else s.note, w - 12):
                    cur.append("   " + abar + "  " + muted(ln))
            room = max(3, h - 6 - len(top) - len(cur) - 4)
            for ln, click in self.body(s, w - 10, room):
                if click:
                    clicks[len(cur)] = click
                cur.append("   " + abar + "  " + ln)
            if self.err:
                cur.append("   " + abar + "  " + c(self.err, T.yellow))
            cur.append("   " + c("└", col))
        room = h - 6
        if len(top) + len(hist) + len(cur) > room:
            keep = max(0, room - len(top) - len(cur) - 1)
            hist = ["   " + faint("┊")] + (hist[len(hist) - keep:] if keep else [])
        body = Body(self.app)
        for ln in top + hist:
            body.add(ln)
        for i, ln in enumerate(cur):
            click = clicks.get(i)
            if isinstance(click, tuple):  # (x0, x1, fn) pairs for side-by-side choices
                for x0, x1, fn in click:
                    self.app.hit(body.top + len(body), x0, x1, fn)
                body.add(ln)
            else:
                body.add(ln, click=click)
        return chrome(self.app, w, h, self.crumbs, body, self.hints())

    def body(self, s, w, room):
        if s.kind == "text":
            if not self.buf:
                ph = s.placeholder or " "
                return [(INV + ph[0] + INV_OFF + muted(ph[1:]), None)]
            buf = "•" * len(self.buf) if s.secret else self.buf
            at = buf[self.cur] if self.cur < len(buf) else " "
            return [(buf[:self.cur] + INV + at + INV_OFF + buf[self.cur + 1:], None)]
        if s.kind == "select":
            out = []
            start = max(0, min(self.osel - room // 2, len(self.opts) - room))
            for j in range(start, min(len(self.opts), start + room)):
                _, label, hint = self.opts[j]
                if j == self.osel:
                    ln = accent("●") + " " + b(label) + ("   " + muted(hint) if hint else "")
                else:
                    ln = muted("○ " + label)
                out.append((ln, lambda j=j: self.click_option(j)))
            if start > 0:
                out[0] = (faint("↑ ") + out[0][0], out[0][1])
            if start + room < len(self.opts):
                out[-1] = (out[-1][0] + faint("  ↓"), out[-1][1])
            return out
        if s.kind == "confirm":
            yes = accent("●") + " " + b("Yes") if self.yes else muted("○ Yes")
            no = accent("●") + " " + b("No") if not self.yes else muted("○ No")
            x = 6  # "   │  "
            return [(yes + faint("  /  ") + no,
                     ((x, x + 6, lambda: self.submit(True, shown="Yes")),
                      (x + 11, x + 17, lambda: self.submit(False, shown="No"))))]
        if s.kind == "task":
            return [(muted("working on it…"), None)]
        return []

    def click_option(self, j):
        self.osel = j
        val, label, _ = self.opts[j]
        self.submit(val, shown=label)

    def hints(self):
        if self.finished:
            return []
        k = self.steps[self.i].kind
        if k == "text":
            return [("enter", "continue"), ("esc", "back")]
        if k == "select":
            return [("↑↓", "choose"), ("→", "confirm"), ("←", "back")]
        if k == "confirm":
            return [("←→", "choose"), ("enter", "confirm"), ("y/n", "quick answer"), ("esc", "back")]
        return []

    def key(self, k):
        if self.finished:
            return
        s = self.steps[self.i]
        if s.kind == "text":
            if k == "enter":
                self.submit(self.buf.strip())
                return
            if k == "esc":
                self.back()
                return
            if k == "left":
                self.cur = max(0, self.cur - 1)
            elif k == "right":
                self.cur = min(len(self.buf), self.cur + 1)
            elif k == "home":
                self.cur = 0
            elif k == "end":
                self.cur = len(self.buf)
            elif k == "word-left":
                self.cur = len(re.sub(r"\S*\s*$", "", self.buf[:self.cur]))
            elif k == "word-right":
                m = re.match(r"\s*\S*", self.buf[self.cur:])
                self.cur += len(m.group()) if m else 0
            elif k == "backspace":
                if self.cur:
                    self.buf = self.buf[:self.cur - 1] + self.buf[self.cur:]
                    self.cur -= 1
            elif k == "delete":
                self.buf = self.buf[:self.cur] + self.buf[self.cur + 1:]
            elif k == "ctrl-u":
                self.buf, self.cur = self.buf[self.cur:], 0
            elif k == "ctrl-k":
                self.buf = self.buf[:self.cur]
            elif k == "ctrl-w":
                head = re.sub(r"\S*\s*$", "", self.buf[:self.cur])
                self.buf, self.cur = head + self.buf[self.cur:], len(head)
            elif len(k) == 1 and k.isprintable():
                self.buf = self.buf[:self.cur] + k + self.buf[self.cur:]
                self.cur += 1
            else:
                return
            self.err = None
        elif s.kind == "select":
            if k in ("up", "k", "shift-tab"):
                self.osel = (self.osel - 1) % len(self.opts)
                self.err = None
            elif k in ("down", "j", "tab"):
                self.osel = (self.osel + 1) % len(self.opts)
                self.err = None
            elif k in ("enter", "right", " "):
                self.click_option(self.osel)
            elif k in ("left", "esc", "backspace"):
                self.back()
            elif len(k) == 1 and k.isdigit() and 0 < int(k) <= len(self.opts):
                self.click_option(int(k) - 1)
        elif s.kind == "confirm":
            if k in ("left", "right", "tab", "h", "l", "up", "down"):
                self.yes = not self.yes
                self.err = None
            elif k in ("y", "Y"):
                self.yes = True
                self.submit(True, shown="Yes")
            elif k in ("n", "N"):
                self.yes = False
                self.submit(False, shown="No")
            elif k in ("enter", " "):
                self.submit(self.yes, shown=yesno(self.yes))
            elif k in ("esc", "backspace"):
                self.back()


def confirm(app, title, prompt, on_yes, note=None, crumbs=None, default=True):
    """Ask a single yes/no question; on yes, close the question and run on_yes()."""

    def done(flow, a):
        app.pop()
        if a.get("ok"):
            on_yes()

    return Flow(app, title, [Step("confirm", "ok", prompt, default=default, note=note, show=yesno)], done, crumbs)


def ask(app, title, prompt, on_answer, placeholder="", default="", validate=None, note=None, crumbs=None):
    """Ask for one line of text; on enter, close the question and run on_answer(text)."""

    def done(flow, a):
        app.pop()
        on_answer(a["v"])

    return Flow(app, title, [Step("text", "v", prompt, placeholder=placeholder, default=default, validate=validate,
                                  note=note)], done, crumbs)


def choose(app, title, prompt, options, on_choice, note=None, crumbs=None, default=None):
    """Pick one of [(value, label, hint)]; on pick, close the question and run on_choice(value)."""

    def done(flow, a):
        app.pop()
        on_choice(a["v"])

    return Flow(app, title, [Step("select", "v", prompt, options=options, note=note, default=default)], done, crumbs)


# ═══════════════════════════════════════ the app ═══════════════════════════════════════

class App:
    def __init__(self, cd_file=None):
        self.cd_file = cd_file
        self.state = State()
        self.stack = []
        self.dirty = True
        self.running = True
        self.exit = None
        self._toast = None
        self.term = None
        self.status_bar = None  # (width) -> (line at the very bottom, codes for the window title)
        self._title, self._minute, self._shown = "", 0, []
        self.size = (80, 24)
        self.hits = {}
        self.reload_hooks = []  # things to refresh on ctrl-r (e.g. project list)
        self.later = []  # things to do once the screen is up (e.g. open a tool that needs the terminal)
        self.finish_hooks = []  # called after the screen is restored, e.g. to print where we're going

    # clicks ----------------------------------------------------------------
    def hit(self, row, x0, x1, fn):
        self.hits.setdefault(row, []).append((x0, x1, fn))

    def drop_hits(self, lo, hi):
        for r in list(self.hits):
            if lo <= r < hi:
                del self.hits[r]

    def dispatch(self, key):
        self.stack[-1].key(key)
        self.dirty = True

    # navigation ------------------------------------------------------------
    def push(self, screen):
        self.stack.append(screen)
        self.dirty = True

    def pop(self):
        if len(self.stack) > 1:
            gone = self.stack.pop()
            if hasattr(gone, "on_leave"):
                gone.on_leave()
            self.stack[-1].on_show()
        else:
            self.quit()
        self.dirty = True

    def pop_to(self, screen):
        if screen is None or screen not in self.stack:
            self.pop()
            return
        while self.stack[-1] is not screen:
            gone = self.stack.pop()
            if hasattr(gone, "on_leave"):
                gone.on_leave()
        screen.on_show()
        self.dirty = True

    def home(self):
        while len(self.stack) > 1:
            gone = self.stack.pop()
            if hasattr(gone, "on_leave"):
                gone.on_leave()
        self.stack[0].on_show()
        self.dirty = True

    def quit(self):
        self.running = False

    def exit_to(self, path, cmd=None):
        self.exit = (Path(path), cmd)
        self.running = False

    def reload(self, hard=False):
        for fn in self.reload_hooks:
            fn(hard)
        for s in self.stack:
            s.on_reload()
        self.dirty = True

    def toast(self, msg, kind="ok"):
        icon, col = {"ok": ("✓", T.green), "err": ("✗", T.red), "info": ("•", T.accent)}[kind]
        self._toast = (c(icon + " " + msg, col), time.time() + (4.5 if kind == "err" else 2.8))
        self.dirty = True

    def current_toast(self):
        if self._toast and time.time() < self._toast[1]:
            return self._toast[0]
        return ""

    def external(self, cmd, title=None, cwd=None, pause=True, after=None):
        """Leave the menu, run `cmd` in the real terminal (so passwords and prompts work), then come back."""
        term = self.term
        if term is None:
            return
        term.suspend()
        try:
            print()
            print("  \x1b[1;31m░▒▓WRA1TH\x1b[0m  " + (title or "Running"))
            print("  $ " + cmd)
            print()
            try:
                code = subprocess.call(cmd, shell=True, cwd=cwd) if WINDOWS else subprocess.call(["/bin/zsh", "-c", cmd], cwd=cwd)
            except KeyboardInterrupt:
                code = 130
            print()
            if code == 0:
                print("  Done.")
            else:
                print(f"  Finished with exit code {code}.")
            if pause:
                try:
                    input("  Press Return to go back to WRA1TH… ")
                except (EOFError, KeyboardInterrupt):
                    pass
        finally:
            term.resume()
            self.dirty = True
        if after:
            after(code)
        return code

    # loop ------------------------------------------------------------------
    def busy(self):
        top = self.stack[-1]
        return top.animating() or bool(self._toast and time.time() < self._toast[1] + 0.2)

    def draw(self, whole=True):
        """whole: every line, also those that look the same as last time. Something else may have written over them."""
        w, h = self.size
        self.hits = {}
        bar, title = self.status_bar(w) if self.status_bar and w >= 50 and h >= 16 else ("", "")
        h -= bool(bar)
        if w < 50 or h < 15:
            msg = "Make the window a little bigger"
            lines = [""] * (h // 2) + [" " * max(0, (w - vlen(msg)) // 2) + muted(msg)]
        else:
            lines = self.stack[-1].render(w, h)
        lines = (lines + [""] * h)[:h]
        if bar:
            lines.append(bar)
            h += 1
        out = []
        if title != self._title:  # window title, and the progress on the taskbar icon
            out.append(title)
            self._title = title
        lines = ["\x1b[0m" + BG_OFF + FG_OFF + fit(ln, w, pad=False) + "\x1b[0m" + BG_OFF + "\x1b[K" for ln in lines]
        if whole or len(lines) != len(self._shown):
            out.append("\x1b[H" + "\r\n".join(lines))
        else:
            out += [f"\x1b[{i}H{ln}" for i, (ln, was) in enumerate(zip(lines, self._shown), 1) if ln != was]
        self._shown = lines
        if out:
            self.term.write("\x1b[?2026h" + "".join(out) + "\x1b[?2026l")

    def handle(self, k):
        if isinstance(k, Mouse):
            if not k.down:
                return
            if k.b & 64:  # scroll wheel
                self.stack[-1].key("up" if (k.b & 1) == 0 else "down")
                return
            if k.b & 3 or k.b & 32:  # only plain left clicks
                return
            for x0, x1, fn in self.hits.get(k.y, ()):
                if x0 <= k.x < x1:
                    fn()
                    return
            return
        if k == "ctrl-c":
            self.quit()
        elif k == "ctrl-r":
            self.reload(hard=True)
            self.toast("Refreshed", "info")
        else:
            self.stack[-1].key(k)

    def run(self, term, screens):
        self.term = term
        if not WINDOWS:
            dark = term.background_is_dark()
            if dark is not None:
                set_theme(dark)
        for s in screens:
            self.push(s)
        keys = Keys(term.fd, term.pending)
        while self.later:
            self.later.pop(0)()
        while self.running:
            size = term.size()
            if size != self.size:
                self.size, self.dirty = size, True
            self.stack[-1].tick()
            if not self.running:
                break
            if self.status_bar and int(time.time() // 60) != self._minute:
                self._minute, self.dirty = int(time.time() // 60), True
            whole, self.dirty = self.dirty, False
            if whole or self.busy():
                self.draw(whole)
            got = keys.read(0.06 if self.busy() else 0.2)
            text = "".join(k for k in got if isinstance(k, str) and len(k) == 1)
            if len(text) > 3 and len(text) == len(got) and re.match(r"['\"]?(/|~|[A-Za-z]:\\|\\\\)", text) and hasattr(self.stack[-1], "dropped"):
                self.stack[-1].dropped(text)  # a file dragged onto the window
                got, self.dirty = [], True
            for k in got:
                self.handle(k)
                self.dirty = True
                if not self.running:
                    break
        for s in reversed(self.stack):
            if hasattr(s, "on_leave"):
                s.on_leave()

    def finish(self):
        """After the screen is restored: hand a folder (and maybe a command) to the shell."""
        for fn in self.finish_hooks:
            fn()
        if not self.exit:
            return
        path, cmd = self.exit
        if self.cd_file:
            try:
                with open(self.cd_file, "w", encoding="utf-8") as f:
                    f.write(f"{path}\n{cmd or ''}\n")
            except OSError as e:
                print(c(f"  couldn't hand the folder to your shell: {e}", T.red))
        else:
            print("  " + muted("(run through the `mac` shell function to jump there automatically)"))
            print(f"  cd {shlex.quote(str(path))}")
