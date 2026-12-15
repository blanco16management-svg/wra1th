"""Makes the pictures in the README from what WRA1TH really prints.

  python pictures.py record OUT     runs WRA1TH with the invented PC from demo.py and writes down what the terminal showed (Windows and Mac)
  python pictures.py draw IN OUT    turns that into PNG and GIF. Needs pyte, pillow and the program resvg"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAIN = HERE.parents[1] / "wra1th" / "main.py"
WINDOWS = os.name == "nt"


# ═══════════════════════════════════════ recording ═══════════════════════════════════════

class Window:
    """A terminal nobody sees. Everything it shows is kept, with the time."""

    def __init__(self, argv, cols, rows, cwd, env):
        self.size, self.log, self.start, self.mark = (cols, rows), [], time.time(), 0
        if WINDOWS:
            import threading
            import winpty
            self.p = winpty.PtyProcess.spawn(argv, dimensions=(rows, cols), cwd=str(cwd), env=env)
            threading.Thread(target=self.listen, daemon=True).start()
            return
        import fcntl
        import pty
        import struct
        import termios
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.chdir(cwd)
            os.execvpe(argv[0], argv, env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def listen(self):
        while True:
            try:
                self.log.append((time.time() - self.start, self.p.read(65536)))
            except (EOFError, OSError):
                return

    def wait(self, quiet=1.2, most=60):
        """Until it has said something and then been quiet for a moment."""
        begin, had = time.time(), self.mark
        last = begin
        while time.time() - begin < most:
            n = len(self.log)
            if WINDOWS:
                time.sleep(0.05)
            else:
                import select
                if select.select([self.fd], [], [], 0.05)[0]:
                    try:
                        self.log.append((time.time() - self.start, os.read(self.fd, 65536).decode("utf-8", "replace")))
                    except OSError:
                        return
            if len(self.log) > n:
                last = time.time()
            if len(self.log) > had and time.time() - last > quiet:
                return

    def type(self, text, enter=True, slow=0.07):
        for ch in text:
            self.send(ch)
            self.wait(slow, 1)
        if enter:
            time.sleep(0.35)
            self.mark = len(self.log)
            self.send("\r")

    def send(self, text):
        self.p.write(text) if WINDOWS else os.write(self.fd, text.encode())

    def close(self, path):
        self.p.terminate(force=True) if WINDOWS else os.kill(self.pid, 9)
        path.write_text(json.dumps({"cols": self.size[0], "rows": self.size[1], "log": self.log}), encoding="utf-8")


def record(out):
    import demo
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    home = Path("C:/Users/Mila") if WINDOWS else Path(tempfile.mkdtemp()).resolve()
    box = home / "Downloads"
    box.mkdir(parents=True, exist_ok=True)
    demo.scan(box / "MILA-PC.wra1th")
    if not WINDOWS:
        demo.history(box / "History")
    (box / "invoice.pdf.exe").write_bytes((Path(os.environ["SystemRoot"], "System32", "where.exe") if WINDOWS else Path("/bin/ls")).read_bytes()[:40000])
    run = box / "start.py"  # the name of the computer is invented too
    run.write_text(f"import platform, runpy, sys\nplatform.node = lambda: 'MILA-PC'\nsys.argv[0] = {str(MAIN)!r}\nsys.path.insert(0, {str(MAIN.parent)!r})\nrunpy.run_path({str(MAIN)!r}, run_name='__main__')\n", encoding="utf-8")
    env = {**os.environ, "WRA1TH_HOME": str(home / "settings"), "WRA1TH_QUIET": "1", "TERM": "xterm-256color", "COLORTERM": "truecolor", "PYTHONUTF8": "1"}
    if WINDOWS:
        demo.history(home / "AppData/Local/Google/Chrome/User Data/Default/History")
        env.update(LOCALAPPDATA=str(home / "AppData/Local"), USERPROFILE=str(home), WT_SESSION="1")
        (box / "start.ps1").write_text(f"function global:prompt {{ \"PS $($PWD.Path)> \" }}\nfunction global:wra1th {{ & '{sys.executable}' -X utf8 '{run}' @args }}\nClear-Host\n", encoding="utf-8")
        shell = ["powershell", "-NoLogo", "-NoProfile", "-NoExit", "-ExecutionPolicy", "Bypass", "-File", str(box / "start.ps1")]
    else:
        env.update(HOME=str(home), PS1="$ ")
        (home / "wra1th").write_text(f"#!/bin/sh\nexec {sys.executable} -X utf8 '{run}' \"$@\"\n")
        (home / "wra1th").chmod(0o755)
        env["PATH"] = f"{home}:{env['PATH']}"
        shell = ["/bin/sh"]

    def shot(name, cols, rows, *steps):
        w = Window(shell, cols, rows, box, env)
        w.wait(2.5 if WINDOWS else 0.6)
        for s in steps:
            if callable(s):
                s(w)
            else:
                w.type(s)
                w.wait(2.5 if WINDOWS else 1.2)
        w.close(out / f"{name}.json")
        print(name)

    start = "wra1th" if WINDOWS else "wra1th easy"
    shot("menu", 92, 15, start)
    shot("tour", 112, 32, start, "1", "1", "" if WINDOWS else "History", "1", "shader")
    shot("scan", 112, 22, "wra1th open MILA-PC.wra1th")
    shot("history", 112, 18, "wra1th history History shader" if not WINDOWS else "wra1th history shader")
    shot("check", 92, 15, "wra1th check invoice.pdf.exe")
    shot("big", 112, 30, "wra1th menu", lambda w: w.wait(60, 5))
    web_page(box / "MILA-PC.wra1th", out)


def web_page(scan, out):
    """The same scan as a web page, seen in a real browser."""
    sys.path.insert(0, str(MAIN.parent))
    import scanning
    from readers import page
    about, _, r = scanning.read_scan(scan)
    html = page.build(r, about)
    (out / "page.html").write_text(html, encoding="utf-8")
    chrome = next((p for p in (Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe", Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe") if p.is_file()), None)
    for look in ("dark", "light") if chrome else ():
        one = out / f"page-{look}.html"
        one.write_text(html.replace('theme(store.get("theme") ||', f'theme("{look}" ||'), encoding="utf-8")
        subprocess.run([str(chrome), "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars", "--force-device-scale-factor=2", "--window-size=1280,900", f"--user-data-dir={tempfile.mkdtemp()}",
                        f"--screenshot={out / f'page-{look}.png'}", one.as_uri()], timeout=90)
        one.unlink()


# ═══════════════════════════════════════ drawing ═══════════════════════════════════════

INK, PAPER, BAR, EDGE = "#e6e1e3", "#0e0b0d", "#1b1518", "#3a2d33"
NAMED = {"black": "#3b3438", "red": "#ff5566", "green": "#7bd88f", "brown": "#f2c066", "blue": "#7aa2f7", "magenta": "#c792ea", "cyan": "#79d4e6", "white": "#d5ced1",
         "brightblack": "#8d8187", "brightred": "#ff7482", "brightgreen": "#9be8ab", "brightbrown": "#ffd58a", "brightblue": "#9dbcff", "brightmagenta": "#dbb0f5", "brightcyan": "#a3e6f3", "brightwhite": "#ffffff"}
SIZE, LINE, TOP, PAD = 15, 20, 38, 18
WIDE = SIZE * 0.60205  # how wide one letter of Menlo is


def color(name, other):
    if name == "default":
        return other
    return NAMED.get(name) or ("#" + name if re.fullmatch(r"[0-9a-fA-F]{6}", name) else other)


def shape(ch, x, y, c):
    """Blocks, lines and dots are drawn, so they always meet without gaps."""
    n, w, h = ord(ch), WIDE, LINE
    box = lambda a, b, cw, ch_, o=1: f'<rect x="{x + a * w:.2f}" y="{y + b * h:.2f}" width="{cw * w + (0.4 if cw == 1 else 0):.2f}" height="{ch_ * h + (0.3 if ch_ == 1 else 0):.2f}" fill="{c}" shape-rendering="crispEdges"' + (f' fill-opacity="{o}"' if o != 1 else "") + "/>"
    if ch in "░▒▓":
        return box(0, 0, 1, 1, {"░": .25, "▒": .5, "▓": .75}[ch])
    if 0x2581 <= n <= 0x2588:
        part = (n - 0x2580) / 8
        return box(0, 1 - part, 1, part)
    if 0x2589 <= n <= 0x258F:
        return box(0, 0, (0x2590 - n) / 8, 1)
    if ch in "▀▐":
        return box(0, 0, 1, .5) if ch == "▀" else box(.5, 0, .5, 1)
    if 0x2800 <= n <= 0x28FF:
        dots = ((0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2), (0, 3), (1, 3))
        return "".join(f'<circle cx="{x + (.28 + a * .46) * w:.2f}" cy="{y + (.14 + b * .24) * h:.2f}" r="1.25" fill="{c}"/>' for i, (a, b) in enumerate(dots) if n >> i & 1)
    ends = {"─": "lr", "━": "lr", "│": "ud", "┃": "ud", "┌": "rd", "╭": "rd", "┐": "ld", "╮": "ld", "└": "ru", "╰": "ru", "┘": "lu", "╯": "lu", "├": "udr", "┤": "udl", "┬": "lrd", "┴": "lru", "┼": "lrud"}.get(ch)
    if ends:
        mx, my = x + w / 2, y + h / 2
        to = {"l": (x - .2, my), "r": (x + w + .2, my), "u": (mx, y - .2), "d": (mx, y + h + .2)}
        if ch in "╭╮╰╯":
            a, b = (to[e] for e in ends)
            return f'<path d="M{a[0]:.2f} {a[1]:.2f}Q{mx:.2f} {my:.2f} {b[0]:.2f} {b[1]:.2f}" fill="none" stroke="{c}" stroke-width="1.3"/>'
        return "".join(f'<path d="M{mx:.2f} {my:.2f}L{to[e][0]:.2f} {to[e][1]:.2f}" stroke="{c}" stroke-width="{2.4 if ch in "━┃" else 1.3}"/>' for e in ends)
    return None


def logo(width, height, title, words, zoom=1.0):
    """The burning letters from the program itself, as a header for the README and for links people share."""
    sys.path.insert(0, str(MAIN.parent))
    os.environ.update(WRA1TH_HOME=tempfile.mkdtemp(), COLORTERM="truecolor", TERM="xterm-256color")
    import banner
    import pyte
    cols = banner.WIDTH + 2 * banner.LEFT + 1
    screen = pyte.Screen(cols, banner.ROWS)
    pyte.Stream(screen).feed("\r\n".join(banner.draw(cols, 3.0)))
    left, top = (width - cols * WIDE * zoom) / 2, (height - (banner.ROWS * LINE * zoom + 92)) / 2
    art = "".join(shape(screen.buffer[y][x].data, x * WIDE, y * LINE, color(screen.buffer[y][x].fg, INK)) or "" for y in range(banner.ROWS) for x in range(cols) if screen.buffer[y][x].data.strip())
    glow = '<radialGradient id="g" cx="50%" cy="38%" r="62%"><stop offset="0" stop-color="#4a0d18"/><stop offset=".55" stop-color="#1c0a0f"/><stop offset="1" stop-color="#0e0b0d"/></radialGradient>'
    below = top + banner.ROWS * LINE * zoom
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}"><defs>{glow}</defs><rect width="{width}" height="{height}" rx="14" fill="url(#g)"/>'
            f'<g transform="translate({left:.1f} {top:.1f}) scale({zoom})">{art}</g>'
            f'<g font-family="Helvetica Neue" text-anchor="middle"><text x="{width / 2}" y="{below + 42:.0f}" font-size="31" font-weight="bold" fill="#fff4f2">{escape(title)}</text>'
            f'<text x="{width / 2}" y="{below + 76:.0f}" font-size="18" fill="#c9b4ba">{escape(words)}</text></g></svg>')


def svg(screen, title, rows=None, cursor=False):
    """One terminal window."""
    rows = rows or screen.lines
    w, h = screen.columns * WIDE + 2 * PAD, rows * LINE + TOP + PAD + 8
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0f}" height="{h:.0f}" viewBox="0 0 {w:.0f} {h:.0f}"><rect x=".5" y=".5" width="{w - 1:.1f}" height="{h - 1:.1f}" rx="10" fill="{PAPER}" stroke="{EDGE}"/>',
           f'<path d="M1 {TOP}V10.5A9.5 9.5 0 0 1 10.5 1H{w - 10.5:.1f}A9.5 9.5 0 0 1 {w - 1:.1f} 10.5V{TOP}Z" fill="{BAR}"/><g stroke="#a3979c" stroke-width="1.2" fill="none"><path d="M{w - 106:.0f} 20h10M{w - 28:.0f} 15l10 10M{w - 18:.0f} 15l-10 10"/><rect x="{w - 67:.0f}" y="15" width="10" height="10"/></g>',
           f'<g font-family="Menlo" font-size="13"><text x="{PAD}" y="24.5" fill="#ff3b4e" font-weight="bold">&gt;_</text><text x="{PAD + 26}" y="24.5" fill="#cfc5c9">{escape(title)}</text></g>',
           f'<g font-family="Menlo" font-size="{SIZE}" xml:space="preserve">']
    for y in range(rows):
        line, top, x = screen.buffer[y], TOP + 10 + y * LINE, 0
        while x < screen.columns:
            ch = line[x]
            fg, bg = color(ch.fg, INK), color(ch.bg, None)
            if ch.reverse:
                fg, bg = bg or PAPER, fg
            left = PAD + x * WIDE
            if bg:
                out.append(f'<rect x="{left:.2f}" y="{top}" width="{WIDE + .4:.2f}" height="{LINE + .3}" fill="{bg}"/>')
            if ch.data.strip():
                out.append(shape(ch.data, left, top, fg) or f'<text x="{left:.2f}" y="{top + 15}" fill="{fg}"' + (' font-weight="bold"' if ch.bold else "") + (' text-decoration="underline"' if ch.underscore else "") + f">{escape(ch.data)}</text>")
            x += 1
    if cursor and screen.cursor.y < rows:
        out.append(f'<rect x="{PAD + screen.cursor.x * WIDE:.2f}" y="{TOP + 10 + screen.cursor.y * LINE + 1}" width="{WIDE:.2f}" height="{LINE - 2}" fill="{INK}" fill-opacity=".8"/>')
    return "\n".join(out) + "</g></svg>"


def png(text, path, zoom=2):
    subprocess.run(["resvg", "--zoom", str(zoom), "--resources-dir", str(HERE), "-", str(path)], input=text.encode(), check=True)


def play(path):
    """(the screen at the end, [(time, the screen then)])"""
    import copy
    import pyte
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    screen = pyte.Screen(d["cols"], d["rows"])
    stream, frames = pyte.Stream(screen), []
    for t, text in d["log"]:
        stream.feed(re.sub(r"\x1b\[\?9001[hl]|\x1b\[\?1004[hl]|\x1b\[>[0-9;]*[a-zA-Z]|\x1b\[<[0-9;]*u", "", text))
        frames.append((t, copy.deepcopy(screen)))
    return screen, frames


def used(screen):
    return max((y + 1 for y in range(screen.lines) if screen.display[y].strip()), default=1)


def draw(src, out):
    from PIL import Image
    src, out = Path(src), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    png(logo(1200, 372, "See what really happened on a PC.", "Websites, programs, USB sticks, logins and deleted files, all on one timeline"), out / "header.png")
    png(logo(1280, 640, "See what really happened on a PC.", "One line in PowerShell. Nothing to set up, and the scan never leaves your computer.", 1.45), out / "share.png", 1)
    for look in ("dark", "light"):
        if (src / f"page-{look}.png").exists():
            pic = Image.open(src / f"page-{look}.png").convert("RGB")
            pic.crop((0, 0, pic.width, pic.width * 9 // 16)).quantize(256, dither=Image.Dither.NONE).save(out / f"page-{look}.png", optimize=True)
    for name in ("menu", "scan", "history", "check", "big"):
        if (src / f"{name}.json").exists():
            screen, _ = play(src / f"{name}.json")
            png(svg(screen, "PowerShell", used(screen)), out / f"{name}.png")
    screen, frames = play(src / "tour.json")
    keep = [f for i, f in enumerate(frames) if i + 1 == len(frames) or frames[i + 1][0] - f[0] > 0.04]
    with tempfile.TemporaryDirectory() as d, ThreadPoolExecutor(8) as pool:
        files = [Path(d) / f"{i}.png" for i in range(len(keep))]
        list(pool.map(lambda x: png(svg(x[0][1], "PowerShell", cursor=True), x[1], 1.5), zip(keep, files)))
        pics = [Image.open(f).convert("RGB") for f in files]
    long = [min(3600, max(60, int((b[0] - a[0]) * 1000))) for a, b in zip(keep, keep[1:])] + [5000]
    colors = pics[len(pics) // 2].quantize(160)  # one palette for all, so nothing flickers
    pics = [p.quantize(palette=colors, dither=Image.Dither.NONE) for p in pics]
    pics, long = [pics[-1], *pics[:-1]], [long[-1], *long[:-1]]  # begins with the result, so it's never an empty window
    pics[0].save(out / "tour.gif", save_all=True, append_images=pics[1:], duration=long, loop=0, optimize=True)
    for f in sorted(out.iterdir()):
        print(f"{f.stat().st_size / 1024:6.0f} KB  {f.name}")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(HERE))
    record(sys.argv[2]) if sys.argv[1] == "record" else draw(sys.argv[2], sys.argv[3])
