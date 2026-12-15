"""The banner: WRAITH, solid at the top and dissolving into red smoke below. Only the letters are drawn, never a background."""
from __future__ import annotations

import math
import random
import time

import tui
from tui import BG_OFF, FG_OFF, bg, fg, mix, rgb

GLYPHS = {
    "W": ["111    111", "111    111", "111 11 111", "111 11 111", "1111111111", "1111111111", "1111  1111", "1111  1111", "111    111", "11      11"],
    "R": ["11111111 ", "111111111", "111   111", "111   111", "111111111", "11111111 ", "111 111  ", "111  111 ", "111   111", "111   111"],
    "A": ["   111   ", "  11111  ", " 111 111 ", "111   111", "111   111", "111111111", "111111111", "111   111", "111   111", "111   111"],
    "I": ["111"] * 10,
    "T": ["111111111", "111111111"] + ["   111   "] * 8,
    "H": ["111   111", "111   111", "111   111", "111   111", "111111111", "111111111", "111   111", "111   111", "111   111", "111   111"],
}
STOPS = [rgb("ffffff"), rgb("ffd9dd"), rgb("ff5a69"), rgb("e3122d"), rgb("9c0c20"), rgb("5c0a16")]
LIGHT = [rgb("2a070d"), rgb("5c0a16"), rgb("9c0c20"), rgb("d40f2b"), rgb("e8485a"), rgb("f0929c")]
ICE = rgb("8fe3f2")
ROWS, LEFT, TALL = 9, 4, 18  # lines of text; every line holds two rows of pixels
HIGH, SOLID = 14, 9  # the letters are this many pixels high, and solid down to here
INTRO, SWEEP, AWAKE = 1.5, 7.0, 90.0


def letters(word="WRAITH"):
    return ["  ".join(GLYPHS[ch][y] for ch in word) for y in range(10)]


ART = letters()
WIDTH = len(ART[0])
_r = random.Random(7)
GRID = [[_r.random() for _ in range(64)] for _ in range(64)]


def noise(x, y):
    """Soft random hills between 0 and 1, the same every time you ask."""
    x0, y0 = math.floor(x), math.floor(y)
    fx, fy = x - x0, y - y0
    fx, fy = fx * fx * (3 - 2 * fx), fy * fy * (3 - 2 * fy)
    a, b = GRID[y0 & 63], GRID[(y0 + 1) & 63]
    i, j = x0 & 63, (x0 + 1) & 63
    top, low = a[i] + (a[j] - a[i]) * fx, b[i] + (b[j] - b[i]) * fx
    return top + (low - top) * fy


def on(x, y):
    return 0 <= y < HIGH and 0 <= x < WIDTH and ART[y * 10 // HIGH][x] == "1"


def density(x, y, t, formed):
    """How much of a pixel is there: 1 is solid, 0 is nothing. y runs on below the letters, where only smoke is."""
    if formed < 1:  # the letters gather out of the smoke, from the top down
        gather = formed * 2.2 - y / TALL - noise(x * 0.22 + 9, y * 0.3 - t * 1.6) * 0.9
    else:
        gather = 1.0
    if on(x, y) and y < SOLID:
        return max(0.0, min(1.0, gather))
    wob = (noise(x * 0.16, y * 0.3 - t * 0.55) - 0.5) * max(0, y - SOLID) * 1.05  # further down, the smoke wanders more
    up = y if y < HIGH else HIGH - 1 - (y - HIGH) * 0.4
    if not (on(round(x + wob), round(up)) or on(x, y) and y < SOLID + 3):
        return 0.0
    fade = 1.3 - (y - SOLID) / 10.5
    puff = noise(x * 0.42 + 20, y * 0.5 - t * 0.9)
    return max(0.0, min(1.0, (fade - puff * 0.8) * min(1.0, max(0.0, gather + 0.25))))


def draw(width, t=0.0, formed=1.0, sweep=None):
    stops = STOPS if tui.T.dark else LIGHT
    lines = []
    for row in range(ROWS):
        out, f0, b0 = [" " * LEFT], None, None
        for x in range(min(WIDTH + 3, width - LEFT - 1)):
            y = row * 2
            a, z = density(x, y, t, formed), density(x, y + 1, t, formed)
            col = [tui.gradient_at(stops, (y + k) / (TALL - 2)) for k in (0, 1)]
            if sweep is not None:  # a cold light passing over the letters
                near = max(0.0, 1 - abs(x - sweep + y * 0.7) / 4)
                col = [mix(q, ICE, near * 0.75) for q in col]
            f = g = None
            if a > 0.82 and z > 0.82:
                ch, f, g = "▀", col[0], col[1]
            elif a > 0.82 and z < 0.3:
                ch, f = "▀", col[0]
            elif z > 0.82 and a < 0.3:
                ch, f = "▄", col[1]
            else:
                m = (a + z) / 2
                ch = "▓" if m > 0.62 else "▒" if m > 0.4 else "░" if m > 0.14 else " "
                f = None if ch == " " else col[1]
            if g != b0:
                out.append(bg(g) if g is not None else BG_OFF)
                b0 = g
            if f is not None and f != f0:
                out.append(fg(f))
                f0 = f
            out.append(ch)
        lines.append("".join(out) + BG_OFF + FG_OFF)
    return lines


class Banner:
    """The letters form once, then the smoke keeps drifting until you've been away for a while."""

    def __init__(self, still=False):
        self.still, self.began, self.seen = still, None, time.time()
        self.cache = (None, [])

    def skip(self):
        self.seen = time.time()
        if self.began is not None:
            self.began = min(self.began, time.time() - INTRO)

    def moving(self):
        return not self.still and (self.began is None or time.time() - self.seen < AWAKE)

    def lines(self, width):
        if self.still:
            return self.at(width, 3.0, 1.0, None)
        now = time.time()
        if self.began is None:
            self.began = now
        t = now - self.began
        into = (t - INTRO) % SWEEP
        sweep = into * 60 - 6 if t > INTRO and into * 60 < WIDTH + 24 else None
        return self.at(width, round(t * 12) / 12, min(1.0, t / INTRO), sweep)

    def at(self, width, t, formed, sweep):
        key = (width, t, formed, sweep and round(sweep), tui.T.dark)
        if self.cache[0] != key:
            self.cache = (key, draw(width, t, formed, sweep))
        return self.cache[1]
