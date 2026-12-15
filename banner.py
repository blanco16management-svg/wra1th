"""The banner: FORENSIC drawn pixel by pixel, two pixels per character cell, so it can tear and split like a bad signal."""
from __future__ import annotations

import random
import time

from tui import BG_OFF, BLACK, FG_OFF, bg, fg, mix, rgb

GLYPHS = {
    "F": ["1111111", "1111111", "11     ", "11     ", "111111 ", "111111 ", "11     ", "11     ", "11     ", "11     "],
    "O": [" 11111 ", "1111111", "11   11", "11   11", "11   11", "11   11", "11   11", "11   11", "1111111", " 11111 "],
    "R": ["111111 ", "1111111", "11   11", "11   11", "1111111", "111111 ", "11 111 ", "11  111", "11   11", "11   11"],
    "E": ["1111111", "1111111", "11     ", "11     ", "111111 ", "111111 ", "11     ", "11     ", "1111111", "1111111"],
    "N": ["11   11", "111  11", "111  11", "1111 11", "11 1 11", "11 1 11", "11 1111", "11  111", "11  111", "11   11"],
    "S": [" 111111", "1111111", "11     ", "111    ", " 11111 ", "  11111", "    111", "     11", "1111111", "111111 "],
    "I": ["11"] * 10,
    "C": [" 111111", "1111111", "11     ", "11     ", "11     ", "11     ", "11     ", "11     ", "1111111", " 111111"],
}
TOP, BOTTOM = rgb("ffffff"), rgb("e3122d")
BLOOD, GHOST, ICE = rgb("c40d27"), rgb("570814"), rgb("3f9fb0")
INTRO, BURST = 1.25, 0.42
ROWS = 6


def letters(word="FORENSIC"):
    rows = [""] * 10
    for i, ch in enumerate(word):
        for y in range(10):
            rows[y] += ("  " if i else "") + GLYPHS[ch][y]
    return rows


ART = letters()
WIDTH = len(ART[0])


def on(x, y):
    return 0 <= y < 10 and 0 <= x < WIDTH and ART[y][x] == "1"


def draw(width, power, seed=0):
    """Six lines of text. `power` 0 is the clean banner, 1 a lost signal."""
    r = random.Random(seed)
    height, left = ROWS * 2, 4
    shift, split = [0] * height, [0] * height
    if power > 0:
        y = 0
        while y < height:  # torn strips, each pulled sideways
            n = r.randint(1, 4)
            torn = r.random() < 0.35 + power * 0.6
            dx, sp = (int(r.gauss(0, 1) * (2 + 22 * power * power)), r.randint(1, 2 + int(5 * power))) if torn else (0, 1 if power > 0.25 else 0)
            for k in range(y, min(height, y + n)):
                shift[k], split[k] = dx, sp
            y += n
    lines, grid = [], []
    for y in range(height):
        row, gy = [], y - 1
        for x in range(width):
            gx = x - left - shift[y]
            a, z = on(gx - split[y], gy), on(gx + split[y], gy)
            if a and z or split[y] == 0 and a:
                col = mix(TOP, BOTTOM, min(1, max(0, gy - 3) / 4) ** 0.8)
                col = mix(col, BLACK, 0.13) if y % 2 else col  # scan lines
            elif a:
                col = BLOOD
            elif z:
                col = ICE if power > 0 else BLOOD
            elif on(gx - 1, gy - 1) and not power > 0.5:
                col = GHOST
            else:
                col = None
            if power > 0 and r.random() < power * power * 0.16:
                col = r.choice((BLOOD, GHOST, GHOST, ICE, None, None))
            row.append(col)
        if power > 0.3 and r.random() < power * 0.22:  # a line drops out
            row = [GHOST if r.random() < 0.5 else None for _ in row]
        grid.append(row)
    for y in range(0, height, 2):
        out, f0, b0 = [], None, None
        for up, low in zip(grid[y], grid[y + 1]):
            if up is None and low is None:
                if b0 is not None:
                    out.append(BG_OFF)
                    b0 = None
                out.append(" ")
                continue
            ch, f, g = ("▀", up, low) if up is not None else ("▄", low, None)
            if f != f0:
                out.append(fg(f))
                f0 = f
            if g != b0:
                out.append(bg(g) if g is not None else BG_OFF)
                b0 = g
            out.append(ch)
        lines.append("".join(out) + BG_OFF + FG_OFF)
    return lines


class Banner:
    """Plays the intro once, then stands still apart from a short glitch now and then."""

    def __init__(self, still=False):
        self.still, self.began, self.next = still, None, None
        self.clean = None

    def skip(self):
        self.began = time.time() - INTRO

    def power(self):
        now = time.time()
        if self.still:
            return 0.0
        if self.began is None:
            self.began = now
        t = now - self.began
        if t < INTRO:
            return max(0.04, (1 - t / INTRO) ** 1.4)
        if self.next is None or now > self.next + BURST:
            self.next = now + random.uniform(4, 10)
        if now >= self.next:
            x = (now - self.next) / BURST
            return 0.5 * (1 - abs(2 * x - 1)) + 0.1
        return 0.0

    def moving(self):
        return self.power() > 0

    def lines(self, width):
        p = self.power()
        if p:
            return draw(width, p, int(time.time() * 16))
        if not self.clean or self.clean[0] != width:
            self.clean = (width, draw(width, 0))
        return self.clean[1]
