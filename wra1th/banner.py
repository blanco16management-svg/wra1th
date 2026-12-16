"""The banner: WRA1TH in molten red, falling apart into ash while sparks rise around it. Only letters and dots are drawn, never a background."""
from __future__ import annotations

import math
import os
import random
import time

import tui
from tui import FG_OFF, fg, mix, rgb

GLYPHS = {
    "W": ["111    111", "111    111", "111 11 111", "111 11 111", "1111111111", "1111111111", "1111  1111", "1111  1111", "111    111", "11      11"],
    "R": ["11111111 ", "111111111", "111   111", "111   111", "111111111", "11111111 ", "111 111  ", "111  111 ", "111   111", "111   111"],
    "A": ["   111   ", "  11111  ", " 111 111 ", "111   111", "111   111", "111111111", "111111111", "111   111", "111   111", "111   111"],
    "1": ["  111  ", " 1111  ", "11111  ", "  111  ", "  111  ", "  111  ", "  111  ", "  111  ", "1111111", "1111111"],
    "T": ["111111111", "111111111"] + ["   111   "] * 8,
    "H": ["111   111", "111   111", "111   111", "111   111", "111111111", "111111111", "111   111", "111   111", "111   111", "111   111"],
}
STOPS = [rgb("ffffff"), rgb("ffb3ba"), rgb("ff4456"), rgb("f01733"), rgb("d40f2b"), rgb("a80c22"), rgb("6e0a18")]
LIGHT = [rgb("2a070d"), rgb("5c0a16"), rgb("9c0c20"), rgb("d40f2b"), rgb("e8485a"), rgb("f0929c")]
ICE, HOT = rgb("8fe3f2"), rgb("fff1dc")
FINE = not tui.WINDOWS or bool(os.environ.get("WT_SESSION"))  # the old Windows window has no letters made of dots
DOTS = ((1, 8), (2, 16), (4, 32), (64, 128))  # which dot of ⣿ is which
ROWS, LEFT, TALL = 9, 4, 18  # lines of text; every line holds two rows of pixels
HIGH, SOLID = 14, 12  # the letters are this many pixels high, and solid down to here
INTRO, SWEEP, AWAKE = 1.6, 7.0, 90.0


def letters(word="WRA1TH"):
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
    return 0 <= y < HIGH and 0 <= x < WIDTH and ART[int(y) * 10 // HIGH][x] == "1"


def grain(x, y):
    """A fixed speck of dust for every dot, so the ash twinkles instead of flickering."""
    return GRID[(y * 7 + x // 64) & 63][(x * 5 + y * 3) & 63]


def density(x, y, t, formed):
    """How much of a spot is there: 1 is solid, 0 is nothing. y runs on below the letters, where only ash is."""
    if formed < 1:  # the letters gather out of the ash, from the top down
        gather = formed * 2.2 - y / TALL - noise(x * 0.22 + 9, y * 0.3 - t * 1.6) * 0.9
    else:
        gather = 1.0
    xi = math.floor(x + 0.5)
    if y < SOLID:
        return max(0.0, min(1.0, gather)) if on(xi, y) else 0.0
    wob = (noise(x * 0.16, y * 0.3 - t * 0.55) - 0.5) * (y - SOLID) * 1.9  # further down, the ash wanders more
    up = y if y < HIGH else HIGH - 1 - (y - HIGH) * 0.8
    if not (on(math.floor(x + wob + 0.5), up) or on(xi, y)):
        return 0.0
    fade = 1.35 - (y - SOLID) / 6
    puff = noise(x * 0.42 + 20, y * 0.5 - t * 0.9)
    return max(0.0, min(1.0, (fade - puff * 0.8) * min(1.0, max(0.0, gather + 0.25))))


def embers(width, t):
    """Sparks that rise and go out, anywhere in the window. {(row, column): (dots, heat)}"""
    out = {}
    for n in range(width // 3):
        r = GRID[n & 63]
        life = 2.2 + r[1] * 3.2
        turn, age = divmod(t / life + r[2], 1.0)
        if turn < 1 and t < 1:
            continue
        q = GRID[(n * 3 + int(turn) * 11) & 63]
        x = q[5] * width + math.sin(age * 5 + r[3] * 6) * (1.5 + r[4] * 3) + age * 5
        y = (1.04 - age * (0.65 + q[6] * 0.5)) * ROWS
        row, col = math.floor(y), math.floor(x)
        if 0 <= row < ROWS and 0 <= col < width:
            heat = (1 - age) ** 0.7 * (0.65 + 0.35 * math.sin(t * 9 + n * 2.1))
            bit = DOTS[min(3, int((y - row) * 4))][int((x - col) * 2)]
            out[row, col] = (out.get((row, col), (0, 0))[0] | bit, max(heat, 0.12))
    return out


def draw(width, t=0.0, formed=1.0, sweep=None, crack=0.0):
    dark = tui.T.dark
    stops, hot, deep = (STOPS, HOT, rgb("8a0a1e")) if dark else (LIGHT, rgb("ff3347"), rgb("2a070d"))
    glow = [rgb("ffe9c9"), rgb("ff8a4c"), rgb("e3122d"), rgb("5c0a16")] if dark else [rgb("d40f2b"), rgb("e8485a"), rgb("f0929c"), rgb("f7cdd2")]
    lines, sparks = [], embers(width - 1, t)
    for row in range(ROWS):
        out, f0, y = [], None, row * 2
        jump = round((GRID[(row * 5 + int(t * 24)) & 63][int(t * 24) & 63] - 0.5) * 9 * crack) if crack and GRID[(row + int(t * 24)) & 63][9] > 0.45 else 0  # the picture tears for a moment
        for at in range(width - 1):
            x, ch, f = at - LEFT - jump, " ", None
            if -3 <= x <= WIDTH + 3:
                a, z = density(x, y, t, formed), density(x, y + 1, t, formed)
                if a > 0.82 and z > 0.82:
                    ch = "█"
                elif a > 0.82 and z < 0.3:
                    ch = "▀"
                elif z > 0.82 and a < 0.3:
                    ch = "▄"
                elif not FINE:
                    m = (a + z) / 2
                    ch = "▓" if m > 0.62 else "▒" if m > 0.4 else "░" if m > 0.14 else " "
                elif row * 2 + 2 > SOLID or formed < 1:
                    bits, fall = 0, int(t * 5)  # the ash sinks while the sparks rise
                    for k in range(4):
                        for m in (0, 1):
                            if density(x - 0.25 + m * 0.5, y + k * 0.5, t, formed) > 0.04 + grain(at * 2 + m, row * 4 + k - fall) * 0.95:
                                bits |= DOTS[k][m]
                    ch = chr(0x2800 + bits) if bits else " "
                if ch != " ":
                    f = tui.gradient_at(stops, min(1.0, (y + 0.5) / (TALL - 2)))
                    heat = noise(x * 0.11 - t * 0.35, y * 0.28 + t * 0.75)  # molten veins that wander through the letters
                    if heat > 0.58:
                        f = mix(f, hot, min(0.8, round((heat - 0.58) * 28) / 10))
                    elif heat < 0.36 and 1 < y < SOLID:
                        f = mix(f, deep, min(0.5, round((0.36 - heat) * 24) / 10))
                    if sweep is not None:  # a cold light passing over the letters
                        f = mix(f, ICE, max(0.0, 1 - abs(x - sweep + y * 0.7) / 5) * 0.9)
                    if jump:
                        f = mix(f, ICE, 0.55)
            spark = sparks.get((row, at))
            if spark and ch not in "█▀▄▓":
                ch = chr(0x2800 + (spark[0] | (ord(ch) - 0x2800 if ch > "\u2800" else 0))) if FINE else "•" if spark[1] > 0.6 else "·"
                f = tui.gradient_at(glow, 1 - min(1.0, spark[1]))
            if f is not None and f != f0:
                out.append(fg(f))
                f0 = f
            out.append(ch)
        lines.append("".join(out) + FG_OFF)
    return lines


REST = round((INTRO + (WIDTH + 24) / 60) * 15) / 15  # when the letters are there and the light has passed over them


class Banner:
    """The letters form once. On a Mac the smoke then keeps drifting until you've been away for a while; on Windows it rests, because every picture costs the window there a lot of work."""

    def __init__(self, still=False):
        self.still, self.began, self.seen = still, None, time.time()
        self.cache = (None, [])

    def skip(self):
        self.seen = time.time()
        if self.began is not None:
            self.began = min(self.began, time.time() - INTRO)

    def moving(self):
        return not self.still and (self.began is None or (time.time() - self.began < REST + 0.2 if tui.WINDOWS else time.time() - self.seen < AWAKE))

    def lines(self, width):
        if self.still:
            return self.at(width, 3.0, 1.0, None, 0.0)
        now = time.time()
        if self.began is None:
            self.began = now
        t = now - self.began
        if tui.WINDOWS and t >= REST:
            return self.at(width, REST, 1.0, None, 0.0)
        into = (t - INTRO) % SWEEP
        sweep = into * 60 - 6 if t > INTRO and into * 60 < WIDTH + 24 else None
        since = t - INTRO if t < INTRO + 1 else into - SWEEP + 0.3  # it cracks once when it's ready, and right before every flash
        crack = 1.0 if 0 <= since < 0.28 else 0.0
        return self.at(width, round(t * 15) / 15, min(1.0, t / INTRO), sweep, crack)

    def at(self, width, t, formed, sweep, crack):
        key = (width, t, formed, sweep and round(sweep), crack, tui.T.dark)
        if self.cache[0] != key:
            self.cache = (key, draw(width, t, formed, sweep, crack))
        return self.cache[1]
