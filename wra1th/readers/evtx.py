"""Reads Windows event logs (.evtx) without any extra software."""
from __future__ import annotations

import struct

import fast
from .common import Problem, filetime, head, read_all

U16, U32, U64, I8, I16, I32, I64, F32, F64 = (struct.Struct("<" + x).unpack_from for x in "HIQbhiqfd")
NUMBERS = {3: (I8, 1), 4: (lambda d, p: (d[p],), 1), 5: (I16, 2), 6: (U16, 2), 7: (I32, 4), 8: (U32, 4), 9: (I64, 8), 10: (U64, 8), 11: (F32, 4), 12: (F64, 8)}


class El:
    __slots__ = ("tag", "attrs", "kids")

    def __init__(self, tag):
        self.tag, self.attrs, self.kids = tag, [], []


class Sub:
    __slots__ = ("i",)

    def __init__(self, i):
        self.i = i


def guid(d, p=0):
    a, b, c = struct.unpack_from("<IHH", d, p)
    t = d[p + 8:p + 16].hex()
    return f"{{{a:08x}-{b:04x}-{c:04x}-{t[:4]}-{t[4:]}}}"


def sid(d, p=0):
    n = d[p + 1]
    return f"S-{d[p]}-{int.from_bytes(d[p + 2:p + 8], 'big')}" + "".join(f"-{x}" for x in struct.unpack_from(f"<{n}I", d, p + 8))


class Chunk:
    """One 64 KB block. Names and templates are shared inside a block, so they're cached here."""

    def __init__(self, data):
        self.d, self.names, self.templates, self.plans = data, {}, {}, {}

    def name(self, off):
        if off not in self.names:
            n = U16(self.d, off + 6)[0]
            self.names[off] = self.d[off + 8:off + 8 + n * 2].decode("utf-16-le", "replace"), 8 + n * 2 + 2
        return self.names[off]

    def fragment(self, p, end):
        """Parse binary XML from p. Returns (elements, next position)."""
        root, stack, d = El(""), [], self.d
        cur = root
        attr = None
        while p < end:
            tok = d[p]
            t = tok & 0x0F if tok != 0x0F else 0x0F
            if t == 0:
                p += 1
                break
            if t == 0x0F:
                p += 4
            elif t == 1:  # <name
                off = U32(d, p + 7)[0]
                p += 11
                name, used = self.name(off)
                if off == p:
                    p += used
                if tok & 0x40:
                    p += 4
                el = El(name)
                cur.kids.append(el)
                stack.append(cur)
                cur, attr = el, None
            elif t == 2:  # >
                p += 1
                attr = None
            elif t in (3, 4):  # /> or </name>
                p += 1
                attr = None
                cur = stack.pop() if stack else root
            elif t == 5:  # text
                n = U16(d, p + 2)[0]
                self.put(cur, attr, d[p + 4:p + 4 + n * 2].decode("utf-16-le", "replace"))
                p += 4 + n * 2
            elif t == 6:  # attribute
                off = U32(d, p + 1)[0]
                p += 5
                name, used = self.name(off)
                if off == p:
                    p += used
                attr = []
                cur.attrs.append((name, attr))
            elif t == 7:
                n = U16(d, p + 1)[0]
                self.put(cur, attr, d[p + 3:p + 3 + n * 2].decode("utf-16-le", "replace"))
                p += 3 + n * 2
            elif t == 8:
                self.put(cur, attr, chr(U16(d, p + 1)[0]))
                p += 3
            elif t == 9:
                off = U32(d, p + 1)[0]
                p += 5
                name, used = self.name(off)
                if off == p:
                    p += used
                self.put(cur, attr, {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(name, ""))
            elif t == 0x0C:
                el, p = self.template(p)
                cur.kids += el
            elif t in (0x0D, 0x0E):
                self.put(cur, attr, Sub(U16(d, p + 1)[0]))
                p += 4
            else:
                raise ValueError(f"unknown token {tok:#x}")
        return root.kids, p

    @staticmethod
    def put(cur, attr, x):
        (cur.kids if attr is None else attr).append(x)

    def open(self, p):
        """A template and where its values are. Returns (where it's defined, elements, [(kind, position, size)], next position)."""
        d = self.d
        off = U32(d, p + 6)[0]
        p += 10
        if off not in self.templates:
            n = U32(d, off + 20)[0]
            self.templates[off] = self.fragment(off + 24, off + 24 + n)[0], 24 + n
        tree, used = self.templates[off]
        if off == p:
            p += used
        n = U32(d, p)[0]
        p += 4
        if n > 4096:
            raise ValueError("too many values")
        spec = struct.unpack_from("<" + "HBx" * n, d, p)
        p += 4 * n
        vals = []
        for size, kind in zip(spec[::2], spec[1::2]):
            vals.append((kind, p, size))
            p += size
        return off, tree, vals, p

    def template(self, p):
        _, tree, vals, p = self.open(p)
        vals = [self.value(*v) for v in vals]
        return [self.fill(x, vals) for x in tree], p

    # ── the short way: take the values straight out of a record, without building its elements first ──
    def whole(self, p):
        """Is there nothing but one template here? That's how Windows writes nearly all of them."""
        d = self.d
        return p + 14 < len(d) and d[p] == 0x0F and d[p + 4] == 0x0C

    def plan(self, off, tree, make):
        if off not in self.plans:
            self.plans[off] = make(tree)
        return self.plans[off]

    def say(self, parts, vals):
        out = ""
        for x in parts:
            if isinstance(x, str):
                out += x
            elif x.i < len(vals):
                kind, p, n = vals[x.i]
                if kind == 0x21 and n:
                    raise Nested
                out += self.value(kind, p, n)
        return out

    def flat(self, steps, vals, out):
        """The same as flatten(), from a plan."""
        n = 0
        for what, a, name, tag in steps:
            if what == "deeper":
                self.flat(a, vals, out)
                continue
            n += 1
            v = self.say(a, vals)
            if v:
                out.append(((name if isinstance(name, str) else self.say(name, vals)) or (tag if tag != "Data" else f"Value {n}"), v))

    def short(self, p, want):
        """The event at p as a dict. When want doesn't have it, only its provider and number are filled in and data is None."""
        off, tree, vals, _ = self.open(p + 4)
        plan = self.plan(off, tree, event_plan)
        if plan is None:
            raise Nested
        system, body = plan
        provider, eid = self.say(system["provider"], vals), int(self.say(system["id"], vals) or 0)
        if want and eid not in want.get(provider, ()):
            return {"id": eid, "provider": provider, "data": None}
        data = []
        for x in body:
            if not isinstance(x, Sub):
                self.flat(x, vals, data)
            elif x.i < len(vals) and vals[x.i][0] == 0x21 and vals[x.i][2]:  # what the event says often has a template of its own
                _, at, size = vals[x.i]
                inner = None
                if self.whole(at):
                    off, tree, more, end = self.open(at + 4)
                    inner = self.plan(("body", off), tree, body_plan) if not any(self.d[end:at + size]) else None
                if inner is None:
                    raise Nested
                for steps in inner:
                    self.flat(steps, more, data)
        return {"id": eid, "channel": self.say(system["Channel"], vals).strip(), "computer": self.say(system["Computer"], vals).strip(), "level": self.say(system["Level"], vals).strip(),
                "provider": provider, "user": self.say(system["user"], vals), "data": data}

    def fill(self, node, vals):
        if isinstance(node, Sub):
            return vals[node.i] if node.i < len(vals) else ""
        if isinstance(node, str):
            return node
        el = El(node.tag)
        el.attrs = [(k, [self.fill(x, vals) for x in v]) for k, v in node.attrs]
        for x in node.kids:
            v = self.fill(x, vals)
            if isinstance(v, list):
                el.kids += v
            else:
                el.kids.append(v)
        return el

    def value(self, kind, p, n):
        d = self.d
        if not n or kind == 0:
            return ""
        raw = d[p:p + n]
        if kind == 1:
            return raw.decode("utf-16-le", "replace").rstrip("\0")
        if kind == 2:
            return raw.decode("cp1252", "replace").rstrip("\0")
        if kind == 0x21:
            return self.fragment(p, p + n)[0]
        if kind == 0x81:
            return ", ".join(x for x in raw.decode("utf-16-le", "replace").split("\0") if x)
        if kind & 0x80:
            return raw.hex(" ")
        if kind in NUMBERS:
            read, least = NUMBERS[kind]
            return "" if n < least else str(read(raw, 0)[0])
        if kind == 13:
            return "true" if any(raw) else "false"
        if kind == 15 and n >= 16:
            return guid(raw)
        if kind == 16:
            return hex(int.from_bytes(raw, "little"))
        if kind == 17 and n >= 8:
            return Time(filetime(U64(raw, 0)[0]))
        if kind == 18 and n >= 16:
            y, m, _, dd, h, mi, s, _ = struct.unpack("<8H", raw[:16])
            return f"{y}-{m:02}-{dd:02} {h:02}:{mi:02}:{s:02}"
        if kind == 19 and n >= 8:
            return sid(raw)
        if kind in (20, 21):
            return hex(int.from_bytes(raw, "little"))
        return raw.hex(" ")


class Time(str):
    """A timestamp inside an event: reads as text, keeps the exact value."""

    def __new__(cls, us):
        from .common import iso
        s = super().__new__(cls, iso(us))
        s.us = us
        return s


class Nested(Exception):
    """This one is put together in an unusual way, so it's read the long way."""


def named(el, key):
    return next((v for k, v in el.attrs if k == key), [])


def steps(el):
    """What flatten() would do with this element: [(leaf or deeper, parts or steps, parts of the name, tag)]. None when that depends on the values."""
    out = []
    for x in el.kids:
        if isinstance(x, Sub):
            return None
        if not isinstance(x, El):
            continue
        if any(isinstance(y, El) for y in x.kids):
            inner = steps(x)
            if inner is None:
                return None
            out.append(("deeper", inner, None, ""))
        else:
            name = named(x, "Name")
            out.append(("leaf", x.kids, "".join(name) if all(isinstance(y, str) for y in name) else name, x.tag))
    return out


def body_plan(tree):
    """For the part with what the event says. A value in an odd place, or anything that isn't an element, means the long way."""
    out = [steps(x) if isinstance(x, El) else None for x in tree]
    return None if None in out else [s for s, x in zip(out, tree) if x.tag not in ("System", "RenderingInfo")]


def event_plan(tree):
    """(where the fields of <System> come from, [steps, or the value that holds the rest])"""
    ev = find(tree, "Event")
    system = find(ev.kids, "System") if ev else None
    if not system or any(isinstance(x, Sub) or any(isinstance(y, El) for y in x.kids) for x in system.kids if not isinstance(x, str)):
        return None
    part = lambda tag: (lambda e: e.kids if e else [])(find(system.kids, tag))
    attr = lambda tag, key: (lambda e: named(e, key) if e else [])(find(system.kids, tag))
    if not find(system.kids, "EventID"):
        return None
    body = [x if isinstance(x, Sub) else steps(x) for x in ev.kids if isinstance(x, Sub) or isinstance(x, El) and x.tag not in ("System", "RenderingInfo")]
    return None if None in body else ({"provider": attr("Provider", "Name"), "id": part("EventID"), "user": attr("Security", "UserID"), **{t: part(t) for t in ("Channel", "Computer", "Level")}}, body)


def text(node):
    return "".join(x if isinstance(x, str) else text(x) for x in node.kids)


def find(nodes, tag):
    return next((x for x in nodes if isinstance(x, El) and x.tag == tag), None)


def flatten(el, out, prefix=""):
    """EventData / UserData as ordered (name, value) pairs."""
    n = 0
    for x in el.kids:
        if not isinstance(x, El):
            continue
        name = next(("".join(map(str, v)) for k, v in x.attrs if k == "Name"), "")
        if any(isinstance(y, El) for y in x.kids):
            flatten(x, out, prefix)
            continue
        n += 1
        v = text(x)
        if v:
            out.append((name or (x.tag if x.tag != "Data" else f"Value {n}"), v))


def events(path, progress=None, want=None, since=None):
    """Yields {id, time, provider, channel, computer, record, user, data:[(name, value)]}. Damaged records are skipped.

    want: {provider: numbers}. All other events come with data None and only their number, provider, time and record. Reading the rest of them takes most of the time.
    since: leave out everything before this moment."""
    d = read_all(path, 4 << 30)
    if d[:8] != b"ElfFile\0":
        raise Problem(f"{path.name} isn't a Windows event log (.evtx).")
    names = "\n".join(f"{who}={','.join(map(str, numbers))}" for who, numbers in (want or {}).items())
    events.damaged = events.total = 0
    step = 65536 * (256 if fast.lib() else 1)
    for start in range(4096, len(d) - 511, step):
        end = min(start + step, len(d))
        got = fast.events(d, start, end, names, since)
        if got is None:
            for at in range(start, end, 65536):
                yield from block(d[at:at + 65536], want, since)
        else:
            events.damaged += got[0]
            events.total += got[1]
            for eid, when, record, provider, *rest in got[2]:
                e = {"id": eid, "provider": provider, "data": None, "time": when, "record": record}
                if rest:
                    e["channel"], e["computer"], e["level"], e["user"], pairs = rest
                    e["data"] = [(k, v) for k, v in pairs]
                yield e
        if progress:
            progress(end / len(d))


def block(d, want, since):
    """The events in one block."""
    if d[:8] != b"ElfChnk\0" or len(d) < 512:
        return
    chunk, p = Chunk(d), 512
    last = min(U32(d, 48)[0], len(d))
    while p + 28 <= last and d[p:p + 4] == b"**\0\0":
        n, record, when = U32(d, p + 4)[0], U64(d, p + 8)[0], U64(d, p + 16)[0]
        if n < 28 or p + n > len(d):
            break
        if since and (filetime(when) or since) < since:
            p += n
            continue
        events.total += 1
        try:
            try:
                e = chunk.short(p + 24, want) if chunk.whole(p + 24) else long(chunk, p + 24, p + n - 4)
            except Nested:
                e = long(chunk, p + 24, p + n - 4)
            yield {**e, "time": filetime(when), "record": record}
        except (ValueError, struct.error, IndexError, AttributeError, RecursionError):
            events.damaged += 1
        p += n


def long(chunk, p, end):
    """One event by way of all its elements."""
    ev = find(chunk.fragment(p, end)[0], "Event")
    system = find(ev.kids, "System")
    prov = find(system.kids, "Provider")
    eid, sec = find(system.kids, "EventID"), find(system.kids, "Security")
    body = []
    for x in ev.kids:
        if isinstance(x, El) and x.tag not in ("System", "RenderingInfo"):
            flatten(x, body)
    get = lambda tag: (lambda e: text(e).strip() if e else "")(find(system.kids, tag))
    return {"id": int(text(eid) or 0), "channel": get("Channel"), "computer": get("Computer"), "level": get("Level"),
            "provider": next(("".join(map(str, v)) for k, v in prov.attrs if k == "Name"), "") if prov else "",
            "user": next(("".join(map(str, v)) for k, v in sec.attrs if k == "UserID"), "") if sec else "", "data": body}


def is_log(path):
    return head(path, 8) == b"ElfFile\0"
