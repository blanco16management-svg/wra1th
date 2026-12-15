"""Reads Windows event logs (.evtx) without any extra software."""
from __future__ import annotations

import struct

from .common import Problem, filetime, head, read_all

u8 = lambda d, p: d[p]
U16, U32, U64, I8, I16, I32, I64, F32, F64 = (struct.Struct("<" + x).unpack_from for x in "HIQbhiqfd")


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
        self.d, self.names, self.templates = data, {}, {}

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

    def template(self, p):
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
        spec = [(U16(d, p + 4 * i)[0], d[p + 4 * i + 2]) for i in range(n)]
        p += 4 * n
        vals = []
        for size, kind in spec:
            vals.append(self.value(kind, p, size))
            p += size
        return [self.fill(x, vals) for x in tree], p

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
        simple = {3: (I8, 1), 4: (u8, 1), 5: (I16, 2), 6: (U16, 2), 7: (I32, 4), 8: (U32, 4), 9: (I64, 8), 10: (U64, 8),
                  11: (F32, 4), 12: (F64, 8)}.get(kind)
        if simple:
            if n < simple[1]:
                return ""
            v = simple[0](raw, 0)
            return str(v if kind == 4 else v[0])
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


def events(path, progress=None):
    """Yields {id, time, provider, channel, computer, record, user, data:[(name, value)]}. Damaged records are skipped."""
    d = read_all(path, 4 << 30)
    if d[:8] != b"ElfFile\0":
        raise Problem(f"{path.name} isn't a Windows event log (.evtx).")
    bad = total = 0
    for start in range(4096, len(d) - 511, 65536):
        block = d[start:start + 65536]
        if block[:8] != b"ElfChnk\0":
            continue
        chunk, p = Chunk(block), 512
        last = min(U32(block, 48)[0], len(block))
        while p + 28 <= last and block[p:p + 4] == b"**\0\0":
            n, record, when = U32(block, p + 4)[0], U64(block, p + 8)[0], U64(block, p + 16)[0]
            if n < 28 or p + n > len(block):
                break
            total += 1
            try:
                ev = find(chunk.fragment(p + 24, p + n - 4)[0], "Event")
                system = find(ev.kids, "System")
                prov = find(system.kids, "Provider")
                eid, sec = find(system.kids, "EventID"), find(system.kids, "Security")
                body = []
                for x in ev.kids:
                    if isinstance(x, El) and x.tag not in ("System", "RenderingInfo"):
                        flatten(x, body)
                get = lambda tag: (lambda e: text(e).strip() if e else "")(find(system.kids, tag))
                yield {"id": int(text(eid) or 0), "time": filetime(when), "record": record, "channel": get("Channel"),
                       "computer": get("Computer"), "level": get("Level"),
                       "provider": next(("".join(map(str, v)) for k, v in prov.attrs if k == "Name"), "") if prov else "",
                       "user": next(("".join(map(str, v)) for k, v in sec.attrs if k == "UserID"), "") if sec else "",
                       "data": body}
            except (ValueError, struct.error, IndexError, AttributeError, RecursionError):
                bad += 1
            p += n
        if progress:
            progress(min(1.0, (start + 65536) / len(d)))
    events.damaged = bad
    events.total = total


def is_log(path):
    return head(path, 8) == b"ElfFile\0"
