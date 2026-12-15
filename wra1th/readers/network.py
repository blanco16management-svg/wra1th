"""Network traffic: turns a recording (.pcap or .pcapng) into visits, lookups, downloads and conversations."""
from __future__ import annotations

import base64
import re
import struct
import zlib
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path

from .common import Problem, Result, count, head, size, span, walk
from .filetypes import identify
from .recover import Recovery

EXPLAIN = {
    "what": "Who talked to whom: names looked up, websites contacted, pages and files sent without encryption, and how much data moved.",
    "where": "A recording of network traffic, made with a program like Wireshark or tcpdump.",
    "careful": "Encrypted traffic only shows the site's name, not what was read or sent there. The times come from the computer that made the recording.",
}
PORTS = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "e-mail (SMTP)", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "e-mail (POP3)", 123: "clock", 135: "Windows RPC", 137: "Windows names", 138: "Windows names", 139: "Windows sharing",
         143: "e-mail (IMAP)", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "Windows sharing", 465: "e-mail", 587: "e-mail", 993: "e-mail (IMAP)", 995: "e-mail (POP3)", 1433: "SQL Server", 1900: "device search", 3306: "MySQL", 3389: "Remote Desktop", 4444: "often used by Metasploit", 5353: "device names",
         5355: "Windows names", 5432: "PostgreSQL", 5900: "VNC", 5985: "Windows remote control", 6667: "IRC chat", 8080: "HTTP"}
MAX_STREAM = 8 << 20
DNS = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def is_capture(path):
    return head(path, 4) in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


def packets(f, progress=None, total=1):
    """(time in microseconds, link type, bytes) for every packet."""
    magic = f.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from blocks(f, progress, total)
        return
    e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = f.read(20)
    if len(rest) < 20:
        return
    link, n = struct.unpack(e + "I", rest[16:20])[0] & 0xFFFF, 0
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, got, _ = struct.unpack(e + "IIII", h)
        if got > 1 << 20:
            return
        d = f.read(got)
        n += 1
        if progress and n % 5000 == 0:
            progress(min(0.99, f.tell() / total), f"Reading packet {n:,}…")
        yield sec * 10 ** 6 + (frac // 1000 if nano else frac), link, d


def blocks(f, progress, total):
    f.seek(0)
    e, links, n = "<", [], 0
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        if h[:4] == b"\x0a\x0d\x0d\x0a":
            order = f.read(4)
            e = "<" if order == b"\x4d\x3c\x2b\x1a" else ">"
            size_ = struct.unpack(e + "I", h[4:])[0]
            f.read(max(0, size_ - 12))
            links = []
            continue
        kind, size_ = struct.unpack(e + "II", h)
        if size_ < 12 or size_ > 1 << 24:
            return
        b = f.read(size_ - 8)
        if kind == 1 and len(b) >= 8:
            unit, p = 10 ** 6, 8
            while p + 4 <= len(b) - 4:
                code, ln = struct.unpack_from(e + "HH", b, p)
                if code == 9 and ln:
                    unit = 2 ** (b[p + 4] & 127) if b[p + 4] & 128 else 10 ** b[p + 4]
                if not code:
                    break
                p += 4 + (ln + 3) // 4 * 4
            links.append((struct.unpack_from(e + "H", b)[0], unit))
        elif kind == 6 and len(b) >= 20:
            i, hi, lo, got = struct.unpack_from(e + "IIII", b)
            link, unit = links[i] if i < len(links) else (1, 10 ** 6)
            n += 1
            if progress and n % 5000 == 0:
                progress(min(0.99, f.tell() / total), f"Reading packet {n:,}…")
            yield (hi << 32 | lo) * 10 ** 6 // unit, link, b[20:20 + got]


def unwrap(link, d):
    """The IP packet inside a frame, and the sender's network card."""
    mac, p = "", 0
    if link == 1:
        if len(d) < 14:
            return b"", ""
        mac, kind, p = d[6:12].hex(":"), struct.unpack_from(">H", d, 12)[0], 14
        while kind in (0x8100, 0x88A8) and p + 4 <= len(d):
            kind, p = struct.unpack_from(">H", d, p + 2)[0], p + 4
        if kind not in (0x0800, 0x86DD):
            return b"", mac
    elif link == 113:
        p = 16
    elif link == 276:
        p = 20
    elif link == 0:
        p = 4
    elif link == 105 or link == 127:  # Wi-Fi, only when it isn't encrypted
        if link == 127 and len(d) > 4:
            p = struct.unpack_from("<H", d, 2)[0]
        at = d.find(b"\xaa\xaa\x03\0\0\0", p, p + 48)
        if at < 0:
            return b"", ""
        p = at + 8
    elif link not in (12, 14, 101, 228, 229):
        return b"", ""
    return d[p:], mac


def ip(d):
    """(protocol, from, to, payload)"""
    if not d:
        return None
    if d[0] >> 4 == 4 and len(d) >= 20:
        n, total, frag = (d[0] & 15) * 4, struct.unpack_from(">H", d, 2)[0], struct.unpack_from(">H", d, 6)[0] & 0x1FFF
        return None if frag else (d[9], ".".join(map(str, d[12:16])), ".".join(map(str, d[16:20])), d[n:total if n <= total <= len(d) else len(d)])
    if d[0] >> 4 == 6 and len(d) >= 40:
        import ipaddress
        kind, p = d[6], 40
        while kind in (0, 43, 60) and p + 8 <= len(d):
            kind, p = d[p], p + 8 + d[p + 1] * 8
        return kind, str(ipaddress.IPv6Address(d[8:24])), str(ipaddress.IPv6Address(d[24:40])), d[p:40 + struct.unpack_from(">H", d, 4)[0]]
    return None


def dns_name(d, p, hops=0):
    out = []
    while p < len(d) and hops < 20:
        n = d[p]
        if not n:
            return ".".join(out), p + 1
        if n & 0xC0 == 0xC0:
            if p + 2 > len(d):
                break
            rest, _ = dns_name(d, struct.unpack_from(">H", d, p)[0] & 0x3FFF, hops + 1)
            return ".".join(out + [rest] if rest else out), p + 2
        out.append(d[p + 1:p + 1 + n].decode("utf-8", "replace"))
        p += 1 + n
    return ".".join(out), p


def dns(d):
    """(is answer, code, [(name, type)], [(name, type, value)])"""
    if len(d) < 12:
        return None
    _, flags, qn, an = struct.unpack_from(">HHHH", d)
    p, qs, rs = 12, [], []
    if qn > 20:
        return None
    for _ in range(qn):
        name, p = dns_name(d, p)
        if p + 4 > len(d):
            return None
        qs.append((name, struct.unpack_from(">H", d, p)[0]))
        p += 4
    for _ in range(min(an, 60)):
        name, p = dns_name(d, p)
        if p + 10 > len(d):
            break
        kind, _, _, n = struct.unpack_from(">HHIH", d, p)
        p += 10
        raw = d[p:p + n]
        if kind == 1 and n == 4:
            v = ".".join(map(str, raw))
        elif kind == 28 and n == 16:
            import ipaddress
            v = str(ipaddress.IPv6Address(raw))
        elif kind in (2, 5, 12):
            v = dns_name(d, p)[0]
        elif kind == 16:
            v = raw[1:].decode("utf-8", "replace")
        else:
            v = ""
        rs.append((name, kind, v))
        p += n
    return bool(flags & 0x8000), flags & 15, qs, rs


def hello(d):
    """The site's name in the first, unencrypted message of a secure connection."""
    if len(d) < 50 or d[0] != 22 or d[5] != 1:
        return ""
    try:
        p = 43 + 1 + d[43]
        p += 2 + struct.unpack_from(">H", d, p)[0]
        p += 1 + d[p]
        end = p + 2 + struct.unpack_from(">H", d, p)[0]
        p += 2
        while p + 4 <= min(end, len(d)):
            kind, n = struct.unpack_from(">HH", d, p)
            if kind == 0:
                return d[p + 9:p + 9 + struct.unpack_from(">H", d, p + 7)[0]].decode("ascii", "replace")
            p += 4 + n
    except (struct.error, IndexError):
        pass
    return ""


class Side:
    """One direction of a connection, put back in order."""

    def __init__(self):
        self.parts, self.n, self.start, self.held = {}, 0, None, 0

    def add(self, seq, data, syn):
        if syn:
            self.start = (seq + 1) & 0xFFFFFFFF
            return
        if not data:
            return
        self.n += len(data)
        if self.held < MAX_STREAM and len(self.parts.get(seq, b"")) < len(data):
            self.held += len(data) - len(self.parts.get(seq, b""))
            self.parts[seq] = data

    def data(self):
        if not self.parts:
            return b""
        first = self.start if self.start is not None else min(self.parts)
        out = bytearray()
        for off, d in sorted((((s - first) & 0xFFFFFFFF), d) for s, d in self.parts.items()):
            if off > 1 << 31:
                continue
            if off > len(out):
                if off - len(out) > 1 << 20:
                    break
                out += b"\0" * (off - len(out))  # a packet is missing from the recording
            out[off:off + len(d)] = d
        return bytes(out)


class Talk:
    def __init__(self, t, kind, a, ap, b, bp):
        self.t, self.end, self.kind, self.a, self.ap, self.b, self.bp = t, t, kind, a, ap, b, bp
        self.up, self.down, self.packets, self.reset, self.answered = Side(), Side(), 0, False, False


def messages(d):
    """Splits a stream of HTTP into (first line, headers, body)."""
    p = 0
    while p < len(d):
        end = d.find(b"\r\n\r\n", p)
        if end < 0 or not re.match(rb"(?:HTTP/1\.[01] \d{3}|[A-Z]{3,10} \S+ HTTP/1\.[01])", d[p:p + 4096]):
            return
        lines = d[p:end].decode("latin-1").split("\r\n")
        h = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
        p = end + 4
        if "chunked" in h.get("transfer-encoding", ""):
            body = bytearray()
            while True:
                e = d.find(b"\r\n", p)
                m = re.match(rb"\s*([0-9A-Fa-f]+)", d[p:e]) if e >= 0 else None
                if not m:
                    break
                n = int(m.group(1), 16)
                body += d[e + 2:e + 2 + n]
                p = e + 4 + n
                if not n:
                    break
            body = bytes(body)
        elif h.get("content-length", "").isdigit():
            n = int(h["content-length"])
            body, p = d[p:p + n], p + n
        elif lines[0].startswith("HTTP/") and not re.match(r"HTTP/1\.\d (1\d\d|204|304)", lines[0]):
            body, p = d[p:], len(d)
        else:
            body = b""
        if h.get("content-encoding") in ("gzip", "deflate"):
            try:
                body = zlib.decompressobj(47 if h["content-encoding"] == "gzip" else 15).decompress(body, 64 << 20)
            except zlib.error:
                pass
        yield lines[0], h, body


def local(addr):
    return bool(re.match(r"(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|fe80|f[cd]|::1|2(2[4-9]|3\d)\.|255\.|ff0)", addr))


def readable(d, n=6000):
    return "".join(chr(c) if 32 <= c < 127 or c in (9, 10) else "" if c == 13 else "·" for c in d[:n])


def run(paths, progress=None):
    files = [f for p in map(Path, paths) for f in ([p] if p.is_file() else walk(p, depth=10)) if is_capture(f)]
    if not files:
        raise Problem("No network recordings in there. I look for .pcap and .pcapng files, as saved by Wireshark or tcpdump.")
    res, items = Result("network", "Network traffic", unit="records", group="Other side", explain=EXPLAIN), []
    for k in (("web", "Web page or request", "link", "a"), ("secure", "Secure connection", "lock", "c"), ("login", "Login without encryption", "login", "b"), ("file", "File sent unencrypted", "download", "b"), ("dns", "Name looked up", "search", ""), ("talk", "Other connection", "wifi", ""), ("device", "Device on the network", "app", "")):
        res.kind(*k)
    names, talks, done, asked, total, frames = {}, OrderedDict(), [], {}, 0, 0
    seen_macs, failed, skipped = {}, Counter(), 0
    for f in files:
        with open(f, "rb") as fh:
            for t, link, d in packets(fh, progress, f.stat().st_size):
                frames += 1
                total += len(d)
                raw, mac = unwrap(link, d)
                x = ip(raw)
                if not x:
                    skipped += 1
                    continue
                kind, a, b, p = x
                if mac and local(a) and a not in seen_macs and not a.startswith(("127.", "224.")):
                    seen_macs[a] = (t, mac)
                if kind == 17 and len(p) >= 8:
                    sp, dp = struct.unpack_from(">HH", p)
                    body = p[8:]
                    if 53 in (sp, dp):
                        q = dns(body)
                        if q:
                            ans, code, qs, rs = q
                            for n, rk, v in rs:
                                if rk in (1, 28) and v:
                                    names.setdefault(v, qs[0][0] if qs else n)
                            for n, rk in qs[:1]:
                                key = (a if not ans else b, n.lower(), rk)
                                e = asked.get(key)
                                if not e:
                                    e = asked[key] = {"t": t, "who": key[0], "name": n, "type": DNS.get(rk, str(rk)), "server": b if not ans else a, "n": 0, "got": [], "code": None}
                                e["n"] += not ans
                                if ans:
                                    e["code"] = code
                                    e["got"] += [v for _, _, v in rs if v and v not in e["got"]]
                        continue
                    key = (17, *sorted(((a, sp), (b, dp))))
                    k = talks.get(key)
                    if not k:
                        k = talks[key] = Talk(t, 17, a, sp, b, dp)
                    k.end, k.packets = t, k.packets + 1
                    (k.up if (a, sp) == (k.a, k.ap) else k.down).n += len(body)
                elif kind == 6 and len(p) >= 20:
                    sp, dp, seq, _, off, flags = struct.unpack_from(">HHIIBB", p)
                    body, syn = p[(off >> 4) * 4:], bool(flags & 2)
                    key = (6, *sorted(((a, sp), (b, dp))))
                    k = talks.get(key)
                    if k and syn and not flags & 16 and (k.up.n or k.down.n):
                        done.append(talks.pop(key))  # the same ports, used again for a new connection
                        k = None
                    if not k:
                        k = Talk(t, 6, a, sp, b, dp)
                        if syn and flags & 16 or not syn and sp < 1024 <= dp:
                            k = Talk(t, 6, b, dp, a, sp)
                        talks[key] = k
                    out = (a, sp) == (k.a, k.ap)
                    (k.up if out else k.down).add(seq, body, syn)
                    k.end, k.packets = t, k.packets + 1
                    k.reset |= bool(flags & 4)
                    k.answered |= not out and not flags & 4
    done += talks.values()
    if not frames:
        raise Problem("The recording is empty.")
    bare, probes, uploads = [], defaultdict(list), []
    for e in asked.values():
        bad = {2: "server error", 3: "no such name", 5: "refused"}.get(e["code"], "")
        if e["code"] == 3:
            failed[e["who"]] += 1
        res.add(e["t"], "dns", e["name"] or ".", ", ".join(e["got"][:4]) or bad or ("no answer in the recording" if e["code"] is None else "no address"), domain(e["name"]), f"{e['n']}×" if e["n"] > 1 else "", source=e["who"],
                fields=[("Name", e["name"]), ("Asked by", e["who"]), ("Asked", e["server"]), ("Type", e["type"]), ("Answer", ", ".join(e["got"]) or bad)])
    for a, (t, mac) in seen_macs.items():
        res.add(t, "device", a, f"network card {mac}", "Devices", source=a, fields=[("Address", a), ("Network card", mac), ("Time means", "First time seen in the recording")])
    for i, k in enumerate(done):
        if progress and i % 200 == 0:
            progress(i / len(done), "Putting conversations together…")
        up, down = k.up.data(), k.down.data()
        host = names.get(k.b, "")
        base = [("From", f"{k.a}, port {k.ap}"), ("To", f"{k.b}, port {k.bp}"), ("Name", host), ("Sent", size(k.up.n)), ("Received", size(k.down.n)), ("Lasted", span(k.end - k.t))]
        if k.kind == 6 and not k.up.n and not k.down.n:
            probes[k.a].append((k.b, k.bp))
            if not k.answered or k.reset:
                continue
        web = list(messages(up)) if re.match(rb"[A-Z]{3,10} \S+ HTTP/1", up[:3000]) else []
        if web:
            answers = [x for x in messages(down)]
            for j, (line, h, body) in enumerate(web):
                verb, target = line.split(" ")[:2]
                site = h.get("host") or host or k.b
                url = target if target.startswith("http") else f"http://{site}{target}"
                first, rh, rbody = answers[j] if j < len(answers) else ("", {}, b"")
                code = first.split(" ")[1] if first else ""
                fields = [("Address", url), ("Method", verb), ("Answer", first[9:]), ("Type", rh.get("content-type")), ("Size", size(len(rbody)) if rbody else ""), ("Came from page", h.get("referer")), ("Program", h.get("user-agent")), ("Server", rh.get("server"))] + base[:2]
                auth = h.get("authorization", "")
                secret = auth.lower().startswith("basic ") or verb == "POST" and re.search(rb"(?i)(pass(word|wd)?|pwd)=", body[:20000])
                who = ""
                if auth.lower().startswith("basic "):
                    try:
                        who = base64.b64decode(auth[6:]).decode("utf-8", "replace").split(":")[0]
                    except ValueError:
                        pass
                elif secret:
                    m = re.search(rb"(?i)(?:user(?:name)?|login|email|name)=([^&]*)", body)
                    who = m.group(1).decode("latin-1") if m else ""
                e = res.add(k.t, "login" if secret else "web", f"{verb if verb != 'GET' else ''} {url}".strip(), ", ".join(x for x in (f"as {who}" if who else "", code, rh.get("content-type", "").split(";")[0]) if x), site, size(len(rbody)) if rbody else "", source=k.a, fields=([("Account", who)] if who else []) + fields, body="Request:\n" + readable(line.encode() + b"\n" + "\n".join(f"{a}: {b}" for a, b in h.items()).encode() + b"\n\n" + body) + ("\n\nAnswer:\n" + readable(rbody, 3000) if rbody and rh.get("content-type", "").startswith(("text", "application/json", "application/x-www")) else ""))
                if secret:
                    bare.append(e)
                if verb in ("POST", "PUT") and len(body) > 200000:
                    uploads.append(e)
                if rbody and code.startswith("2"):
                    name, group, ext = identify(rbody[:1024])
                    fname = (re.search(r'filename="?([^";]+)', rh.get("content-disposition", "")) or [None, ""])[1] or target.split("?")[0].rstrip("/").rsplit("/", 1)[-1] or "index.html"
                    if group in ("program", "archive", "doc", "image", "media", "db"):
                        res.add(k.t, "file", fname, f"{name} from {site}", site, size(len(rbody)), source=k.a, fields=[("File", fname), ("Type", name), ("Size", size(len(rbody))), ("From", url)] + base[:2])
                    items.append({"name": fname, "path": url, "size": len(rbody), "state": name, "good": True, "time": k.t, "data": rbody})
            continue
        sni = hello(up)
        if sni or up[:1] == b"\x16" and up[1:2] == b"\x03":
            res.add(k.t, "secure", sni or host or k.b, f"{size(k.up.n)} sent, {size(k.down.n)} received", domain(sni or host) or k.b, span(k.end - k.t), source=k.a, fields=[("Site", sni)] + base)
        else:
            what = PORTS.get(k.bp) or PORTS.get(k.ap) or f"port {k.bp}"
            text = k.kind == 6 and sum(32 <= c < 127 or c in (9, 10, 13) for c in (up + down)[:2000]) > 0.85 * min(2000, len(up) + len(down)) > 0
            m = re.search(rb"(?im)^(?:USER|LOGIN)\s+(\S+)", up[:4000]) if k.bp in (21, 110, 143, 6667) or b"PASS " in up[:2000] else None
            plain = bool(m and re.search(rb"(?im)^(PASS|\S+ LOGIN)\s", up[:4000]))
            e = res.add(k.t, "login" if plain else "talk", f"{host or k.b}", f"{what}, as {m.group(1).decode('latin-1')}" if plain else f"{what}, {size(k.up.n)} sent, {size(k.down.n)} received", domain(host) or k.b, span(k.end - k.t), source=k.a,
                        fields=[("Service", what), ("Kind", "TCP" if k.kind == 6 else "UDP"), *base], body=f"Sent:\n{readable(up)}\n\nReceived:\n{readable(down)}" if text else None)
            if plain:
                bare.append(e)
        if k.up.n > 5 << 20 and k.up.n > 3 * k.down.n and not local(k.b):
            uploads.append(res.events[-1])
    res.fact("Packets", f"{frames:,}, {size(total)}")
    times = [e["t"] for e in res.events if e["t"]]
    if times:
        res.fact("Recording lasted", span(max(k.end for k in done) - min(times)) if done else "")
    busy = Counter()
    for k in done:
        busy[names.get(k.b, k.b)] += k.up.n + k.down.n
    res.fact("Most data", ", ".join(f"{n} ({size(v)})" for n, v in busy.most_common(3) if v))
    if bare:
        res.note("Passwords sent without encryption", "Anyone on the same network could have read these. Open an entry to see the conversation.", bare)
    ports = [(who, {p for _, p in v}, {h for h, _ in v}) for who, v in probes.items()]
    scans = [f"{who} knocked on {count(len(ps), 'port')} on {count(len(hs), 'computer')}" for who, ps, hs in ports if len(ps) >= 30 or len(hs) >= 30]
    if scans:
        t0 = next((e for e in res.events if e["title"] == ports[0][0]), None)
        res.note("Port scan", "One computer tried many doors to see which are open: " + "; ".join(scans) + ".", [t0] if t0 else [])
    if uploads:
        res.note("Large uploads", "Much more was sent than received. Could be a backup, or data leaving.", uploads)
    long_names = [e for e in res.events if res.kinds[e["k"]]["key"] == "dns" and len(e["title"]) > 60]
    if len(long_names) >= 10:
        res.note("Very long names looked up", "Many long, random names can mean data is being smuggled out through name lookups.", long_names)
    bad = [e for e in res.events if any(a == "Service" and "Metasploit" in v for a, v in e["fields"])]
    if bad:
        res.note("Port 4444", "The default port of the attack tool Metasploit. Seldom used for anything else.", bad)
    progs = [e for e in res.events if res.kinds[e["k"]]["key"] == "file" and re.match(r"Windows program|Script|Windows shortcut|Linux program", e["sub"])]
    if progs:
        res.note("Programs downloaded without encryption", "A program came in over plain HTTP. Normal software rarely does that any more.", progs)
    if not res.events:
        raise Problem("The recording is readable, but has no network traffic this tool understands.")
    for f in files:
        res.file(f)
    if items:
        res.recover = Recovery(items, lambda it: iter([it["data"]]), "downloads")
    return res


def domain(name):
    parts = (name or "").lower().rstrip(".").split(".")
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") else 2
    return ".".join(parts[-n:])
