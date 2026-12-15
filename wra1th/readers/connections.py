"""Open connections: who this PC is talking to right now. Only when scanning the PC it runs on."""
from __future__ import annotations

import ctypes
import ipaddress
import socket
import struct
import time

from .common import Problem, Result, win_name

EXPLAIN = {
    "what": "Programs that had a connection open, or were waiting for one, at the moment of the scan.",
    "where": "Asked from Windows itself while it was running.",
    "careful": "This is one moment. A program that calls home once an hour is easily missed. Most connections belong to browsers and Windows itself.",
}
STATES = {2: "waiting", 5: "connected"}


def table(family):
    """(program number, local address, local port, far address, far port, state) for every TCP connection."""
    ip = ctypes.WinDLL("iphlpapi")
    size = ctypes.c_ulong(0)
    ip.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 5, 0)
    buf = ctypes.create_string_buffer(size.value + 65536)
    size = ctypes.c_ulong(len(buf))
    if ip.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, 5, 0) != 0:
        return
    n, = struct.unpack_from("<I", buf.raw, 0)
    port = lambda v: socket.ntohs(v & 0xFFFF)
    for i in range(n):
        if family == 2:
            state, la, lp, ra, rp, pid = struct.unpack_from("<IIIIII", buf.raw, 4 + i * 24)
            yield pid, str(ipaddress.IPv4Address(struct.pack("<I", la))), port(lp), str(ipaddress.IPv4Address(struct.pack("<I", ra))), port(rp), state
        else:
            la, _, lp, ra, _, rp, state, pid = struct.unpack_from("<16sII16sIIII", buf.raw, 4 + i * 56)
            yield pid, str(ipaddress.IPv6Address(la)), port(lp), str(ipaddress.IPv6Address(ra)), port(rp), state


def program(pid):
    if pid in (0, 4):
        return "Windows"
    k = ctypes.WinDLL("kernel32")
    k.OpenProcess.restype = ctypes.c_void_p
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return ""
    buf, n = ctypes.create_unicode_buffer(1024), ctypes.c_ulong(1024)
    good = k.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(n))
    k.CloseHandle(ctypes.c_void_p(h))
    return buf.value if good else ""


def run(paths, progress=None):
    res = Result("connections", "Open connections", unit="connections", group="Programs", explain=EXPLAIN)
    res.kind("out", "Connected to", "wifi", "c")
    res.kind("wait", "Waiting for connections", "login", dim=True)
    now, seen = int(time.time() * 10 ** 6), set()
    for family in (2, 23):
        for pid, la, lp, ra, rp, state in table(family) or ():
            far = ipaddress.ip_address(ra)
            if state not in STATES or (pid, lp if state == 2 else 0, ra, rp) in seen or state == 5 and far.is_loopback or state == 2 and ipaddress.ip_address(la).is_loopback:
                continue
            seen.add((pid, lp if state == 2 else 0, ra, rp))
            path = program(pid)
            name = win_name(path) or f"program number {pid}"
            f = [("Program", path), ("Program number", pid), ("This PC", f"{la} port {lp}")]
            if state == 5:
                res.add(now, "out", f"{name} → {ra}", f"port {rp}" + (", on the local network" if far.is_private else ""), name, source="Running now", fields=f + [("Connected to", f"{ra} port {rp}"), ("Where", "Local network" if far.is_private else "Internet")])
            else:
                res.add(now, "wait", f"{name} waits on port {lp}", "reachable from other computers, if the firewall allows it", name, source="Running now", fields=f)
    if not res.events:
        raise Problem("No open connections.")
    return res
