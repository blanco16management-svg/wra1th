"""Reads Windows Prefetch files (.pf): proof that a program was started, how often, and when."""
from __future__ import annotations

import struct

import fast
from .common import Problem, filetime, read_all


def unpack(data, size):
    return fast.unpack(data, size) or xpress_huffman(data, size)


def xpress_huffman(data, size):
    """Microsoft's Xpress Huffman decompression (MS-XCA 2.2), used for Prefetch since Windows 10."""
    out, pos = bytearray(), 0

    def u16(p):
        return data[p] | data[p + 1] << 8 if p + 1 < len(data) else 0

    while len(out) < size:
        if pos + 256 > len(data):
            raise ValueError("compressed data ends early")
        lens = [x for byte in data[pos:pos + 256] for x in (byte & 15, byte >> 4)]
        pos += 256
        table = []
        for bits, sym in sorted((bits, sym) for sym, bits in enumerate(lens) if bits):
            table += [(sym, bits)] * (1 << (15 - bits))
        if len(table) < 32768:
            table += [(0, 15)] * (32768 - len(table))
        window = u16(pos) << 16 | u16(pos + 2)
        pos += 4
        spare = 16
        end = min(size, len(out) + 65536)
        while len(out) < end:
            sym, bits = table[window >> 17]
            window = window << bits & 0xFFFFFFFF
            spare -= bits
            if spare < 0:
                window |= u16(pos) << -spare
                pos += 2
                spare += 16
            if sym < 256:
                out.append(sym)
                continue
            sym -= 256
            length, obits = sym & 15, sym >> 4
            if length == 15:
                length = data[pos]
                pos += 1
                if length == 255:
                    length = u16(pos) - 15
                    pos += 2
                length += 15
            length += 3
            dist = (window >> (32 - obits) if obits else 0) + (1 << obits)
            window = window << obits & 0xFFFFFFFF
            spare -= obits
            if spare < 0:
                window |= u16(pos) << -spare
                pos += 2
                spare += 16
            start = len(out) - dist
            if start < 0:
                raise ValueError("bad back-reference")
            if dist >= length:
                out += out[start:start + length]
            else:  # it repeats what it's just writing
                out += (out[start:] * (length // dist + 1))[:length]
    return bytes(out[:size])


def parse(path):
    """{name, hash, runs, times, files, volumes, version}"""
    d = read_all(path, 64 << 20)
    if d[:3] == b"MAM":
        n = struct.unpack_from("<I", d, 4)[0]
        if n > 64 << 20:
            raise Problem(f"{path.name}: unreasonable size, probably damaged.")
        body = d[12:] if d[3] & 0x80 else d[8:]
        try:
            d = unpack(body, n)
        except (ValueError, IndexError) as e:
            raise Problem(f"{path.name} couldn't be unpacked ({e}).")
    if d[4:8] != b"SCCA" or len(d) < 224:
        raise Problem(f"{path.name} isn't a Prefetch file.")
    version = struct.unpack_from("<I", d)[0]
    name = d[16:76].decode("utf-16-le", "replace").split("\0")[0]
    metrics, _, _, _, names_at, names_len, vol_at, vol_n, _ = struct.unpack_from("<9I", d, 84)
    if version == 17:
        times, runs = struct.unpack_from("<Q", d, 120), struct.unpack_from("<I", d, 144)[0]
    elif version == 23:
        times, runs = struct.unpack_from("<Q", d, 128), struct.unpack_from("<I", d, 152)[0]
    elif version in (26, 30, 31):
        times = struct.unpack_from("<8Q", d, 128)
        runs = struct.unpack_from("<I", d, 200 if version > 26 and metrics == 296 else 208)[0]
    else:
        raise Problem(f"{path.name}: Prefetch version {version} isn't supported yet.")
    files = [x for x in d[names_at:names_at + names_len].decode("utf-16-le", "replace").split("\0") if x]
    step = {17: 40, 23: 104, 26: 104}.get(version, 96)
    volumes = []
    for i in range(min(vol_n, 64)):
        p = vol_at + step * i
        if p + 20 > len(d):
            break
        off, chars, made, serial = struct.unpack_from("<IIQI", d, p)
        volumes.append({"path": d[vol_at + off:vol_at + off + chars * 2].decode("utf-16-le", "replace"),
                        "created": filetime(made), "serial": f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"})
    full = next((f for f in files if f.upper().endswith("\\" + name.upper())), "")
    return {"name": name, "hash": f"{struct.unpack_from('<I', d, 76)[0]:08X}", "runs": runs, "full": full,
            "times": sorted({t for t in map(filetime, times) if t}, reverse=True), "files": files, "volumes": volumes,
            "version": version}
