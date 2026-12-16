"""Makes up a small Windows PC: event logs, Prefetch files, photos, documents and a browser history, in the formats Windows really uses.

  python fake_pc.py folder [how much: 1 is a normal PC]"""
import os, random, sqlite3, struct, sys
rnd = random.Random(5)
U = lambda s: s.encode("utf-16-le")

# ── event logs: real binary XML with one template per chunk, like Windows writes them ──
class Chunk:
    def __init__(s): s.b = bytearray(512); s.names = {}; s.temps = {}
    def name(s, n, out, base):
        """offset of a name; writes it inline the first time"""
        if n in s.names: return struct.pack("<I", s.names[n]), b""
        at = base + len(out) + 4
        return None, n
def record(ch, rid, ft, tid, sysvals, names, vals):
    """vals: [(type, bytes)]"""
    start = len(ch.b)
    body = bytearray(b"\x0f\x01\x01\x00\x0c\x01") + struct.pack("<I", tid)
    at = start + 24 + len(body) + 4  # template offset if new
    if tid in ch.temps:
        body += struct.pack("<I", ch.temps[tid])
    else:
        body += struct.pack("<I", at); ch.temps[tid] = at
        frag = bytearray(b"\x0f\x01\x01\x00")
        fbase = at + 24
        def nm(n):  # appended right where the parser expects it
            pos = fbase + len(frag)
            if n in ch.names: frag.extend(struct.pack("<I", ch.names[n])); return
            ch.names[n] = pos + 4
            frag.extend(struct.pack("<I", pos + 4)); frag.extend(struct.pack("<IHH", 0, 0, len(n)) + U(n) + b"\0\0")
        def open_(n, attrs=()):
            frag.append(0x41 if attrs else 0x01); frag.extend(struct.pack("<HI", 0xFFFF, 0)); nm(n)
            if attrs: frag.extend(struct.pack("<I", 0))
            for i, (a, v) in enumerate(attrs):
                frag.append(0x46 if i < len(attrs) - 1 else 0x06); nm(a)
                if isinstance(v, int): frag.extend(struct.pack("<BHB", 0x0e, v, vals[v][0]))
                else: frag.extend(struct.pack("<BBH", 5, 1, len(v)) + U(v))
            frag.append(2)
        def sub(i): frag.extend(struct.pack("<BHB", 0x0e, i, vals[i][0]))
        def close(): frag.append(4)
        open_("Event", [("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")]); open_("System")
        open_("Provider", [("Name", sysvals["prov"]), ("Guid", 0)]); close()
        for n, i in (("EventID", 1), ("Version", 2), ("Level", 3), ("Task", 4), ("Opcode", 5), ("Keywords", 6)): open_(n); sub(i); close()
        open_("TimeCreated", [("SystemTime", 7)]); close()
        open_("EventRecordID"); sub(8); close()
        open_("Correlation", [("ActivityID", 9)]); close()
        open_("Execution", [("ProcessID", 10), ("ThreadID", 11)]); close()
        open_("Channel"); frag.extend(struct.pack("<BBH", 5, 1, len(sysvals["chan"])) + U(sysvals["chan"])); close()
        open_("Computer"); sub(12); close()
        open_("Security", [("UserID", 13)]); close(); close()
        open_("EventData")
        for k, n in enumerate(names): open_("Data", [("Name", n)]); sub(14 + k); close()
        close(); close(); frag.append(0)
        body += struct.pack("<I", 0) + bytes(16) + struct.pack("<I", len(frag)) + frag
    body += struct.pack("<I", len(vals)) + b"".join(struct.pack("<HBB", len(v), t, 0) for t, v in vals) + b"".join(v for t, v in vals)
    n = 24 + len(body) + 4
    n += -n % 8
    rec = b"**\0\0" + struct.pack("<IQQ", n, rid, ft) + body
    rec += bytes(n - 4 - len(rec)) + struct.pack("<I", n)
    ch.b += rec
SID = bytes.fromhex("010500000000000515000000aabbccdd1122334455667788e9030000")
KINDS = [(4624, "Microsoft-Windows-Security-Auditing", "SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId TargetUserSid TargetUserName TargetDomainName TargetLogonId LogonType LogonProcessName AuthenticationPackageName WorkstationName LogonGuid TransmittedServices LmPackageName KeyLength ProcessId ProcessName IpAddress IpPort ImpersonationLevel RestrictedAdminMode TargetOutboundUserName TargetOutboundDomainName VirtualAccount TargetLinkedLogonId ElevatedToken".split()),
         (4672, "Microsoft-Windows-Security-Auditing", "SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId PrivilegeList".split()),
         (4798, "Microsoft-Windows-Security-Auditing", "TargetUserName TargetDomainName TargetSid SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId CallerProcessId CallerProcessName".split()),
         (5379, "Microsoft-Windows-Security-Auditing", "SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId TargetName Type CountOfCredentialsReturned ReadOperation ReturnCode ProcessCreationTime ClientProcessId".split())]
def evtx(path, mb, chan="Security", start=1_760_000_000, span=60 * 86400):
    total = mb * 16; out = bytearray(b"ElfFile\0" + bytes(4088)); rid = 1; est = total * 85
    for c in range(total):
        ch = Chunk()
        while True:
            k, prov, names = KINDS[rnd.choices(range(4), (40, 20, 25, 15))[0]]
            ft = int((start + span * rid / est + 11644473600) * 10 ** 7)
            who = rnd.choices(["SYSTEM", "Mila", "LOCAL SERVICE"], (80, 15, 5))[0]
            vals = [(15, bytes(16)), (6, struct.pack("<H", k)), (4, b"\2"), (4, b"\0"), (6, b"\0\x31"), (4, b"\0"), (21, bytes(7) + b"\x80"), (17, struct.pack("<Q", ft)), (10, struct.pack("<Q", rid)), (0, b""), (8, struct.pack("<I", 900)), (8, struct.pack("<I", 1200)), (1, U("MILA-PC")), (0, b"")]
            for n in names:
                vals.append((19, SID) if n.endswith("Sid") else (21, struct.pack("<Q", rnd.randrange(1 << 20))) if "LogonId" in n or n == "ProcessId" else (8, struct.pack("<I", rnd.choices((5, 2, 7, 3), (85, 5, 5, 5))[0])) if n == "LogonType" else (15, bytes(16)) if n == "LogonGuid" else
                            (1, U(who)) if n == "TargetUserName" else (1, U("C:\\Windows\\System32\\services.exe")) if n.endswith("ProcessName") else (1, U("SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeDebugPrivilege")) if n == "PrivilegeList" else (1, U("-")))
            record(ch, rid, ft, 100 + k, {"prov": prov, "chan": chan}, names, vals)
            if len(ch.b) > 65536:
                break
            rid += 1; good = len(ch.b); snap = bytes(ch.b[:good])
        b = bytearray(snap); b[:8] = b"ElfChnk\0"; struct.pack_into("<I", b, 48, good); out += b + bytes(65536 - len(b))
    open(path, "wb").write(out); return rid - 1

# ── Prefetch: Xpress Huffman with a flat 9 bit code ──
def squeeze(d):
    out = bytearray(); p = 0
    while p < len(d):
        end = min(p + 65536, len(d)); lens = bytes([0x99] * 256); bits = []; last = {}; q = p
        toks = []
        while q < end:
            key = d[q:q + 4]; at = last.get(key, -1); last[key] = q
            if at >= 0 and q - at < 65535 and q + 4 <= end:
                n = 4
                while q + n < end and n < 17 and d[at + n] == d[q + n]: n += 1
                dist = q - at; ob = dist.bit_length() - 1
                toks.append((256 + (ob << 4 | n - 3), ob, dist - (1 << ob))); q += n
            else: toks.append((d[q], 0, 0)); q += 1
        out += lens
        # bit stream of 16 bit words
        acc = nb = 0; words = bytearray()
        for s, ob, ex in toks:
            for v, n in ((s, 9), (ex, ob)):
                acc = acc << n | v; nb += n
                while nb >= 16: words += struct.pack("<H", acc >> (nb - 16) & 0xFFFF); nb -= 16; acc &= (1 << nb) - 1
        if nb: words += struct.pack("<H", acc << (16 - nb) & 0xFFFF)
        while len(words) < 4: words += b"\0\0"
        out += words if end == len(d) else words + b""
        pad = words  # the reader is always two words ahead and then starts the next block where it stands
        p = end
        if p < len(d): raise SystemExit("one block only")
    return bytes(out)
def pf(path, name, files, t):
    names = U("\0".join([f"\\VOLUME{{01d}}\\PROGRAM FILES\\APP\\{name}"] + files) + "\0")
    d = bytearray(304); struct.pack_into("<I", d, 0, 30); d[4:8] = b"SCCA"; nm = U(name)[:58]; d[16:16 + len(nm)] = nm
    struct.pack_into("<I", d, 76, rnd.randrange(1 << 32)); struct.pack_into("<9I", d, 84, 304, 0, 0, 0, 304, len(names), 304 + len(names), 0, 0)
    for i in range(8): struct.pack_into("<Q", d, 128 + 8 * i, (t - i * 86400 + 11644473600) * 10 ** 7)
    struct.pack_into("<I", d, 208, 17); d += names; d = bytes(d)[:65000]
    open(path, "wb").write(b"MAM\x04" + struct.pack("<I", len(d)) + squeeze(d))

def jpeg(size):
    ifd = struct.pack("<H", 2) + struct.pack("<HHII", 0x10F, 2, 6, 38) + struct.pack("<HHII", 0x132, 2, 20, 44) + struct.pack("<I", 0)
    ex = b"Exif\0\0II*\0" + struct.pack("<I", 8) + ifd + b"Canon\0" + b"2026:05:01 10:00:00\0"
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(ex) + 2) + ex + b"\xff\xda" + rnd.randbytes(size)


def history(path, n):
    con = sqlite3.connect(path)
    con.executescript("""PRAGMA secure_delete=0; CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);
        CREATE INDEX urls_url_index ON urls(url); CREATE INDEX visits_url_index ON visits(url); CREATE INDEX visits_time_index ON visits(visit_time)""")
    t = (1_764_000_000 + 11644473600) * 10 ** 6
    con.executemany("INSERT INTO urls VALUES(?,?,?,1,0,?,0)", ((i, f"https://example{i % 900}.com/page/{i}?q={rnd.randrange(10 ** 9)}", f"Page {i} about something", t - i * 10 ** 8) for i in range(1, n)))
    con.executemany("INSERT INTO visits VALUES(?,?,?,0,805306368,0,1000000)", ((i, i, t - i * 10 ** 8) for i in range(1, n)))
    con.commit()
    con.execute("DELETE FROM visits WHERE id%3=0")
    con.execute("DELETE FROM urls WHERE id%3=0")
    con.commit()
    con.close()


def make(root, much=1.0):
    at = lambda *x: os.path.join(root, *x)
    for x in ("Windows/System32/config", "Windows/System32/winevt/Logs", "Windows/Prefetch", "Windows/INF", "Users/Mila/Pictures", "Users/Mila/Documents", "Users/Mila/Downloads", "Users/Mila/AppData/Local/Google/Chrome/User Data/Default"):
        os.makedirs(at(x), exist_ok=True)
    evtx(at("Windows/System32/winevt/Logs/Security.evtx"), max(1, round(8 * much)))
    words = ["NTDLL.DLL", "KERNEL32.DLL", "USER32.DLL", "FONTS", "GLOBALIZATION", "WINSXS", "SYSTEM32", "EN-US", "TEMP"]
    for i in range(round(150 * much) or 1):
        pf(at(f"Windows/Prefetch/APP{i}.EXE-{i:08X}.pf"), f"APP{i}.EXE", ["\\VOLUME{01d}\\WINDOWS\\" + "\\".join(rnd.choices(words, k=3)) + f"{rnd.randrange(10**6)}.DLL" for _ in range(300)], 1_764_000_000 - i * 9000)
    for i in range(round(400 * much) or 1):
        with open(at(f"Users/Mila/Pictures/IMG_{i}.jpg"), "wb") as f:
            f.write(jpeg(1 << 20))
    for i in range(round(20000 * much) or 1):
        if i % 200 == 0:
            os.makedirs(at(f"Users/Mila/Documents/p{i // 200}"), exist_ok=True)
        with open(at(f"Users/Mila/Documents/p{i // 200}/f{i}.txt"), "w") as f:
            f.write("hello " * 20)
    history(at("Users/Mila/AppData/Local/Google/Chrome/User Data/Default/History"), round(60000 * much) or 10)


if __name__ == "__main__":
    make(sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 1.0)
