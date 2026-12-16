"""Checks the toolbox with made-up output from both systems, also from a Swedish Windows. Run: /usr/bin/python3 tests/toolbox.py"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TMP = tempfile.TemporaryDirectory()
os.environ["WRA1TH_HOME"] = TMP.name
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "wra1th"))
import toolbox as X  # noqa: E402
import tui  # noqa: E402

# ── running programs ──
ps = X.parse_ps("    1     0     0   0,3  28704 /sbin/launchd\n  812     1   501  12.5  90112 /Applications/Some App.app/Contents/MacOS/Some App\n  900   812   501   0.0   1024 -zsh\nrubbish\n")
assert [(p["pid"], p["ppid"], p["cpu"], p["name"]) for p in ps] == [(1, 0, 0.3, "launchd"), (812, 1, 12.5, "Some App"), (900, 812, 0.0, "zsh")]
assert ps[1]["mem"] == 90112 * 1024 and ps[2]["path"] == ""
look = lambda t: X.parse_windows_processes(json.dumps([{"ProcessId": 0, "ParentProcessId": 0, "Name": "System Idle Process", "ExecutablePath": None, "KernelModeTime": t * 10 ** 8, "UserModeTime": 0, "WorkingSetSize": 8192},
                                                       {"ProcessId": 77, "ParentProcessId": 4, "Name": "räkna.exe", "ExecutablePath": "C:\\Program\\räkna.exe", "KernelModeTime": t * 10 ** 7, "UserModeTime": t * 10 ** 7, "WorkingSetSize": 5 << 20}]))
now = X.percent(look(3), look(1), 4, 2)
assert now[0]["cpu"] == 0 and now[1]["cpu"] == 50.0 and now[1]["name"] == "räkna.exe" and look(1)[1]["cpu"] is None
assert X.parse_windows_processes('{"Id":5,"ProcessName":"one","Path":null,"CPU":1.5,"WorkingSet64":10}')[0]["time"] == 1.5 and X.parse_windows_processes("nope") == []

# ── what may never be stopped ──
for pid, name in ((0, ""), (1, "anything"), (4, "System"), (50, "kernel_task"), (51, "/sbin/launchd"), (52, "WindowServer"), (53, "loginwindow"), (54, "csrss.exe"), (55, "WinInit.exe"), (56, "winlogon.exe"),
                  (57, "services.exe"), (58, "C:\\Windows\\System32\\LSASS.EXE"), (59, "smss.exe"), (os.getpid(), "python3"), (os.getppid(), "zsh"), (-1, "everything")):
    assert X.refuse(pid, name), name
assert not X.refuse(99999999, "node.exe")
tree = [{"pid": 10, "ppid": 1, "name": "terminal"}, {"pid": 20, "ppid": 10, "name": "shell"}, {"pid": 30, "ppid": 20, "name": "me"}, {"pid": 40, "ppid": 10, "name": "other"}]
assert X.family(tree, 30) == {30, 20, 10, 1} and X.refuse(10, "terminal", X.family(tree, 30)) and not X.refuse(40, "other", X.family(tree, 30))
assert X.family([{"pid": 5, "ppid": 6}, {"pid": 6, "ppid": 5}], 5) == {5, 6}
killed, real = [], os.kill
X.os.kill = lambda *a: killed.append(a)
row = lambda pid, name: [{"pid": pid, "ppid": 1, "name": name}]
assert X.stop_program(1, "launchd", rows=row(1, "launchd"))[0] == "no" and X.stop_program(777, "lsass.exe", True, row(777, "lsass.exe"))[0] == "no"
assert X.stop_program(777, "mine", rows=row(777, "another"))[0] == "no" and X.stop_program(777, "mine", rows=row(778, "mine"))[0] == "gone"
assert X.stop_program(os.getpid(), "python3", rows=row(os.getpid(), "python3"))[0] == "no" and not killed
X.os.kill = real
if not X.WINDOWS:
    nice = subprocess.Popen(["/bin/sleep", "60"])
    stubborn = subprocess.Popen(["/bin/sh", "-c", "trap '' TERM; echo ready; while :; do /bin/sleep 0.2; done"], stdout=subprocess.PIPE)
    stubborn.stdout.readline()
    assert X.stop_program(nice.pid, "sleep")[0] == "gone"
    assert X.stop_program(stubborn.pid, "sh")[0] == "alive" and X.stop_program(stubborn.pid, "sh", force=True)[0] == "gone"
    nice.wait(), stubborn.wait()

# ── ports ──
rows = X.parse_lsof("p500\nR1\ncSome\\x20App\nLanna\nf11\nn*:7000\nf12\nn*:7000\np600\ncbl\\xc3\\xa5\nf3\nn127.0.0.1:8000\nf4\nn[::1]:8000\nf5\nn192.0.2.7:9000\nf6\nn[fe80::1%lo0]:9100\nlsof: WARNING: something\n")
assert [(r["port"], r["pid"], r["name"], X.reach(r["at"])) for r in rows] == [(7000, 500, "Some App", "everybody on the network"), (8000, 600, "blå", "only this computer"), (9000, 600, "blå", "everybody on the network"), (9100, 600, "blå", "only this computer")]
SWEDISH = """
Aktiva anslutningar

  Prot.  Lokal adress           Extern adress          Status          PID
  TCP    0.0.0.0:135            0.0.0.0:0              LYSSNAR         1044
  TCP    127.0.0.1:5432         0.0.0.0:0              LYSSNAR         6120
  TCP    192.0.2.10:50111       198.51.100.4:443       UPPRÄTTAD       7000
  TCP    [::]:135               [::]:0                 LYSSNAR         1044
  TCP    [::1]:49700            [::]:0                 I VÄNTELÄGE     6120
  UDP    0.0.0.0:5353           *:*                                    2000
"""
names = X.parse_tasklist('"svchost.exe","1044","Services","0","12 345 K"\r\n"databas å.exe","6120","Console","1","9\xa0876 kB"\r\nINFORMATION: Inga aktiviteter\r\n')
assert names == {1044: "svchost.exe", 6120: "databas å.exe"}
for text in (SWEDISH, SWEDISH.replace("LYSSNAR", "LISTENING").replace("I VÄNTELÄGE", "ABHÖREN")):
    rows = X.parse_netstat(text, names)
    assert [(r["port"], r["pid"], X.reach(r["at"])) for r in rows] == [(135, 1044, "everybody on the network"), (5432, 6120, "only this computer"), (49700, 6120, "only this computer")] and rows[1]["name"] == "databas å.exe"
assert X.only_here("::ffff:127.0.0.1") and not X.only_here("*") and not X.only_here("0.0.0.0") and X.show("bad\x1b[31m\x9bname\n") == "bad[31mname "

# ── Windows' own list of programs, as it sits in memory ──
import struct  # noqa: E402
import winproc  # noqa: E402
BASE, block = 0x7FF000000000, b""
for n, (pid, up, name, threads) in enumerate(((0, 0, "", 4), (4, 0, "System", 200), (1044, 700, "svchost.exe", 9), (6120, 4, "databas å.exe", 0))):
    word, at = name.encode("utf-16-le"), len(block)
    row = struct.pack("<II", 0 if n == 3 else 184 + len(word), threads) + bytes(24) + struct.pack("<QQQHHIQ", 5 + n, 10 ** 7, 2 * 10 ** 7, len(word), len(word) + 2, 0, BASE + at + 184 if word else 0) + bytes(8) + struct.pack("<QQ", pid, up) + bytes(48) + struct.pack("<Q", 4096 * n) + bytes(32)
    assert len(row) == 184
    block += row + word
got = winproc.parse(block, BASE)
assert [(p["pid"], p["ppid"], p["name"], p["threads"], p["made"], p["time"], p["mem"]) for p in got] == [(0, 0, "System Idle Process", 4, 5, 3.0, 0), (4, 0, "System", 200, 6, 3.0, 4096), (1044, 700, "svchost.exe", 9, 7, 3.0, 8192), (6120, 4, "databas å.exe", 0, 8, 3.0, 12288)], got


# ── the window: only lines that changed are written again ──
class Wall:
    text = ""

    def write(self, s):
        self.text = s


class Clock(X.tui.Screen):
    n = 0

    def render(self, w, h):
        return ["top", f"second {self.n}", "same"] + [""] * (h - 3)


app = X.tui.App()
app.term = Wall()
app.push(Clock(app))
app.draw()
assert "top" in app.term.text and "second 0" in app.term.text and app.term.text.count("\r\n") == 23
app.stack[0].n, app.term.text = 1, ""
app.draw(False)
assert "\x1b[2H" in app.term.text and "second 1" in app.term.text and "top" not in app.term.text and "same" not in app.term.text
app.term.text = ""
app.draw(False)
assert app.term.text == ""
app.size = (80, 30)
app.draw(False)
assert "top" in app.term.text and app.term.text.count("\r\n") == 29

# ── the disk ──
with tempfile.TemporaryDirectory() as d:
    root = Path(os.path.realpath(d)) / "tree"
    (root / "a" / "deep").mkdir(parents=True), (root / "b").mkdir(), (root / "locked").mkdir()
    (root / "a" / "deep" / "big").write_bytes(b"x" * 400000), (root / "b" / "small").write_bytes(b"y" * 5000), (root / "top").write_bytes(b"z" * 90000)
    links = True
    try:
        os.link(root / "a" / "deep" / "big", root / "b" / "same")
        os.symlink(root, root / "b" / "loop"), os.symlink(root / "top", root / "b" / "alias")
    except OSError:  # Windows only allows it with extra rights
        links = False
    if not X.WINDOWS:
        os.chmod(root / "locked", 0)
    real = os.environ.get("SystemRoot")
    if X.WINDOWS:  # files with several names are only looked for inside the Windows folder
        os.environ["SystemRoot"] = str(root)
    scan = X.Scan(root)
    scan.walk()
    if X.WINDOWS:
        os.environ["SystemRoot"] = real
    disk = lambda p: X.space(os.lstat(root / p))
    whole = disk("a/deep/big") + disk("b/small") + disk("top")
    assert scan.done and scan.sizes[str(root)] == [whole, 4 if links else 3], (scan.sizes, whole)
    assert len(scan.twins) == links and scan.denied == (0 if X.WINDOWS or os.geteuid() == 0 else 1)
    assert [r["name"] for r in scan.biggest()][0] in ("big", "same") and len(scan.biggest()) == 3
    here = scan.listing(str(root))
    assert {r["name"] for r in here} == {"a", "b", "locked", "top"} and here[0]["size"] >= here[1]["size"] and not any(r["name"] in ("loop", "alias") for r in scan.listing(str(root / "b")))
    scan.forget(next(r for r in here if r["name"] == "top"))
    assert scan.sizes[str(root)][0] == whole - disk("top") and all(r["name"] != "top" for r in scan.biggest())
    os.chmod(root / "locked", 0o700)
for p in ("/", "/Users", "/Users/anna", "/Users/anna/Library", "/Users/anna/Documents/", "/System/Library/x", "/usr/bin/ls", "/Applications", "/Volumes/Stick"):
    assert X.off_limits(p, "/Users/anna", False), p
assert not X.off_limits("/Users/anna/Documents/film.mov", "/Users/anna", False) and not X.off_limits("/Volumes/Stick/film.mov", "/Users/anna", False) and not X.off_limits("/Applications/Game.app", "/Users/anna", False)
for p in ("C:\\", "C:\\Users", "c:\\users\\anna", "C:\\Windows\\System32\\x.dll", "C:\\Program Files", "C:\\pagefile.sys", "C:\\Users\\Anna\\AppData", "D:\\$RECYCLE.BIN\\x"):
    assert X.off_limits(p, "C:\\Users\\Anna", True), p
assert not X.off_limits("C:\\Users\\Anna\\Videos\\film.mp4", "C:\\Users\\Anna", True) and not X.off_limits("D:\\Games", "C:\\Users\\Anna", True)

# ── the network ──
IFCONFIG = """lo0: flags=8049<UP,LOOPBACK> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST> mtu 1500
\tinet6 fe80::1234%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.0.2.69 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8::5 prefixlen 64 autoconf secured
\tinet6 2001:db8::6 prefixlen 64 autoconf temporary
utun4: flags=8051<UP> mtu 1280
\tinet 100.64.0.9 --> 100.64.0.9 netmask 0xffffffff
"""
assert X.parse_ifconfig(IFCONFIG) == {"en0": ["192.0.2.69", "2001:db8::5"], "utun4": ["100.64.0.9"]}
assert X.parse_route("   route to: default\n    gateway: 192.0.2.1\n  interface: en0\n") == ("192.0.2.1", "en0") and X.parse_route("route: not in table") == ("", "")
assert X.parse_scutil_dns("resolver #1\n  nameserver[0] : 192.0.2.1\n  nameserver[1] : 192.0.2.2\nresolver #2\n  nameserver[0] : 203.0.113.9\n") == ["192.0.2.1", "192.0.2.2"]
assert X.parse_hardware("Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: 00\n") == {"en0": "Wi-Fi"}
VPN = '* (Disconnected)   AAAA VPN (x) "Home VPN"    [VPN:x]\n'
assert X.parse_vpn(VPN, [], "en0") == "" and X.parse_vpn(VPN.replace("Disconnected", "Connected"), [], "en0") == "on: Home VPN" and X.parse_vpn("", ["utun4"]) == "on"
WIN = json.dumps([{"Name": "Nätverksanslutning", "About": "Some Wireless Card", "Type": 71, "Ip": ["fe80::1%5", "192.0.2.20"], "Router": ["192.0.2.1"], "Dns": ["192.0.2.1", "192.0.2.3"]},
                  {"Name": "Jobbet", "About": "WireGuard Tunnel", "Type": 53, "Ip": "10.0.0.2", "Router": [], "Dns": None}, {"Name": "Teredo", "About": "Teredo Tunneling", "Type": 131, "Ip": ["2001:0:1::1"], "Router": [], "Dns": []}])
net = X.parse_windows_network(WIN)
assert net["router"] == "192.0.2.1" and net["dns"] == ["192.0.2.1", "192.0.2.3"] and net["vpn"] == "on: Jobbet" and net["wifi"] == "" and [x["name"] for x in net["cards"]] == ["Nätverksanslutning", "Jobbet"]
assert X.parse_windows_network("")["linked"] is False
assert X.parse_wlan("    Namn                   : Wi-Fi\n    Tillstånd              : ansluten\n    SSID                   : Grannens Nät\n    BSSID                  : 00:00\n") == "Grannens Nät" and X.parse_wlan("Platstjänster är avstängda") == ""
broken = lambda *a: X.where_it_breaks(*a)[1]
assert X.where_it_breaks(True, True, True, True)[0] and X.where_it_breaks(True, False, True, True)[0] and X.where_it_breaks(True, True, False, True)[0]
assert "isn't connected" in broken(False, None, False, False) and "between this computer and the router" in broken(True, False, False, False) and "no internet" in broken(True, True, False, False) and "looked up" in broken(True, True, True, False)
assert X.parse_quality('{"dl_throughput": 250000000, "ul_throughput": 20000000.5, "base_rtt": 12.5}') == (250e6, 20000000.5, 12.5) and X.parse_quality("no") is None
assert X.speed_lines((250e6, 20e6, 12.5), 80) and "31.2 MB/s" in tui.strip_ansi(X.speed_lines((250e6, 0, 0), 80)[0])

# ── disguised files ──
MZ, JPG = b"MZ" + b"\0" * 100, b"\xff\xd8\xff" + b"\0" * 100
levels = lambda name, data: [x for x, _ in X.disguise(name, *X.identify(data))]
assert levels("photo.jpg.exe", MZ) == ["bad"] and levels("photo.jpg", MZ) == ["bad"] and levels("invoice\u202efdp.exe", MZ) == ["bad"] and levels("report.pdf          .exe", MZ) == ["bad"] and levels("cv.pdf", b"#!/bin/sh\n") == ["bad"]
assert levels("photo.png", JPG) == ["odd"] and levels("photo.jpg", b"just text") == ["odd"]
assert not levels("photo.JPG", JPG) and not levels("setup.exe", MZ) and not levels("notes.txt", b"hello") and not levels("v1.2 notes.txt", b"hello") and not levels("backup.tar.gz", b"\x1f\x8b\x08") and not levels("letter.pages", b"PK\x03\x04aaaa") and not levels("README", b"hello") and not levels("run.sh", b"echo")
with tempfile.TemporaryDirectory() as d:
    trick, plain = Path(d) / "photo.jpg.exe", Path(d) / "plain photo.jpg"
    trick.write_bytes(MZ), plain.write_bytes(JPG)
    f, g = X.look_at(trick), X.look_at(plain)
    assert f["program"] and X.verdict(f)[0] == "bad" and not g["program"] and X.verdict(g) == ("fine", "Nothing odd, but that doesn't prove it's safe.") and len(g["sha"]) == 64
    assert X.one_path(f"'{plain}'") == str(plain) and (X.WINDOWS or X.one_path(str(plain).replace(" ", "\\ ")) == str(plain)) and not X.file_problem(str(plain)) and X.file_problem(d) and X.file_problem(d + "/nothing")
SIGNED = "Identifier=org.example\nSignature size=9000\nAuthority=Developer ID Application: Example AB (ABCDE12345)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\n"
assert X.parse_codesign(SIGNED, True, True) == {"state": "known", "who": "Example AB"} and X.parse_codesign(SIGNED, True, False)["state"] == "own" and X.parse_codesign(SIGNED, False, False)["state"] == "changed"
assert X.parse_codesign("x: code object is not signed at all", False, False)["state"] == "none" and X.parse_codesign("Signature=adhoc\n", True, False)["state"] == "none"
auth = lambda n, who="": X.parse_authenticode(json.dumps({"Status": n, "Signer": who}))
assert auth(0, 'CN="Exempel, Bolag AB", O="Exempel, Bolag AB", L=Malmö, C=SE') == {"state": "known", "who": "Exempel, Bolag AB"} and auth(2)["state"] == "none" and auth(3, "CN=X")["state"] == "changed" and auth(4, "CN=X, C=SE") == {"state": "own", "who": "X"} and auth(1)["state"] == "unknown"
assert auth(0)["state"] == auth(-1)["state"] == X.parse_authenticode("")["state"] == "unknown", "a check that didn't work may never say that a file is signed"
assert X.parse_zone("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/page\r\nHostUrl=https://example.com/a.exe\r\n") == [("Downloaded from", "https://example.com/a.exe"), ("Found on page", "https://example.com/page"), ("Came from", "the internet")]
assert "would open" in X.parse_spctl("/x: accepted\nsource=Notarized Developer ID\n") and "would stop" in X.parse_spctl("/x: rejected\n")

# ── servers ──
for bad in ({"host": "-oProxyCommand=x"}, {"host": ""}, {"host": "a b"}, {"host": "a;b"}, {"host": "a\nb"}, {"host": "a\n"}, {"host": "$(x)"}, {"host": "x", "user": "-l"}, {"host": "x", "user": "a b"}, {"host": "x", "user": "a`b"}, {"host": "x", "port": "0"},
            {"host": "x", "port": "70000"}, {"host": "x", "port": "22;x"}, {"host": "x", "port": "²"}, {"host": "x", "key": "-F/x"}, {"host": "x", "key": "a\"b"}, {"host": "x", "key": "a%PATH%"}, {"host": "x", "key": "a&b"}, {"config": True, "name": "-x", "host": "x"}):
    assert X.bad_server(bad), bad
    try:
        X.ssh_line(bad)
        raise SystemExit(f"accepted {bad}")
    except ValueError:
        pass
good = {"name": "Home", "host": "server.example.com", "user": "anna", "port": "2222", "key": "/keys/my key"}
assert X.ssh_line(good, False) == "ssh -p 2222 -i '/keys/my key' anna@server.example.com" and X.ssh_line(good, True) == 'ssh -p 2222 -i "/keys/my key" anna@server.example.com'
assert X.ssh_line({"host": "2001:db8::1"}, False) == "ssh 2001:db8::1" and X.split_host("anna@host") == ("anna", "host")
CONFIG = """# a comment
Include more/*.conf
Host web  "db one" -bad
  HostName = 192.0.2.50
  User anna
Host behind
  HostName %h.example.com
  ProxyJump web
Host *.lab !no
  Port 99
Match user root
  Port 77
Host *
  Port 2200
  IdentityFile "~/.ssh/my key"
"""
servers = {s["name"]: s for s in X.parse_ssh_config(CONFIG, lambda p: "Host inside\n  User ola\n" if p == "more/*.conf" else "")}
assert set(servers) == {"web", "behind", "inside"}, set(servers)
assert (servers["web"]["host"], servers["web"]["user"], servers["web"]["port"], servers["web"]["via"]) == ("192.0.2.50", "anna", "2200", False) and servers["behind"]["host"] == "behind.example.com" and servers["behind"]["via"] and servers["inside"]["user"] == "ola"
assert X.ssh_line(servers["web"], False) == "ssh web"
shelf = X.Shelf()
assert str(shelf.path).startswith(TMP.name)
shelf.put({**good, "password": "hunter2"})
one = shelf.all()[0]
shelf.put({**one, "name": "Home 2"})
assert [x["name"] for x in shelf.all()] == ["Home 2"] and "hunter2" not in shelf.path.read_text(encoding="utf-8") and (X.WINDOWS or shelf.path.stat().st_mode & 0o77 == 0)
try:
    shelf.put({"host": "-x"})
    raise SystemExit("saved a bad server")
except ValueError:
    pass
shelf.drop(one)
assert shelf.all() == []
print("all good on", os.name, sys.version.split()[0])
