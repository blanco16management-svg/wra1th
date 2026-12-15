"""Things only a real Windows can answer: the clipboard, the new readers, the see-through profile."""
import json
import os
import sys
import shutil
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "wra1th"))
os.environ["WRA1TH_HOME"] = tempfile.mkdtemp(prefix="wra1th-test-")
import system  # noqa: E402
import terminals  # noqa: E402
import time  # noqa: E402
from readers import case as C  # noqa: E402

assert system.WINDOWS
words = "åäö, 日本語, 😀\nsecond line"
assert system.copy(words) and system.paste() == words, repr(system.paste())
assert system.copy("x" * 4_000_000) and len(system.paste()) == 4_000_000
case = C.Case([system.this_pc()])
for tool, least in (("startup", 50), ("connections", 1), ("antivirus", 0), ("logins", 1)):
    if tool not in case.found:
        print("not found here:", tool)
        assert not least, tool
        continue
    try:
        r = case.run(tool)
        print(f"{tool}: {len(r.events)} {r.unit}", {r.kinds[k]["label"]: sum(e["k"] == k for e in r.events) for k in {e["k"] for e in r.events}}, r.warnings[:3])
        assert len(r.events) >= least, tool
    except C.Problem as e:
        print(f"{tool}: {e}")
        assert not least, tool
print("Windows Terminal:", shutil.which("wt") or "not on this computer")
assert system.add_profile("main.py --here")
data = json.loads(system.profile_file().read_text(encoding="utf-8"))["profiles"][0]
assert data["name"] == "WRA1TH" and data["opacity"] < 100 and system.has_profile()
system.remove_profile()
assert not system.has_profile()
if shutil.which("wt"):  # WRA1TH opens in its own window, with its own profile
    from commands import Store  # noqa: E402
    out = Path(os.environ["WRA1TH_HOME"]) / "profile.txt"
    Store().put({"name": "profile", "cmd": f'echo %WT_PROFILE_ID%> "{out}"'})
    assert system.own_window(["run", "profile"])
    end = time.time() + 40
    while not (out.exists() and out.read_text().strip()) and time.time() < end:
        time.sleep(0.5)
    said = out.read_text().strip() if out.exists() else "it never ran"
    print("opened with profile", said)
    assert said.lower() == system.PROFILE_ID.lower(), said
    started, was = Path(os.environ["WRA1TH_HOME"]) / "Mapp; med å", os.getcwd()  # it remembers the folder it was started from
    started.mkdir()
    os.chdir(started)
    Store().put({"name": "where", "folder": ".", "cmd": f'cd > "{out}2"'})
    assert system.own_window([f"--at={started}", "run", "where"])
    os.chdir(was)
    end = time.time() + 40
    while not Path(f"{out}2").exists() and time.time() < end:
        time.sleep(0.5)
    time.sleep(1)
    said = Path(f"{out}2").read_bytes() if Path(f"{out}2").exists() else b"it never ran"
    print("started in", said)
    assert b"Mapp; med" in said, said
    system.remove_profile()
for shell, cmd in (("cmd", 'echo hello> "{}"'), ("powershell", "Set-Content -LiteralPath '{}' -Value hello")):  # a saved command really runs in its own window
    out = Path(os.environ["WRA1TH_HOME"]) / f"{shell} out.txt"
    good, why = terminals.launch(cmd.format(out), f"Test & {shell}", os.environ["WRA1TH_HOME"], shell)
    assert good, why
    end = time.time() + 40
    while not (out.exists() and "hello" in out.read_text(errors="replace")) and time.time() < end:
        time.sleep(0.5)
    assert out.exists(), f"{shell} didn't run"

# the toolbox, against real programs and files
import subprocess  # noqa: E402
import toolbox as X  # noqa: E402
import readers.inspect_files  # noqa: E402,F401
box = Path(os.environ["WRA1TH_HOME"]).resolve() / "box"  # the long name, not RUNNER~1
box.mkdir()
child = subprocess.Popen([sys.executable, "-c", "import socket,time\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen();print(s.getsockname()[1],flush=True)\ntime.sleep(600)"], stdout=subprocess.PIPE, text=True)
port = int(child.stdout.readline())
rows = X.ports()
print("ports:", len(rows), "programs:", len(X.processes()))
mine = [r for r in rows if r["pid"] == child.pid]
assert mine and str(port) in str(mine[0]), (port, mine)
assert any("445" in str(r) for r in rows)
assert X.stop_program(4, "System", True)[0] == "no" and X.stop_program(os.getpid(), mine[0]["name"], True)[0] == "no"
assert X.stop_program(child.pid, "other.exe", True)[0] == "no" and child.poll() is None
how = X.stop_program(child.pid, mine[0]["name"])
print("stop:", how)
if how[0] == "alive":
    how = X.stop_program(child.pid, mine[0]["name"], True)
    print("force:", how)
assert how[0] == "gone" and child.wait(10) is not None
for n, size in (("big.bin", 3_000_000), ("small.txt", 10), ("sub/mid.bin", 1_000_000)):
    (box / n).parent.mkdir(exist_ok=True)
    (box / n).write_bytes(b"x" * size)
scan = X.Scan(box)
scan.walk()
print("disk:", scan.sizes[str(box)], [r["name"] for r in scan.listing(str(box))])
assert scan.sizes[str(box)][1] == 3 and scan.sizes[str(box)][0] >= 4_000_000 and scan.listing(str(box))[0]["name"] == "big.bin"
whole = X.Scan(os.environ["ProgramFiles(x86)"])
began = time.time()
whole.walk()
print(f"Program Files (x86): {whole.sizes[whole.root]} in {time.time() - began:.0f} s, {whole.denied} denied")
assert whole.sizes[whole.root][1] > 1000
assert X.off_limits(r"C:\Windows\System32") and X.off_limits(os.path.expanduser("~")) and not X.off_limits(str(box / "big.bin"))
print("recycle bin holds", X.bin_room(box))
assert system.trash([box / "small.txt"])[0] and not (box / "small.txt").exists()
net = X.network()
print("network: cards", len(net["cards"]), "router", bool(net["router"]), "dns", len(net["dns"]), "wifi", net["wifi"])
assert net["cards"] and net["dns"] and X.ping("127.0.0.1") and not X.ping("192.0.2.1") and X.resolves()
signed = X.look_at(Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
print("signed:", signed["sig"], X.verdict(signed))
assert signed["sig"]["state"] == "known"
fake = box / "holiday.jpg.exe"
fake.write_bytes(Path(sys.executable).read_bytes()[:-5000] + b"x" * 5000)
with open(f"{fake}:Zone.Identifier", "w") as f:
    f.write("[ZoneTransfer]\nZoneId=3\nHostUrl=https://example.com/a\n")
got = X.look_at(fake)
print("fake:", got["sig"], got["from"], X.verdict(got))
assert got["sig"]["state"] != "known" and got["warn"] and ("Downloaded from", "https://example.com/a") in got["from"]
print("Windows parts work")
