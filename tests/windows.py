"""Things only a real Windows can answer: the clipboard, the new readers, the see-through profile."""
import json
import os
import sys
import shutil
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["WRAITH_HOME"] = tempfile.mkdtemp(prefix="wraith-test-")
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
assert system.add_profile("wraith.py --here")
data = json.loads(system.profile_file().read_text(encoding="utf-8"))["profiles"][0]
assert data["name"] == "WRAITH" and data["opacity"] < 100 and system.has_profile()
system.remove_profile()
assert not system.has_profile()
if shutil.which("wt"):  # WRAITH opens in its own window, with its own profile
    from commands import Store  # noqa: E402
    out = Path(os.environ["WRAITH_HOME"]) / "profile.txt"
    Store().put({"name": "profile", "cmd": f'echo %WT_PROFILE_ID%> "{out}"'})
    assert system.own_window(["run", "profile"])
    end = time.time() + 40
    while not (out.exists() and out.read_text().strip()) and time.time() < end:
        time.sleep(0.5)
    said = out.read_text().strip() if out.exists() else "it never ran"
    print("opened with profile", said)
    assert said.lower() == system.PROFILE_ID.lower(), said
    system.remove_profile()
for shell, cmd in (("cmd", 'echo hello> "{}"'), ("powershell", "Set-Content -LiteralPath '{}' -Value hello")):  # a saved command really runs in its own window
    out = Path(os.environ["WRAITH_HOME"]) / f"{shell} out.txt"
    good, why = terminals.launch(cmd.format(out), f"Test & {shell}", os.environ["WRAITH_HOME"], shell)
    assert good, why
    end = time.time() + 40
    while not (out.exists() and "hello" in out.read_text(errors="replace")) and time.time() < end:
        time.sleep(0.5)
    assert out.exists(), f"{shell} didn't run"
print("Windows parts work")
