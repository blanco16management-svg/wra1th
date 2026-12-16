"""How this copy got here, and how it gets newer or goes away again."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import system
import tui
from tui import short

VERSION = "3.0.2"
REPO = "blanco16management-svg/wra1th"
SITE = "https://blanco16management-svg.github.io/wra1th"  # serves install.ps1, and install.sh as /mac
HERE = Path(__file__).resolve().parent
OLD_HOMES = [Path.home() / ".config" / n for n in ("wraith", "forensic")]  # where this program kept its things under its old names, newest first
NAMES = ("wra1th", "w1")
PACKAGE = "wra1th-pc"  # the name on PyPI, which takes wra1th for the same word as wraith, and that belongs to somebody else
LINES = [("WINDOWS", "in PowerShell: stays as the command wra1th", f"irm {SITE} | iex"),
         ("WINDOWS, ONLY ONCE", "in PowerShell: removes itself when you close it", f"$env:WRA1TH_MODE='once'; irm {SITE} | iex"),
         ("MAC", "in Terminal", f"curl -fsSL {SITE}/mac | sh")]


def package():
    """The pip package this copy belongs to, or nothing."""
    from importlib import metadata
    try:
        return next((d for d in metadata.distributions(name=PACKAGE) if Path(str(d.locate_file("wra1th"))).resolve() == HERE), None)
    except (OSError, ValueError):
        return None


def how():
    """installer, pip, pipx, uv, or nothing when it's only a folder somebody copied."""
    if (HERE / ".installed").exists():
        return "installer"
    if not package():
        return ""
    return "uv" if (Path(sys.prefix) / "uv-receipt.toml").exists() else "pipx" if (Path(sys.prefix) / "pipx_metadata.json").exists() else "pip"


def update_command():
    """The command that gets the newest version, as a list. Nothing when this copy can't update itself."""
    way = how()
    if way == "installer":
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", f"$env:WRA1TH_MODE='update'; irm {SITE} | iex; exit $LASTEXITCODE"] if system.WINDOWS else ["/bin/sh", "-c", f"curl -fsSL {SITE}/mac | sh -s -- --quiet"]
    if way == "pip":
        try:  # from the same place as last time: that isn't always PyPI
            source = json.loads(package().read_text("direct_url.json") or "{}").get("url") or PACKAGE
        except (ValueError, AttributeError):
            source = PACKAGE
        return [sys.executable, "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", source]
    return {"uv": ["uv", "tool", "upgrade", PACKAGE], "pipx": ["pipx", "upgrade", PACKAGE]}.get(way)


def update():
    cmd = update_command()
    if not cmd:
        print("  This copy is only a folder, so there's nothing to update. Put it on this computer with:\n\n  " + (LINES[0] if system.WINDOWS else LINES[-1])[2])
        return 1
    try:
        return subprocess.call(cmd)
    except OSError:
        print(f"  {cmd[0]} isn't there. Type this yourself: {' '.join(cmd)}")
        return 1


def uninstall():
    """Takes away the program. What you made with it (scans, commands, prompts) stays."""
    way = how()
    if not way:
        print("  This copy is only a folder. Delete it to get rid of it: " + short(HERE))
        return 1
    if system.WINDOWS:
        system.remove_profile()
    if way != "installer":
        cmd = {"pip": [sys.executable, "-m", "pip", "uninstall", "-y", PACKAGE], "pipx": ["pipx", "uninstall", PACKAGE], "uv": ["uv", "tool", "uninstall", PACKAGE]}[way]
        try:
            if subprocess.call(cmd):
                return 1
        except OSError:
            print(f"  {cmd[0]} isn't there. Type this yourself: {' '.join(cmd)}")
            return 1
    elif system.WINDOWS:
        starts = [Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WindowsApps" / f"{n}.cmd" for n in NAMES]
        drop = "".join(f' & del /q "{f}"' for f in starts if f.is_file() and "wra1th" in f.read_text(errors="replace"))  # a moment later, because one of them is running this
        subprocess.Popen(f'cmd /d /c "ping -n 3 127.0.0.1 >nul{drop} & for /l %i in (1,1,20) do @(if exist "{HERE.parent}" (rd /s /q "{HERE.parent}" 2>nul & ping -n 2 127.0.0.1 >nul))"', cwd=os.environ.get("SystemRoot", "C:\\"), creationflags=0x08000000, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        for n in NAMES:
            f = Path.home() / ".local" / "bin" / n
            if f.is_file() and "wra1th" in f.read_text(errors="replace"):
                f.unlink()
        shutil.rmtree(HERE, ignore_errors=True)
    print(f"  WRA1TH is gone. Your scans stay where they are, and your commands and prompts are in {short(tui.STATE_DIR)}.")
    return 0


def move_in():
    """The first start under the new name: take along the settings, commands, servers, prompts and pages from the old one."""
    tui.STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(tui.STATE_DIR, 0o700)
    old = next((d for d in OLD_HOMES if d.is_dir()), None)
    if (tui.STATE_DIR / "state.json").exists() or os.environ.get("WRA1TH_HOME") or not old:
        return
    try:
        for f in [*old.glob("*.json"), *(old / "pages").glob("*.html"), *(old / "prompts").glob("*.txt")]:
            to = tui.STATE_DIR / f.relative_to(old)
            to.parent.mkdir(mode=0o700, exist_ok=True)
            if not to.exists():
                shutil.copy2(f, to)
    except OSError:
        pass
