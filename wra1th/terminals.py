"""Opens a fresh terminal window and runs a command in it. The window stays open afterwards, so you can read what happened."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path

import system
import tui
from system import WINDOWS

PROFILE = "WRA1TH"  # the see-through profile the Windows installer adds


def folder():
    d = tui.STATE_DIR / "run"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    for old in d.iterdir():  # yesterday's scripts aren't needed any more
        try:
            if time.time() - old.stat().st_mtime > 86400:
                old.unlink()
        except OSError:
            pass
    return d


def write(path, text, mode=0o700):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    return path


def mac_script(cmd, title, cwd):
    """Runs in your own shell with your own settings, so aliases and tools work like when you type."""
    shell = os.environ.get("SHELL", "/bin/zsh")
    shell = shell if os.path.basename(shell) in ("zsh", "bash") and os.path.exists(shell) else "/bin/zsh"
    q = shlex.quote
    return "\n".join([
        f"#!{shell} -i", f"cd -- {q(str(cwd))} || cd", f"cmd={q(cmd)}", f"printf '\\033]0;%s\\007' {q(title)}", "clear",
        f"printf '\\n  \\033[1;31m░▒▓\\033[0;1m%s\\033[0m\\n' {q(title)}", "printf '  \\033[2m$ %s\\033[0m\\n\\n' \"$cmd\"",
        'eval "$cmd"', "code=$?",
        "if [ $code -eq 0 ]; then printf '\\n  \\033[2mDone.\\033[0m\\n'; else printf '\\n  \\033[33mStopped with code %s.\\033[0m\\n' \"$code\"; fi",
        f"exec {shell} -il", ""])


def windows_script(cmd, title, cwd, shell):
    if shell == "powershell":
        q = lambda v: "'" + v.replace("'", "''") + "'"
        return "﻿" + "\r\n".join([f"$Host.UI.RawUI.WindowTitle = {q(title)}", f"Set-Location -LiteralPath {q(str(cwd))}", f"Write-Host; Write-Host {q('  ' + title)} -ForegroundColor Red",
                                      f"Write-Host {q('  > ' + cmd)} -ForegroundColor DarkGray; Write-Host", cmd, ""])
    plain = re.sub(r'[&|<>^%"]', " ", title)
    return "\r\n".join(["@echo off", "chcp 65001 >nul", f"title {plain}", f'cd /d "{cwd}"', "echo.", f"echo   {plain}", "echo.", "@echo on", cmd, ""])


def launch(cmd, title="Command", cwd=None, shell="", admin=False):
    """(worked, why not)"""
    cwd = Path(os.path.expanduser(str(cwd or "~")))
    if not cwd.is_dir():
        return False, f"The folder {tui.short(cwd)} isn't there any more"
    stem = re.sub(r"[^\w-]+", "-", title).strip("-")[:40] or "command"
    base = folder() / f"{stem}-{time.time_ns() // 1000 % 10 ** 9}"
    try:
        if not WINDOWS:
            script = write(base.with_suffix(".command"), mac_script(cmd, title, cwd))
            app = tui.terminal_app()
            r = subprocess.run(["/usr/bin/open", "-a", app if app in ("Terminal", "iTerm") else "Terminal", str(script)], capture_output=True, text=True, timeout=15)
            return r.returncode == 0, r.stderr.strip()
        power = shell == "powershell"
        script = write(base.with_suffix(".ps1" if power else ".cmd"), windows_script(cmd, title, cwd, shell))
        line = ["powershell", "-NoLogo", "-NoExit", "-ExecutionPolicy", "Bypass", "-File", str(script)] if power else ["cmd", "/k", str(script)]
        wt = shutil.which("wt")
        if wt:
            line = [wt, "-w", "new", "new-tab", *(["-p", PROFILE] if system.has_profile() else []), "--title", title.replace(";", ","), "-d", str(cwd), *line]
        if admin:
            return system.run_as_admin(line[0], line[1:]), "Windows didn't give permission"
        subprocess.Popen(line, creationflags=0 if wt else subprocess.CREATE_NEW_CONSOLE, close_fds=True)
        return True, ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
