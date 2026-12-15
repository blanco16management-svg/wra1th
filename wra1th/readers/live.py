"""The registry of the PC this is running on. Its files are locked, so this asks Windows, which also needs no special rights.
It looks and behaves like a Hive from registry.py. The SAM part, which holds password hashes, is never opened."""
from __future__ import annotations

import getpass
import winreg
from pathlib import PureWindowsPath

from .common import filetime

READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY


class LiveKey:
    def __init__(self, base, path, name):
        self.base, self.path, self.name = base, path, name
        with winreg.OpenKey(base, path, 0, READ) as h:
            self.n, self.nv, t = winreg.QueryInfoKey(h)
        self.written = filetime(t)

    def subkeys(self):
        try:
            with winreg.OpenKey(self.base, self.path, 0, READ) as h:
                names = [winreg.EnumKey(h, i) for i in range(self.n)]
        except OSError:
            return
        for n in names:
            try:
                yield LiveKey(self.base, f"{self.path}\\{n}" if self.path else n, n)
            except OSError:  # some keys are only for Windows itself
                continue

    def sub(self, path):
        path = path.replace("/", "\\")
        try:
            return LiveKey(self.base, f"{self.path}\\{path}" if self.path else path, path.split("\\")[-1])
        except OSError:
            return None

    def typed_values(self):
        out = []
        try:
            with winreg.OpenKey(self.base, self.path, 0, READ) as h:
                for i in range(self.nv):
                    try:
                        n, v, t = winreg.EnumValue(h, i)
                    except OSError:
                        continue
                    out.append((n, b"" if v is None else v, t))
        except OSError:
            pass
        return out

    def values(self):
        return {n: v for n, v, _ in self.typed_values()}

    def get(self, name, default=None):
        return next((v for n, v, _ in self.typed_values() if n.lower() == name.lower()), default)


class LiveHive:
    dirty = False

    def __init__(self, kind):
        base, path = {"SYSTEM": (winreg.HKEY_LOCAL_MACHINE, "SYSTEM"), "SOFTWARE": (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE"), "NTUSER": (winreg.HKEY_CURRENT_USER, "")}[kind]
        self.path = PureWindowsPath("Registry of this PC", kind)
        self.user = getpass.getuser()
        self.root = LiveKey(base, path, kind)

    def key(self, path):
        return self.root.sub(path)

    def control_set(self):
        return self.key("CurrentControlSet")
