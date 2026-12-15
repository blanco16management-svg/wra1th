"""USB devices: which sticks, disks and phones were plugged in, and when."""
from __future__ import annotations

import re
import struct
from collections import defaultdict

from .common import Problem, Result, filetime, local_naive, read_all
from .gather import gather
from .programs import log_evidence

EXPLAIN = {
    "what": "USB sticks, disks and other devices that have been connected to this PC.",
    "where": "Windows remembers every device in the registry: USBSTOR and USB in SYSTEM, drive names in SOFTWARE. The installation log "
             "setupapi.dev.log shows the first time each one was plugged in.",
    "careful": "If the second character of a serial number is “&”, Windows made the number up because the device had none, so it can't be used to "
               "recognise the same stick on another PC. Times from setupapi.dev.log follow the PC's own clock and are shown as if it was set to your time zone.",
}
PROP = "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\"


def prop(key, n):
    """A device date: 0x64/0x65 first installed, 0x66 last connected, 0x67 last removed."""
    k = key.sub(f"{PROP}{n:04X}") or key.sub(f"{PROP}{n:08X}")
    if not k:
        return None
    k8 = k.sub("00000000")
    d = k8.get("Data") if k8 else k.get("")
    if isinstance(d, bytes) and len(d) >= 8:
        return filetime(struct.unpack_from("<Q", d)[0])
    return None


def run(paths, progress=None):
    ev = gather(paths, {"SYSTEM", "SOFTWARE", "NTUSER"})
    if not ev["SYSTEM"] and not ev["setupapi"]:
        raise Problem("To list USB devices I need the registry file SYSTEM (in C:\\Windows\\System32\\config) or setupapi.dev.log (in C:\\Windows\\INF).")
    res = Result("usb", "USB devices", unit="records", group="Devices", explain=EXPLAIN, undated="No date found")
    res.kind("first", "First plugged in", "usb", "a")
    res.kind("last", "Last plugged in", "usb", "c")
    res.kind("out", "Last removed", "logout", "b")
    res.kind("key", "Entry updated", "gear", dim=True)
    res.kind("other", "Other USB device", "usb", dim=True)
    letters, labels, logged = defaultdict(list), {}, {}
    for h in ev["SYSTEM"]:
        k = h.key("MountedDevices")
        for name, d in (k.values() if k else {}).items():
            if isinstance(d, bytes) and b"U\0S\0B\0S\0T\0O\0R\0" in d:
                parts = d.decode("utf-16-le", "replace").split("#")
                if len(parts) > 2:
                    letters[parts[2].upper()].append(name)
    for h in ev["SOFTWARE"]:
        k = h.key("Microsoft\\Windows Portable Devices\\Devices")
        for x in k.subkeys() if k else []:
            m = re.search(r"USBSTOR#[^#]+#([^#]+)#", x.name, re.I)
            if m:
                labels[m.group(1).upper()] = x.get("FriendlyName")
    for f in ev["setupapi"]:
        text = read_all(f).decode("utf-8", "replace")
        for m in re.finditer(r">>>\s+\[Device Install[^\]]*? - ([^\]]+)\]\s*\r?\n>>>\s+Section start (\d+)/(\d+)/(\d+) (\d+):(\d+):(\d+)", text):
            dev, when = m.group(1).strip(), local_naive(*map(int, m.groups()[1:]))
            store = re.search(r"USBSTOR[\\#](\w+&VEN_[^\\#]*)[\\#]([^\\#]+)", dev, re.I)  # also inside longer names for the same stick
            if store:
                logged.setdefault(f"USBSTOR\\{store.group(1)}\\{store.group(2)}".upper(), (when, f.name))
    serials, seen = set(), set()
    for h in ev["SYSTEM"]:
        cs = h.control_set()
        store = cs.sub("Enum\\USBSTOR") if cs else None
        for model in store.subkeys() if store else []:
            m = re.match(r"(\w+)&Ven_(.*?)&Prod_(.*?)(?:&Rev_(.*))?$", model.name, re.I)
            maker, product, rev = (x or "" for x in (m.group(2), m.group(3), m.group(4))) if m else ("", model.name, "")
            for s in model.subkeys():
                serial = re.sub(r"&\d+$", "", s.name)
                seen.add(f"USBSTOR\\{model.name}\\{s.name}".upper())
                serials.add(serial.upper())
                name = s.get("FriendlyName") or f"{maker} {product}".replace("_", " ").strip()
                label = labels.get(s.name.upper())
                at = letters.get(s.name.upper(), [])
                drive = ", ".join(x.replace("\\DosDevices\\", "") for x in at if x.startswith("\\DosDevices"))
                fields = [("Device", name), ("Name of the drive", label), ("Drive letter", drive), ("Serial number", serial), ("Own serial number", "No, made up by Windows" if serial[1:2] == "&" else "Yes"),
                          ("Maker", maker.replace("_", " ")), ("Model", product.replace("_", " ")), ("Version", rev)]
                raw = [("Registry key", f"Enum\\USBSTOR\\{model.name}\\{s.name}")]
                log = logged.get(f"USBSTOR\\{model.name}\\{s.name}".upper())
                group = (label + ", " if label else "") + name
                first = prop(s, 0x65) or prop(s, 0x64)
                n = 0
                for kind, t, src in (("first", first, "Registry"), ("first", None if first or not log else log[0], "Installation log"), ("last", prop(s, 0x66), "Registry"), ("out", prop(s, 0x67), "Registry")):
                    if t:
                        n += 1
                        res.add(t, kind, label or name, name if label else f"serial {serial}", group, drive, source=src, fields=fields, raw=raw)
                res.add(s.written, "key", label or name, "Windows changed this device's entry, often when it was connected", group, drive, source="Registry",
                        fields=fields + [("Time means", "Often the last time it was connected since the PC started, but other things can change it too")], raw=raw)
        usb = cs.sub("Enum\\USB") if cs else None
        for model in usb.subkeys() if usb else []:
            if model.name.upper().startswith("ROOT_HUB"):
                continue
            for s in model.subkeys():
                name = s.get("FriendlyName") or str(s.get("DeviceDesc") or model.name).split(";")[-1]
                stick = s.name.upper() in serials
                if stick:
                    continue
                first = prop(s, 0x65) or prop(s, 0x64)
                res.add(prop(s, 0x66) or s.written, "other", name, model.name, name, source="Registry",
                        fields=[("Device", name), ("Type", s.get("Service")), ("Maker and product code", model.name), ("Serial number", s.name if "&" not in s.name else ""), ("First plugged in", _iso(first))],
                        raw=[("Registry key", f"Enum\\USB\\{model.name}\\{s.name}")])
    for dev, (t, f) in logged.items():
        if dev in seen:
            continue
        m = re.match(r"USBSTOR\\\w+&VEN_(.*?)&PROD_(.*?)(?:&REV_[^\\]*)?\\(.+)", dev)
        name = f"{m.group(1)} {m.group(2)}".replace("_", " ").strip() if m else dev
        res.add(t, "first", name, "serial " + re.sub(r"&\d+$", "", m.group(3)) if m else "", name, source="Installation log",
                fields=[("Device", name), ("Serial number", re.sub(r"&\d+$", "", m.group(3)) if m else ""), ("Clock", "The PC's own clock")], raw=[("Device id", dev), ("File", f)])
    if not res.events:
        raise Problem("The files are fine, but no USB device has left a trace in them.")
    log_evidence(res, ev, ("setupapi",), ("SYSTEM", "SOFTWARE"))
    sticks = {e["group"] for e in res.events if e["k"] != res._kind["other"]}
    res.fact("USB drives", str(len(sticks)))
    res.fact("Other devices", str(len({e["sub"] for e in res.events if e["k"] == res._kind["other"]})))
    if not ev["SOFTWARE"]:
        res.warn("Add the registry file SOFTWARE (same folder as SYSTEM) to see the names people gave their drives.")
    return res


def _iso(t):
    from .common import iso
    return iso(t)
