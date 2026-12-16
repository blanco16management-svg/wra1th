"""Photo details: when, where and with which camera a picture was taken."""
from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from collections import Counter
from itertools import islice
from pathlib import Path

import fast
from . import exif
from system import WINDOWS, denied
from .common import Problem, Result, ahead, local_naive, size, walk
from .filetypes import identify, pictures

EXPLAIN = {
    "what": "Pictures in the order they were taken, with the camera, the settings and the place when the photo remembers it.",
    "where": "Cameras and phones write these details (EXIF) inside the picture file.",
    "careful": "Anyone can change or remove these details, and most apps and social networks strip them when a picture is sent. The time comes from the camera's "
               "own clock. Without a stored time zone it's shown as if the camera was set to yours. “Show on a map” opens Apple Maps and sends it the place.",
}
EDITORS = re.compile(r"(?i)photoshop|gimp|lightroom|affinity|pixelmator|snapseed|canva|facetune|picsart|paint\.net|firefly|midjourney|stable diffusion|dall")


def when(text, offset=None):
    m = re.match(r"(\d{4})[:-](\d\d)[:-](\d\d)[ T](\d\d):(\d\d):(\d\d)", str(text or ""))
    if not m:
        return None
    t = local_naive(*map(int, m.groups()))
    o = re.match(r"([+-])(\d\d):(\d\d)", str(offset or ""))
    if o:
        from calendar import timegm
        try:
            t = (timegm(tuple(map(int, m.groups()))) - (1 if o.group(1) == "+" else -1) * (int(o.group(2)) * 3600 + int(o.group(3)) * 60)) * 10 ** 6
        except (ValueError, OverflowError):
            return None
    return t


def preview(path, raw):
    """A small picture for the page: the camera's own preview, or one made by macOS."""
    if not raw and WINDOWS:
        return None
    if not raw:
        with tempfile.TemporaryDirectory(prefix="wra1th-") as tmp:
            out = os.path.join(tmp, "t.jpg")
            try:
                subprocess.run(["/usr/bin/sips", "-s", "format", "jpeg", "-s", "formatOptions", "60", "-Z", "320", str(path), "--out", out], capture_output=True, timeout=20)
                raw = Path(out).read_bytes()
            except (OSError, subprocess.TimeoutExpired):
                return None
    return "data:image/jpeg;base64," + base64.b64encode(raw).decode() if raw and len(raw) < 1 << 18 else None


def details_of(files):
    """details() for many pictures."""
    if not fast.lib():
        yield from ahead(details, files)
        return
    for i in range(0, len(files), 64):
        some = files[i:i + 64]
        for f, (kind, n, part) in zip(some, fast.pictures(some) or [(2, 0, b"")] * len(some)):
            yield details(f) if kind == 2 else (f, exif.tiff(exif.find(part)) if kind else None, exif.png_text(part), n)


def details(path):
    """(path, EXIF, texts, size), with None as EXIF when it isn't a picture after all, or (path, what went wrong)."""
    try:
        with open(path, "rb") as f:
            n = os.fstat(f.fileno()).st_size
            if n > 300 << 20:
                return path, f"{path.name} is bigger than {size(300 << 20)}, too big for this tool."
            if identify(f.read(300))[1] != "image":
                return path, None, [], n
            f.seek(0)
            return path, *exif.read(f, n), n
    except PermissionError:
        return path, denied(path.name)
    except (OSError, ValueError) as e:
        return path, f"Couldn't read {path.name}: {getattr(e, 'strerror', None) or e}"


def run(paths, progress=None, trust=False):
    """trust: on a whole PC, files with a well-known ending are what they say."""
    res = Result("photos", "Photo details", unit="pictures", group="Cameras", explain=EXPLAIN, undated="No date inside", undated_why="These pictures don't say when they were taken.")
    res.url_label = "Show on a map"
    res.kind("place", "Photo with a place", "pin", "a")
    res.kind("camera", "Photo from a camera", "photo", "c")
    res.kind("plain", "Picture without details", "file", dim=False)
    files, edited, ai, made = list(islice(pictures((f for p in map(Path, paths) for f in ([p] if p.is_file() else walk(p, depth=12))), trust), 5000)), [], [], 0
    if not files:
        raise Problem("No pictures in there. I look for JPEG, HEIC, PNG, TIFF, WebP and GIF files, whatever they're called.")
    for i, (f, x, *rest) in enumerate(details_of(files)):
        if progress:
            progress(i / len(files), f"Reading {f.name}…")
        if isinstance(x, str):
            res.warn(x)
        if x is None or isinstance(x, str):
            continue
        notes, length = rest
        g = x.get("gps") or {}
        spot = exif.place(g)
        cam = " ".join(str(v) for v in (x.get("Maker"), x.get("Model")) if v)
        if x.get("Maker") and str(x.get("Model", "")).lower().startswith(str(x["Maker"]).lower().split()[0]):
            cam = str(x["Model"])
        t = when(x.get("Taken") or x.get("Digitized"), x.get("OffsetTaken") or x.get("Offset"))
        exp = x.get("Exposure")
        alt = g.get("Alt")
        thumb = None
        if x.get("thumb") or made < 400:  # making one takes long, so not for every picture
            thumb = preview(f, x.get("thumb"))
            made += 0 if x.get("thumb") else 1
        comment = x.get("Comment")
        comment = comment[8:].decode("utf-8", "replace").strip("\0 ") if isinstance(comment, bytes) else ""
        fields = [("Camera", cam), ("Lens", x.get("Lens")), ("Place", f"{spot[0]:.6f}, {spot[1]:.6f}" if spot else ""), ("Height above sea", f"{-alt if g.get('AltRef') in (1, b'1') else alt:.0f} m" if isinstance(alt, float) else ""),
                  ("Pointing", f"{g['Direction']:.0f}° from north" if isinstance(g.get("Direction"), float) else ""),
                  ("Settings", ", ".join(v for v in (f"1/{round(1 / exp)} s" if isinstance(exp, float) and 0 < exp < 1 else f"{exp:g} s" if isinstance(exp, float) and exp else "", f"f/{x['Aperture']:.1f}" if isinstance(x.get("Aperture"), float) else "", f"ISO {x['ISO']}" if isinstance(x.get("ISO"), int) else "", f"{x['Focal']:.0f} mm" if isinstance(x.get("Focal"), float) else "") if v)),
                  ("Camera serial number", x.get("Serial")), ("Lens serial number", x.get("LensSerial")), ("Owner", x.get("Owner") or x.get("Artist")), ("Copyright", x.get("Copyright")), ("Software", x.get("Software")), ("Description", x.get("Description")), ("Comment", comment),
                  ("Time zone", x.get("OffsetTaken") or ("not stored" if t else "")), ("Last edited", x.get("Changed") if x.get("Changed") != x.get("Taken") else ""),
                  ("Picture size", f"{x['Width']} × {x['Height']}" if isinstance(x.get("Width"), int) and isinstance(x.get("Height"), int) else ""), ("File size", size(length)), ("Folder", str(f.parent))]
        e = res.add(t, "place" if spot else "camera" if cam or t else "plain", f.name, cam or "no camera details", cam or "No camera details", size(length), url=f"https://maps.apple.com/?ll={spot[0]:.6f},{spot[1]:.6f}&q={spot[0]:.5f},{spot[1]:.5f}" if spot else "",
                    fields=fields, thumb=thumb, body="\n\n".join(f"{k}:\n{v}" for k, v in notes) or None)
        text = f"{x.get('Software', '')} " + " ".join(k + " " + v[:300] for k, v in notes)
        if re.search(r"(?i)steps: \d+.*sampler|stable diffusion|midjourney|dall-?e|comfyui|\"class_type\"", text):
            ai.append(e)
        elif EDITORS.search(text):
            edited.append(e)
    if not res.events and not res.warnings:
        raise Problem("No pictures in there. I look for JPEG, HEIC, PNG, TIFF, WebP and GIF files.")
    n = Counter(res.kinds[e["k"]]["key"] for e in res.events)
    res.fact("Pictures", f"{len(res.events):,}, {n['place']:,} with a place")
    serials = {v for e in res.events for a, v in e["fields"] if a == "Camera serial number"}
    if serials:
        res.fact("Camera serial numbers", ", ".join(sorted(serials)[:6]))
    if n["place"]:
        res.note("Photos that give away a place", "Whoever has the file can see where it was taken, often within a few metres.", [e for e in res.events if res.kinds[e["k"]]["key"] == "place"])
    if edited:
        res.note("Saved by an editing program", "The picture went through an editor. That can be anything from cropping to a full retouch.", edited)
    if ai:
        res.note("Made by an image generator", "The file holds the settings of an AI image generator.", ai)
    for p in map(Path, paths):
        res.file(p)
    return res
