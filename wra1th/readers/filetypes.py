"""What a file really is, judged by its first bytes instead of its name."""
from __future__ import annotations

import math
import os
from collections import Counter
from itertools import islice

import fast

# (offset, bytes, type, group, usual extensions)
MAGIC = [
    (0, b"\xff\xd8\xff", "JPEG picture", "image", "jpg jpeg jpe jfif"), (0, b"\x89PNG\r\n\x1a\n", "PNG picture", "image", "png"),
    (0, b"GIF8", "GIF picture", "image", "gif"), (0, b"II*\0", "TIFF or raw photo", "image", "tif tiff dng nef cr2 arw orf"),
    (0, b"MM\0*", "TIFF or raw photo", "image", "tif tiff dng nef"), (0, b"BM", "Bitmap picture", "image", "bmp dib"),
    (0, b"\0\0\x01\0", "Icon", "image", "ico"), (0, b"8BPS", "Photoshop document", "image", "psd psb"),
    (0, b"%PDF", "PDF document", "doc", "pdf ai"), (0, b"{\\rtf", "RTF document", "doc", "rtf doc"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Old Office document", "doc", "doc xls ppt msi msg db automaticdestinations-ms"),
    (0, b"MZ", "Windows program", "program", "exe dll sys scr ocx cpl com drv efi mui"), (0, b"\x7fELF", "Linux program", "program", "so o elf bin"),
    (0, b"\xcf\xfa\xed\xfe", "Mac program", "program", "dylib o bundle"), (0, b"\xca\xfe\xba\xbe", "Mac program or Java class", "program", "class dylib"),
    (0, b"\xce\xfa\xed\xfe", "Mac program", "program", "dylib o"), (0, b"#!", "Script", "program", "sh py pl rb zsh bash command js"),
    (0, b"L\0\0\0\x01\x14\x02\0", "Windows shortcut", "program", "lnk"), (0, b"PK\x03\x04", "ZIP archive", "archive", "zip jar apk ipa xpi epub kmz whl vsix"),
    (0, b"PK\x05\x06", "Empty ZIP archive", "archive", "zip"), (0, b"Rar!\x1a\x07", "RAR archive", "archive", "rar"), (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive", "7z"),
    (0, b"\x1f\x8b", "Gzip archive", "archive", "gz tgz svgz"), (0, b"BZh", "Bzip2 archive", "archive", "bz2 tbz"), (0, b"\xfd7zXZ\0", "XZ archive", "archive", "xz txz"),
    (0, b"MSCF", "Windows cabinet", "archive", "cab"), (257, b"ustar", "TAR archive", "archive", "tar"), (0, b"SQLite format 3\0", "SQLite database", "db", "db sqlite sqlite3 db3 hve"),
    (0, b"regf", "Windows registry file", "db", "dat hve"), (0, b"ElfFile\0", "Windows event log", "db", "evtx"), (4, b"SCCA", "Prefetch file", "db", "pf"), (0, b"MAM\x04", "Prefetch file", "db", "pf"),
    (0, b"ID3", "MP3 audio", "media", "mp3"), (0, b"\xff\xfb", "MP3 audio", "media", "mp3"), (0, b"fLaC", "FLAC audio", "media", "flac"), (0, b"OggS", "Ogg audio or video", "media", "ogg ogv oga opus"),
    (0, b"\x1aE\xdf\xa3", "Matroska or WebM video", "media", "mkv webm"), (0, b"\xd4\xc3\xb2\xa1", "Network capture", "db", "pcap cap dmp"), (0, b"\x0a\x0d\x0d\x0a", "Network capture", "db", "pcapng"),
    (0, b"EVF\x09\x0d\x0a\xff\0", "Disk image (E01)", "db", "e01"), (0, b"PAGEDU", "Windows memory dump", "db", "dmp"), (0, b"MDMP", "Windows crash dump", "db", "dmp mdmp"),
    (0, b"bplist00", "Mac settings file", "db", "plist"),
]
ISO = {"heic": ("HEIC photo", "image", "heic heif"), "heix": ("HEIC photo", "image", "heic heif"), "mif1": ("HEIF photo", "image", "heic heif avif"), "avif": ("AVIF picture", "image", "avif"),
       "qt  ": ("QuickTime video", "media", "mov qt"), "M4A ": ("AAC audio", "media", "m4a")}
OFFICE = {"word/": ("Word document", "docx docm dotx dotm"), "xl/": ("Excel workbook", "xlsx xlsm xltx xltm xlsb"), "ppt/": ("PowerPoint presentation", "pptx pptm ppsx potx")}


PICTURES = {f".{e}" for *_, group, exts in [*MAGIC, *ISO.values()] if group == "image" for e in exts.split()} | {".webp"}
ORDINARY = {f".{e}" for *_, group, exts in [*MAGIC, *ISO.values()] if group != "image" for e in exts.split()} | {f".{e}" for e in (
    "txt md csv tsv log json jsonl xml html htm css scss js mjs ts tsx jsx c h cpp hpp cs java kt swift go rs php lua luau sql yml yaml toml ini cfg conf config properties env lock map gitignore srt vtt ass "
    "docx docm dotx xlsx xlsm xltx pptx pptm ppsx odt ods odp epub mobi azw3 tex bib one onetoc2 pub vsdx wav mp3 mp4 m4v m4a mov avi mkv webm wmv wma flv mpg mpeg ts aac mid midi webp.part crdownload part tmp "
    "iso img vhd vhdx vmdk ova torrent ttf otf woff woff2 eot fon blend blend1 fbx obj mtl stl gltf glb dae 3ds max rbxl rbxlx rbxm rbxmx unity prefab asset meta uasset umap pak vpk bsp sav save mcworld mcpack schem nbt "
    "aep prproj veg flp als logicx cpr sesx aup aup3 band xd fig sketch indd idml ai eps url lnk rdp reg inf cat pdb lib o a obj exp ilk class pyc pyo whl egg gem nupkg deb rpm dmg pkg apk aab ipa msix appx wlock wra1th").split()}


def pictures(files, trust=False, named=False):
    """The pictures among these files, in the same order, judged by their first bytes.

    named: believe the ending of a picture. trust: believe every ending people know, and only open the others. Opening every file of a PC takes minutes, because the antivirus looks at each one first."""
    files = iter(files)
    while True:
        some = list(islice(files, 2000))
        if not some:
            return
        ends = [os.path.splitext(str(f))[1].lower() for f in some]
        ask = [f for f, end in zip(some, ends) if not ((trust or named) and end in PICTURES or trust and end in ORDINARY)]
        good = {f for f, yes in zip(ask, fast.are_pictures(ask) or map(looks, ask)) if yes}
        asked = set(ask)
        yield from (f for f, end in zip(some, ends) if (f in good if f in asked else end in PICTURES))


def looks(path):
    try:
        with open(path, "rb") as f:
            return identify(f.read(300))[1] == "image"
    except OSError:
        return False


def identify(head, names=None):
    """(type, group, usual extensions). `names` are the entries of a ZIP, to tell Word files from plain archives."""
    if head[4:8] == b"ftyp":
        return ISO.get(head[8:12].decode("latin-1"), ("MP4 video", "media", "mp4 m4v mov 3gp m4a m4b"))
    if head[:4] == b"RIFF":
        return {b"WAVE": ("WAV audio", "media", "wav"), b"AVI ": ("AVI video", "media", "avi"), b"WEBP": ("WebP picture", "image", "webp")}.get(head[8:12], ("RIFF file", "media", ""))
    for off, sig, name, group, exts in MAGIC:
        if head[off:off + len(sig)] == sig:
            if name == "ZIP archive" and names:
                for start, (doc, e) in OFFICE.items():
                    if any(n.startswith(start) for n in names):
                        return doc, "doc", e
                if "mimetype" in names and any(n.startswith("META-INF/manifest.xml") for n in names):
                    return "OpenDocument file", "doc", "odt ods odp"
                if "AndroidManifest.xml" in names:
                    return "Android app", "program", "apk"
            if sig == b"MZ" and len(head) < 64 or sig == b"BM" and len(head) < 26:
                continue
            return name, group, exts
    if not head:
        return "Empty file", "other", ""
    sample = head[:4096]
    if b"\0" not in sample:
        try:
            text = sample.decode("utf-8")
        except UnicodeDecodeError as e:
            text = sample[:e.start].decode("utf-8") if e.start > len(sample) - 4 else None
        if text is not None:
            low = text.lstrip("﻿ \r\n\t").lower()
            if low.startswith(("<!doctype html", "<html")):
                return "Web page", "text", "html htm"
            if low.startswith("<?xml") or low.startswith("<svg"):
                return "XML text", "text", "xml svg plist html xhtml rels config"
            return "Plain text", "text", ""
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "Plain text (Windows)", "text", ""
    return "Unknown", "other", ""


def entropy(data):
    """0 (all the same) to 8 (pure noise, so compressed or encrypted)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())
