//! The part of a picture that holds its details. Photos are many megabytes, and the details sit in the first few kilobytes.
//! What the details mean is worked out in exif.py: this only fetches them, many pictures at the same time.
use crate::{all, Progress};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MOST: u64 = 300 << 20;

/// The same signatures as the pictures in filetypes.py.
pub fn is_picture(d: &[u8]) -> bool {
    if d.get(4..8) == Some(b"ftyp") {
        return matches!(d.get(8..12), Some(b"heic" | b"heix" | b"mif1" | b"avif"));
    }
    if d.starts_with(b"RIFF") {
        return d.get(8..12) == Some(b"WEBP");
    }
    const MARKS: [&[u8]; 7] = [b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF8", b"II*\0", b"MM\0*", b"\0\0\x01\0", b"8BPS"];
    MARKS.iter().any(|m| d.starts_with(m)) || d.starts_with(b"BM") && d.len() >= 26
}

fn head(f: &mut impl Read, n: usize) -> std::io::Result<Vec<u8>> {
    let mut d = Vec::with_capacity(n);
    f.take(n as u64).read_to_end(&mut d)?;
    Ok(d)
}

pub fn are_pictures(paths: &[PathBuf], p: &Progress) -> Option<Vec<u8>> {
    let got = all(paths.len(), p, |i| File::open(&paths[i]).and_then(|mut f| head(&mut f, 300)).is_ok_and(|d| is_picture(&d)));
    got.into_iter().map(|x| x.map(u8::from)).collect()
}

enum Front {
    No(u64),           // it isn't a picture. Its size
    Yes(u64, Vec<u8>), // its size, and enough of it for find() and png_text() in exif.py
    Ask,            // Python has to do this one: a raw photo, or something went wrong and it knows the words for that
}

/// For every picture: what it is (1 byte), its size (8), the length of what follows (4), and that.
pub fn fronts(paths: &[PathBuf], p: &Progress) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for x in all(paths.len(), p, |i| front(&paths[i]).unwrap_or(Front::Ask)) {
        let (kind, size, d) = match x? {
            Front::No(size) => (0u8, size, Vec::new()),
            Front::Yes(size, d) => (1, size, d),
            Front::Ask => (2, 0, Vec::new()),
        };
        out.push(kind);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(d.len() as u32).to_le_bytes());
        out.extend_from_slice(&d);
    }
    Some(out)
}

fn front(path: &Path) -> std::io::Result<Front> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut f = BufReader::with_capacity(16 << 10, f);
    let d = head(&mut f, 300)?;
    if !is_picture(&d) {
        return Ok(if size > MOST { Front::Ask } else { Front::No(size) });
    }
    if size > MOST || d.starts_with(b"II") || d.starts_with(b"MM") {
        return Ok(Front::Ask);
    }
    let part = if d.starts_with(b"\xff\xd8") {
        jpeg(&mut f, size)?
    } else if d.starts_with(b"\x89PNG") {
        png(&mut f, size)?
    } else {
        block(&mut f)?
    };
    Ok(Front::Yes(size, part))
}

/// Jumps from part to part until the details or the picture itself.
fn jpeg(f: &mut (impl Read + Seek), size: u64) -> std::io::Result<Vec<u8>> {
    let (mut out, mut p) = (b"\xff\xd8".to_vec(), 2u64);
    while p + 4 <= size {
        f.seek(SeekFrom::Start(p))?;
        let top = head(f, 10)?;
        if top.len() < 4 || top[0] != 0xFF || top[1] == 0xDA {
            break;
        }
        let n = u16::from_be_bytes([top[2], top[3]]) as u64;
        if top[1] == 0xE1 && top.get(4..10) == Some(b"Exif\0\0") {
            out.extend_from_slice(&top);
            out.extend(head(f, (n as usize + 2).saturating_sub(10))?);
            break;
        }
        p += 2 + n;
    }
    Ok(out)
}

/// A PNG without the picture itself.
fn png(f: &mut (impl Read + Seek), size: u64) -> std::io::Result<Vec<u8>> {
    let (mut out, mut p) = (b"\x89PNG\r\n\x1a\n".to_vec(), 8u64);
    while p + 8 <= size {
        f.seek(SeekFrom::Start(p))?;
        let top = head(f, 8)?;
        if top.len() < 8 {
            break;
        }
        let n = u32::from_be_bytes([top[0], top[1], top[2], top[3]]) as u64;
        if matches!(&top[4..], b"eXIf" | b"tEXt" | b"iTXt") {
            out.extend_from_slice(&top);
            out.extend(head(f, n.min(size) as usize + 4)?);
        }
        p += 12 + n;
    }
    Ok(out)
}

/// HEIC, WebP and others: look for the block itself.
fn block(f: &mut (impl Read + Seek)) -> std::io::Result<Vec<u8>> {
    const MARK: &[u8] = b"Exif\0\0";
    f.seek(SeekFrom::Start(0))?;
    let (mut d, mut from) = (Vec::new(), 0);
    loop {
        let more = head(f, 1 << 18)?;
        let last = more.is_empty();
        d.extend(more);
        while let Some(at) = d[from..].windows(MARK.len()).position(|w| w == MARK).map(|x| x + from) {
            if d.len() < at + 8 && !last {
                break;
            }
            if matches!(d.get(at + 6..at + 8), Some(b"II" | b"MM")) {
                let room = (at + 6 + (1 << 20)).saturating_sub(d.len());
                d.extend(head(f, room)?);
                let end = d.len().min(at + 6 + (1 << 20));
                return Ok([b"........", &d[at..end]].concat());
            }
            from = at + 6;
        }
        if last {
            return Ok(Vec::new());
        }
        from = from.max(d.len().saturating_sub(MARK.len() + 2));
    }
}
