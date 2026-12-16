//! Every file under a folder, several folders at the same time, in the same order as walk() in common.py.
use crate::Progress;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::ffi::OsString;
use std::fs::{self, DirEntry, FileType};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Condvar, Mutex};

/// OneDrive files that aren't on the PC: reading one would download it. Windows gave this along with the name, so it asks nothing.
#[cfg(windows)]
fn away(e: &DirEntry) -> bool {
    use std::os::windows::fs::MetadataExt;
    e.metadata().is_ok_and(|m| m.file_attributes() & 0x441000 != 0)
}
#[cfg(unix)]
fn away(_: &DirEntry) -> bool {
    false
}

/// A link to a folder is a folder too, but one that isn't followed.
#[cfg(windows)]
fn is_folder(e: &DirEntry, kind: FileType) -> bool {
    use std::os::windows::fs::MetadataExt;
    kind.is_dir() || e.metadata().is_ok_and(|m| m.file_attributes() & 0x10 != 0)
}
#[cfg(unix)]
fn is_folder(e: &DirEntry, kind: FileType) -> bool {
    kind.is_dir() || kind.is_symlink() && fs::metadata(e.path()).is_ok_and(|m| m.is_dir())
}

#[derive(Default)]
struct Folder {
    seen: bool,
    files: Vec<(OsString, bool)>,
    inside: Vec<(OsString, usize)>,
}

/// Which one comes first: the first folder in the first folder before the second one. Then where it is, and its number.
type Next = Reverse<(Vec<u32>, PathBuf, usize)>;

struct Todo {
    open: BinaryHeap<Next>,
    busy: usize,
    files: usize,
    folders: Vec<Folder>,
}

pub fn walk(root: &Path, skip: &str, limit: usize, depth: usize, p: &Progress) -> Option<Vec<u8>> {
    let skip: Vec<&str> = skip.split('/').collect();
    let mut todo = Todo { open: BinaryHeap::from([Reverse((vec![], root.to_path_buf(), 0))]), busy: 0, files: 0, folders: vec![Folder::default()] };
    let mut enough = limit;
    loop {
        todo = round(todo, &skip, enough, depth, p);
        if p.stopped() {
            return None;
        }
        if let Some(out) = write(root, &todo.folders, limit) {
            return Some(out);
        }
        enough = todo.files + limit / 4 + 1; // some of those files come after the ones that are wanted, so go on a bit
    }
}

/// Looks in folders, the first ones first, until there are enough files or no more folders.
fn round(todo: Todo, skip: &[&str], enough: usize, depth: usize, p: &Progress) -> Todo {
    let (todo, turn) = (Mutex::new(todo), Condvar::new());
    std::thread::scope(|s| {
        for _ in 0..crate::crew() {
            s.spawn(|| loop {
                let (key, at, number) = {
                    let mut t = todo.lock().unwrap();
                    loop {
                        if p.stopped() || t.files > enough || t.open.is_empty() && t.busy == 0 {
                            turn.notify_all();
                            return;
                        }
                        if let Some(Reverse(x)) = t.open.pop() {
                            t.busy += 1;
                            break x;
                        }
                        t = turn.wait(t).unwrap();
                    }
                };
                let (mut files, mut inside) = (Vec::new(), Vec::new());
                for e in fs::read_dir(&at).into_iter().flatten().flatten() {
                    let Ok(kind) = e.file_type() else { continue };
                    if !is_folder(&e, kind) {
                        files.push((e.file_name(), away(&e)));
                    } else if key.len() < depth && !kind.is_symlink() {
                        let name = e.file_name();
                        if !name.to_str().is_some_and(|n| skip.contains(&n) || n.ends_with(".app")) {
                            inside.push(name);
                        }
                    }
                }
                files.sort_unstable();
                inside.sort_unstable();
                p.done.fetch_add(files.len() as u64, Relaxed);
                let mut t = todo.lock().unwrap();
                let first = t.folders.len();
                for (i, name) in inside.iter().enumerate() {
                    t.folders.push(Folder::default());
                    t.open.push(Reverse(([&key[..], &[i as u32]].concat(), at.join(name), first + i)));
                }
                t.files += files.len();
                t.folders[number] = Folder { seen: true, files, inside: inside.into_iter().enumerate().map(|(i, n)| (n, first + i)).collect() };
                t.busy -= 1;
                turn.notify_all();
            });
        }
    });
    todo.into_inner().unwrap()
}

/// The paths with a zero after each, or nothing when there's a folder in between that nobody looked in yet.
fn write(root: &Path, folders: &[Folder], limit: usize) -> Option<Vec<u8>> {
    let (mut out, mut n, mut open) = (Vec::new(), 0, vec![(root.to_path_buf(), 0)]);
    while let Some((at, number)) = open.pop() {
        let f = &folders[number];
        if !f.seen {
            return None;
        }
        for (name, away) in &f.files {
            n += 1;
            if n > limit {
                return Some(out);
            }
            if !away {
                out.extend_from_slice(at.join(name).as_os_str().as_encoded_bytes());
                out.push(0);
            }
        }
        open.extend(f.inside.iter().rev().map(|(name, i)| (at.join(name), *i)));
    }
    Some(out)
}
