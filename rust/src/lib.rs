//! The heavy work of a scan, called from Python (wra1th/fast.py). Only reads, never writes a file, and never goes online.
//!
//! Every function gives back a block of bytes that Python copies and then returns with w_free, or nothing when it
//! couldn't do it. Python has the same work in its own words and does it itself then, so nothing is ever lost.
use std::ffi::OsString;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

pub mod disk;
pub mod evtx;
pub mod json;
pub mod photos;
pub mod prefetch;
pub mod rows;
pub mod walk;

pub const VERSION: u32 = 1; // the same number as in fast.py, so a left-over file of another version is never used

/// Shared with Python: how far it is, and whether it should stop.
#[repr(C)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub halt: AtomicU32,
}

impl Progress {
    pub fn new() -> Self {
        Progress { done: AtomicU64::new(0), total: AtomicU64::new(0), halt: AtomicU32::new(0) }
    }
    pub fn stopped(&self) -> bool {
        self.halt.load(Relaxed) != 0
    }
}

impl Default for Progress {
    fn default() -> Self {
        Self::new()
    }
}

/// How many things to do at the same time. More than there are processors, because most of it is waiting for the disk.
pub fn crew() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(4, 16)
}

/// Does fn for every number below n on several threads, with the answers in order.
pub fn all<T: Send>(n: usize, p: &Progress, f: impl Fn(usize) -> T + Sync) -> Vec<Option<T>> {
    let next = AtomicU64::new(0);
    let mut out: Vec<Option<T>> = (0..n).map(|_| None).collect();
    std::thread::scope(|s| {
        let crew: Vec<_> = (0..crew().min(n))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Relaxed) as usize;
                        if i >= n || p.stopped() {
                            return mine;
                        }
                        mine.push((i, f(i)));
                        p.done.fetch_add(1, Relaxed);
                    }
                })
            })
            .collect();
        for c in crew {
            match c.join() {
                Ok(mine) => mine.into_iter().for_each(|(i, x)| out[i] = Some(x)),
                Err(e) => std::panic::resume_unwind(e),
            }
        }
    });
    out
}

unsafe fn bytes<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if p.is_null() || n == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(p, n)
    }
}

/// Paths come in the way the system itself writes them: UTF-16 on Windows, bytes elsewhere.
#[cfg(windows)]
fn path(d: &[u8]) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = d.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    PathBuf::from(OsString::from_wide(&wide))
}
#[cfg(unix)]
fn path(d: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(OsString::from_vec(d.to_vec()))
}

/// Several paths, with a zero between them.
#[cfg(windows)]
fn paths(d: &[u8]) -> Vec<PathBuf> {
    let wide: Vec<[u8; 2]> = d.chunks_exact(2).map(|b| [b[0], b[1]]).collect();
    wide.split(|c| *c == [0, 0]).filter(|x| !x.is_empty()).map(|x| path(&x.concat())).collect()
}
#[cfg(unix)]
fn paths(d: &[u8]) -> Vec<PathBuf> {
    d.split(|c| *c == 0).filter(|x| !x.is_empty()).map(path).collect()
}

fn give(size: *mut usize, work: impl FnOnce() -> Option<Vec<u8>>) -> *mut u8 {
    let got = catch_unwind(AssertUnwindSafe(work)).ok().flatten();
    unsafe {
        match got {
            Some(v) => {
                let b = v.into_boxed_slice();
                *size = b.len();
                Box::into_raw(b) as *mut u8
            }
            None => {
                *size = 0;
                std::ptr::null_mut()
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn w_version() -> u32 {
    VERSION
}

/// # Safety
/// p and n must come from one of the functions here, and only once.
#[no_mangle]
pub unsafe extern "C" fn w_free(p: *mut u8, n: usize) {
    if !p.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, n)));
    }
}

/// # Safety
/// The pointers must be readable for the lengths next to them.
#[no_mangle]
pub unsafe extern "C" fn w_walk(root: *const u8, n: usize, skip: *const u8, skip_n: usize, limit: u64, depth: u32, p: *const Progress, size: *mut usize) -> *mut u8 {
    give(size, || walk::walk(&path(bytes(root, n)), std::str::from_utf8(bytes(skip, skip_n)).ok()?, limit as usize, depth as usize, &*p))
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_are_pictures(list: *const u8, n: usize, p: *const Progress, size: *mut usize) -> *mut u8 {
    give(size, || photos::are_pictures(&paths(bytes(list, n)), &*p))
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_pictures(list: *const u8, n: usize, p: *const Progress, size: *mut usize) -> *mut u8 {
    give(size, || photos::fronts(&paths(bytes(list, n)), &*p))
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_unpack(d: *const u8, n: usize, most: usize, size: *mut usize) -> *mut u8 {
    give(size, || prefetch::unpack(bytes(d, n), most))
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_events(d: *const u8, n: usize, want: *const u8, want_n: usize, since: i64, size: *mut usize) -> *mut u8 {
    give(size, || evtx::events(bytes(d, n), std::str::from_utf8(bytes(want, want_n)).ok()?, since))
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_rows(d: *const u8, n: usize, wal: *const u8, wal_n: usize, tables: *const u8, tables_n: usize, most: u64, p: *const Progress, size: *mut usize) -> *mut u8 {
    give(size, || rows::dig(bytes(d, n), bytes(wal, wal_n), std::str::from_utf8(bytes(tables, tables_n)).ok()?, most as usize, &*p))
}

/// Starts counting what's in a folder. The answer is used with the functions below and given back with w_disk_end.
///
/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_disk(root: *const u8, n: usize, shared: *const u8, shared_n: usize) -> *mut disk::Count {
    let (root, shared) = (path(bytes(root, n)), path(bytes(shared, shared_n)));
    catch_unwind(|| Box::into_raw(Box::new(disk::Count::new(root, shared)))).unwrap_or(std::ptr::null_mut())
}

/// Does the work and comes back when it's done or stopped. 1 when all went well.
///
/// # Safety
/// c must come from w_disk and still be there.
#[no_mangle]
pub unsafe extern "C" fn w_disk_run(c: *const disk::Count) -> u32 {
    catch_unwind(AssertUnwindSafe(|| (*c).run())).is_ok() as u32
}

/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_disk_stop(c: *const disk::Count) {
    (*c).halt.store(true, Relaxed);
}

/// How much is in one folder so far: 1 when it's known. out: size, files, and places that couldn't be read in the whole walk.
///
/// # Safety
/// As above, and out has room for three numbers.
#[no_mangle]
pub unsafe extern "C" fn w_disk_get(c: *const disk::Count, folder: *const u8, n: usize, out: *mut u64) -> u32 {
    let folder = path(bytes(folder, n));
    let got = catch_unwind(AssertUnwindSafe(|| (*c).get(&folder))).ok().flatten();
    *out.add(2) = (*c).denied.load(Relaxed);
    match got {
        Some((size, files)) => {
            *out = size;
            *out.add(1) = files;
            1
        }
        None => 0,
    }
}

/// The biggest files so far, or everything that was counted when it's done.
///
/// # Safety
/// As above.
#[no_mangle]
pub unsafe extern "C" fn w_disk_list(c: *const disk::Count, whole: u32, size: *mut usize) -> *mut u8 {
    give(size, || Some((*c).list(whole != 0)))
}

/// # Safety
/// c must come from w_disk, w_disk_run must be over, and it can't be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn w_disk_end(c: *mut disk::Count) {
    if !c.is_null() {
        drop(Box::from_raw(c));
    }
}
