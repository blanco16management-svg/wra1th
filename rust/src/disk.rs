//! What fills the disk. Several folders at the same time, and every folder's total is kept, so going deeper is instant.
use crate::json;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, DirEntry, Metadata};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, RwLock};

const MOST: usize = 100; // how many of the biggest files are kept

struct Folder {
    above: Option<Arc<Folder>>,
    size: AtomicU64,
    files: AtomicU64,
}

struct Todo {
    open: Vec<(PathBuf, Arc<Folder>)>,
    busy: usize,
}

pub struct Count {
    root: PathBuf,
    shared: String,
    pub halt: AtomicBool,
    pub denied: AtomicU64,
    folders: RwLock<HashMap<PathBuf, Arc<Folder>>>,
    biggest: Mutex<BinaryHeap<Reverse<(u64, PathBuf)>>>,
    least: AtomicU64, // the smallest of the biggest files, once there are enough
    names: Mutex<HashSet<(u64, u64)>>,
    twins: Mutex<Vec<PathBuf>>,
}

/// (space on the disk, how many names it has, which file it really is)
#[cfg(unix)]
fn facts(m: &Metadata, _: &Path, _: bool) -> Option<(u64, u64, (u64, u64))> {
    use std::os::unix::fs::MetadataExt;
    Some((m.blocks() * 512, m.nlink(), (m.dev(), m.ino())))
}
#[cfg(windows)]
fn facts(m: &Metadata, path: &Path, shared: bool) -> Option<(u64, u64, (u64, u64))> {
    use std::os::windows::fs::MetadataExt;
    let here = m.file_attributes() & 0x441000 == 0; // and not only in OneDrive
    if shared && m.file_size() > 65536 {
        // A much slower question, so it's only asked where Windows gives files several names. It also has the real size: a folder can hold an old one for the other names.
        let (size, links, id) = names::of(path)?;
        return Some((if here { size } else { 0 }, links, id));
    }
    Some((if here { m.file_size() } else { 0 }, 1, (0, 0)))
}

#[cfg(windows)]
mod names {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attributes: u32,
        times: [u32; 6],
        volume: u32,
        size: [u32; 2],
        links: u32,
        index: [u32; 2],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const c_void, how: u32, flags: u32, template: *mut c_void) -> *mut c_void;
        fn GetFileInformationByHandle(h: *mut c_void, info: *mut Info) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    /// (size, how many names, which file). Opened without asking to read it, so nothing gets in the way and nothing changes.
    pub fn of(path: &Path) -> Option<(u64, u64, (u64, u64))> {
        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.len() > 240 && name.get(1) == Some(&(b':' as u16)) {
            name.splice(0..0, r"\\?\".encode_utf16());
        }
        name.push(0);
        unsafe {
            let h = CreateFileW(name.as_ptr(), 0, 7, std::ptr::null(), 3, 0x0200_0000 | 0x0020_0000, std::ptr::null_mut());
            if h as isize == -1 {
                return None;
            }
            let mut i = Info::default();
            let good = GetFileInformationByHandle(h, &mut i) != 0;
            CloseHandle(h);
            good.then_some(((i.size[0] as u64) << 32 | i.size[1] as u64, i.links as u64, (i.volume as u64, (i.index[0] as u64) << 32 | i.index[1] as u64)))
        }
    }
}

/// Whether a folder belongs to this count: not on another drive, and not only in the cloud.
#[cfg(target_os = "macos")]
fn enter(m: &Metadata, path: &Path, drive: u64) -> bool {
    use std::os::macos::fs::MetadataExt as _;
    use std::os::unix::fs::MetadataExt as _;
    m.dev() == drive && m.st_flags() & 0x4000_0000 == 0 && path != Path::new("/System/Volumes") // the same files a second time
}
#[cfg(all(unix, not(target_os = "macos")))]
fn enter(m: &Metadata, _: &Path, drive: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    m.dev() == drive
}
#[cfg(windows)]
fn enter(m: &Metadata, _: &Path, _: u64) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x40000 == 0
}

#[cfg(unix)]
fn drive(root: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(root).map_or(0, |m| m.dev())
}
#[cfg(windows)]
fn drive(_: &Path) -> u64 {
    0
}

impl Count {
    pub fn new(root: PathBuf, shared: PathBuf) -> Self {
        let top = Arc::new(Folder { above: None, size: AtomicU64::new(0), files: AtomicU64::new(0) });
        Count {
            folders: RwLock::new(HashMap::from([(root.clone(), top)])),
            root,
            shared: shared.to_string_lossy().to_lowercase(),
            halt: AtomicBool::new(false),
            denied: AtomicU64::new(0),
            biggest: Mutex::new(BinaryHeap::new()),
            least: AtomicU64::new(0),
            names: Mutex::new(HashSet::new()),
            twins: Mutex::new(Vec::new()),
        }
    }

    pub fn get(&self, folder: &Path) -> Option<(u64, u64)> {
        self.folders.read().unwrap().get(folder).map(|f| (f.size.load(Relaxed), f.files.load(Relaxed)))
    }

    pub fn run(&self) {
        let top = self.folders.read().unwrap()[&self.root].clone();
        let (todo, turn, drive) = (Mutex::new(Todo { open: vec![(self.root.clone(), top)], busy: 0 }), Condvar::new(), drive(&self.root));
        std::thread::scope(|s| {
            for _ in 0..crate::crew() {
                s.spawn(|| loop {
                    let (at, folder) = {
                        let mut t = todo.lock().unwrap();
                        loop {
                            if self.halt.load(Relaxed) || t.open.is_empty() && t.busy == 0 {
                                turn.notify_all();
                                return;
                            }
                            if let Some(x) = t.open.pop() {
                                t.busy += 1;
                                break x;
                            }
                            t = turn.wait(t).unwrap();
                        }
                    };
                    let inside = self.look(&at, &folder, drive);
                    if !inside.is_empty() {
                        self.folders.write().unwrap().extend(inside.iter().cloned());
                    }
                    let mut t = todo.lock().unwrap();
                    t.open.extend(inside);
                    t.busy -= 1;
                    turn.notify_all();
                });
            }
        });
    }

    /// Counts the files in one folder, and gives back the folders in it.
    fn look(&self, at: &Path, folder: &Arc<Folder>, drive: u64) -> Vec<(PathBuf, Arc<Folder>)> {
        let (mut inside, mut size, mut n, mut denied) = (Vec::new(), 0, 0, 0);
        let shared = cfg!(windows) && at.to_string_lossy().to_lowercase().starts_with(&self.shared);
        match fs::read_dir(at) {
            Ok(entries) => {
                for e in entries {
                    if self.halt.load(Relaxed) {
                        break;
                    }
                    match e.and_then(|e| self.one(&e, shared, drive)) {
                        Ok(One::Folder(path)) => inside.push((path, Arc::new(Folder { above: Some(folder.clone()), size: AtomicU64::new(0), files: AtomicU64::new(0) }))),
                        Ok(One::File(took)) => {
                            size += took;
                            n += 1;
                        }
                        Ok(One::Nothing) => {}
                        Err(_) => denied += 1,
                    }
                }
            }
            Err(_) => denied += 1,
        }
        self.denied.fetch_add(denied, Relaxed);
        let mut up = Some(folder);
        while let Some(f) = up {
            f.size.fetch_add(size, Relaxed);
            f.files.fetch_add(n, Relaxed);
            up = f.above.as_ref();
        }
        inside
    }

    fn one(&self, e: &DirEntry, shared: bool, drive: u64) -> std::io::Result<One> {
        let m = e.metadata()?; // of the thing itself, links aren't followed
        if m.file_type().is_symlink() {
            return Ok(One::Nothing);
        }
        let path = e.path();
        if m.is_dir() {
            return Ok(if enter(&m, &path, drive) { One::Folder(path) } else { One::Nothing });
        }
        let Some((took, links, id)) = facts(&m, &path, shared) else { return Err(std::io::ErrorKind::PermissionDenied.into()) };
        if links > 1 && !self.names.lock().unwrap().insert(id) {
            self.twins.lock().unwrap().push(path); // counted under its other name
            return Ok(One::File(0));
        }
        if took > self.least.load(Relaxed) || self.least.load(Relaxed) == 0 {
            let mut b = self.biggest.lock().unwrap();
            b.push(Reverse((took, path)));
            if b.len() > MOST {
                b.pop();
                self.least.store(b.peek().map_or(0, |x| x.0 .0), Relaxed);
            }
        }
        Ok(One::File(took))
    }

    pub fn list(&self, whole: bool) -> Vec<u8> {
        let mut out = b"{\"top\":[".to_vec();
        let comma = |out: &mut Vec<u8>| {
            if out.last() != Some(&b'[') {
                out.push(b',')
            }
        };
        for Reverse((size, path)) in self.biggest.lock().unwrap().iter() {
            comma(&mut out);
            out.extend_from_slice(format!("[{size},").as_bytes());
            json::text(&mut out, path.as_os_str().as_encoded_bytes());
            out.push(b']');
        }
        out.extend_from_slice(b"],\"twins\":[");
        if whole {
            for path in self.twins.lock().unwrap().iter() {
                comma(&mut out);
                json::text(&mut out, path.as_os_str().as_encoded_bytes());
            }
        }
        out.extend_from_slice(b"]}");
        out
    }
}

enum One {
    Folder(PathBuf),
    File(u64),
    Nothing,
}
