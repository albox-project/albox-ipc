//! Live-toggled, size-capped, owner-checked debug sink.
//!
//! A debug line is written only when `<DEBUG_DIR>/<name>.log` already exists
//! (the file is never created here), is a regular file owned by the current
//! effective uid with mode 0600 and a single link, and the directory is owned
//! by root and not group/other writable. Every failure is silent and retried
//! at the next event. Each event costs one `lstat` of the log path; the cached
//! fd is reused only while the path still names the inode the fd was opened on.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Directory holding the opt-in debug logs.
pub const DEBUG_DIR: &str = "/run/albox-debug";
/// Per-file size cap in bytes.
pub const DEBUG_LOG_CAP_BYTES: u64 = 1_048_576;

struct Sink {
    file: File,
    dev: u64,
    ino: u64,
    bytes: u64,
    capped: bool,
}

type Sinks = Mutex<HashMap<PathBuf, Sink>>;

fn sinks() -> &'static Sinks {
    static SINKS: OnceLock<Sinks> = OnceLock::new();
    SINKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn path_stat(path: &Path) -> Option<libc::stat> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: c is a valid NUL-terminated path and st is a valid out pointer.
    let rc = unsafe { libc::lstat(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: lstat succeeded and filled the struct.
    Some(unsafe { st.assume_init() })
}

fn fd_stat(file: &File) -> Option<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: the fd is open for the lifetime of `file`; st is a valid out pointer.
    let rc = unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: fstat succeeded and filled the struct.
    Some(unsafe { st.assume_init() })
}

fn is_reg(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn dir_ok(dir: &Path, dir_uid: u32) -> bool {
    match path_stat(dir) {
        Some(st) => {
            (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && st.st_uid == dir_uid
                && (st.st_mode & 0o022) == 0
        }
        None => false,
    }
}

#[allow(clippy::unnecessary_cast)]
fn open_sink(path: &Path, dir: &Path, dir_uid: u32, file_uid: u32) -> Option<Sink> {
    let file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let st = fd_stat(&file)?;
    if !is_reg(&st)
        || st.st_uid != file_uid
        || (st.st_mode & 0o777) != 0o600
        || st.st_nlink != 1
        || !dir_ok(dir, dir_uid)
    {
        return None;
    }
    Some(Sink {
        file,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        bytes: st.st_size.max(0) as u64,
        capped: false,
    })
}

/// True when the debug log for `name` currently exists as a regular file.
pub fn debug_enabled(name: &str) -> bool {
    let path = Path::new(DEBUG_DIR).join(format!("{name}.log"));
    path_stat(&path).is_some_and(|st| is_reg(&st))
}

/// Append `<tag><fields> t_ms=<n>` to the debug log for `name`, if enabled.
/// `build` appends the ` key=value` fields and runs only when a line is
/// actually written.
pub fn debug_line(name: &str, tag: &str, build: impl FnOnce(&mut String)) {
    debug_line_for_uid(Path::new(DEBUG_DIR), 0, geteuid(), name, tag, build);
}

/// Implementation behind [`debug_line`] with the directory, the expected
/// directory owner and the expected file owner injectable for tests.
#[doc(hidden)]
pub fn debug_line_for_uid(
    dir: &Path,
    dir_uid: u32,
    file_uid: u32,
    name: &str,
    tag: &str,
    build: impl FnOnce(&mut String),
) {
    let path = dir.join(format!("{name}.log"));
    let mut map = match sinks().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    // Exactly one lstat per event.
    let cur = match path_stat(&path) {
        Some(st) if is_reg(&st) => st,
        _ => {
            map.remove(&path);
            return;
        }
    };
    let same = map
        .get(&path)
        .is_some_and(|s| s.dev == cur.st_dev as u64 && s.ino == cur.st_ino as u64);
    if !same {
        map.remove(&path);
        match open_sink(&path, dir, dir_uid, file_uid) {
            Some(s) => {
                map.insert(path.clone(), s);
            }
            None => return,
        }
    }
    let Some(sink) = map.get_mut(&path) else {
        return;
    };
    if sink.capped {
        return;
    }
    let mut line = String::from(tag);
    build(&mut line);
    line.push_str(&format!(" t_ms={}\n", now_ms()));
    if sink.bytes + line.len() as u64 > DEBUG_LOG_CAP_BYTES {
        sink.capped = true;
        line = format!(
            "DEBUG_LOG_CAP file={name} cap={DEBUG_LOG_CAP_BYTES} t_ms={}\n",
            now_ms()
        );
    }
    // One write() per line; a failure is silent and retried at the next event.
    if let Ok(n) = (&sink.file).write(line.as_bytes()) {
        sink.bytes += n as u64;
    }
}
