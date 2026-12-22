use albox_ipc::debuglog::{
    debug_enabled, debug_line, debug_line_for_uid, DEBUG_DIR, DEBUG_LOG_CAP_BYTES,
};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn fresh_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("albox-debuglog-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn precreate(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(format!("{name}.log"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn line(dir: &Path, name: &str, tag: &str) {
    debug_line_for_uid(dir, euid(), euid(), name, tag, |s| s.push_str(" k=v"));
}

#[test]
fn constants() {
    assert_eq!(DEBUG_DIR, "/run/albox-debug");
    assert_eq!(DEBUG_LOG_CAP_BYTES, 1048576);
}

#[test]
fn absent_file_is_silent_and_closure_not_called() {
    let d = fresh_dir();
    let mut called = false;
    debug_line_for_uid(&d, euid(), euid(), "x", "TAG", |_| called = true);
    assert!(!called);
    assert!(!d.join("x.log").exists());
    // Public entry point: nothing is created under the real directory.
    let mut called = false;
    debug_line("albox-debuglog-test-absent", "TAG", |_| called = true);
    assert!(!called);
    assert!(!debug_enabled("albox-debuglog-test-absent"));
}

#[test]
fn writes_formatted_line() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    line(&d, "a", "HELLO");
    let s = fs::read_to_string(&p).unwrap();
    assert!(s.starts_with("HELLO k=v t_ms="), "{s}");
    assert!(s.ends_with('\n'));
}

#[test]
fn t1_disable_enable_between_lines() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    line(&d, "a", "ONE");
    fs::remove_dir_all(&d).unwrap();
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    // Disabled window: nothing written, nothing created.
    line(&d, "a", "GAP");
    assert!(!p.exists());
    precreate(&d, "a");
    line(&d, "a", "TWO");
    let s = fs::read_to_string(&p).unwrap();
    assert!(s.starts_with("TWO "), "{s}");
    assert!(!s.contains("ONE") && !s.contains("GAP"));
}

#[test]
fn t2_cap_then_rearm() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    for _ in 0..40_000 {
        debug_line_for_uid(&d, euid(), euid(), "a", "FILL", |s| {
            s.push_str(" pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        });
    }
    let s = fs::read_to_string(&p).unwrap();
    assert_eq!(
        s.matches("DEBUG_LOG_CAP file=a cap=1048576 t_ms=").count(),
        1
    );
    fs::remove_file(&p).unwrap();
    precreate(&d, "a");
    line(&d, "a", "AGAIN");
    let s = fs::read_to_string(&p).unwrap();
    assert!(s.starts_with("AGAIN k=v t_ms="), "{s}");
    assert!(!s.contains("DEBUG_LOG_CAP"));
    // Counter restarted: lines keep flowing.
    line(&d, "a", "AGAIN2");
    assert!(fs::read_to_string(&p).unwrap().contains("AGAIN2"));
}

#[test]
fn cap_bounds_size_and_single_marker() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    for _ in 0..60_000 {
        debug_line_for_uid(&d, euid(), euid(), "a", "FILL", |s| {
            s.push_str(" pad=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy")
        });
    }
    let s = fs::read_to_string(&p).unwrap();
    let marker = s
        .lines()
        .filter(|l| l.starts_with("DEBUG_LOG_CAP "))
        .count();
    assert_eq!(marker, 1);
    let max_line = s.lines().map(|l| l.len() + 1).max().unwrap() as u64;
    assert!(
        s.len() as u64 <= DEBUG_LOG_CAP_BYTES + max_line,
        "{}",
        s.len()
    );
    assert!(s.len() as u64 > DEBUG_LOG_CAP_BYTES - 200);
}

#[test]
fn cap_counts_from_existing_file_size() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    let cap = DEBUG_LOG_CAP_BYTES as usize;
    let mut prefill = "P".repeat(cap - 101);
    prefill.push('\n');
    fs::write(&p, &prefill).unwrap();
    assert_eq!(fs::metadata(&p).unwrap().len() as usize, cap - 100);
    for _ in 0..50 {
        debug_line_for_uid(&d, euid(), euid(), "a", "FILL", |s| {
            s.push_str(" pad=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy")
        });
    }
    let s = fs::read_to_string(&p).unwrap();
    let marker = s
        .lines()
        .filter(|l| l.starts_with("DEBUG_LOG_CAP "))
        .count();
    assert_eq!(marker, 1);
    let max_line = s.lines().skip(1).map(|l| l.len() + 1).max().unwrap() as u64;
    assert!(
        s.len() as u64 <= DEBUG_LOG_CAP_BYTES + max_line,
        "{}",
        s.len()
    );
}

#[test]
fn t3_threads_write_whole_lines() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    let mut hs = Vec::new();
    for t in 0..2 {
        let d = d.clone();
        hs.push(std::thread::spawn(move || {
            for i in 0..500 {
                debug_line_for_uid(&d, euid(), euid(), "a", "EVT_A1", |s| {
                    s.push_str(&format!(" thread={t} i={i}"))
                });
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let s = fs::read_to_string(&p).unwrap();
    let mut n = 0;
    for l in s.lines() {
        n += 1;
        let (head, ts) = l.rsplit_once(" t_ms=").expect(l);
        assert!(
            !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit()),
            "{l}"
        );
        let mut it = head.split(' ');
        let tag = it.next().unwrap();
        assert!(
            !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
            "{l}"
        );
        for f in it {
            let (k, v) = f.split_once('=').expect(l);
            assert!(!k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(!v.is_empty());
        }
    }
    assert_eq!(n, 1000);
}

#[test]
fn t4_replaced_file_failing_checks_is_silent() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    line(&d, "a", "ONE");
    fs::remove_file(&p).unwrap();
    let p2 = precreate(&d, "a");
    fs::set_permissions(&p2, fs::Permissions::from_mode(0o644)).unwrap();
    line(&d, "a", "TWO");
    assert_eq!(fs::read_to_string(&p2).unwrap(), "");
    // Fixing the mode lets the next event through.
    fs::set_permissions(&p2, fs::Permissions::from_mode(0o600)).unwrap();
    line(&d, "a", "THREE");
    assert!(fs::read_to_string(&p2).unwrap().starts_with("THREE "));
}

#[test]
fn refuses_wrong_owner() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    debug_line_for_uid(&d, euid(), euid() + 1, "a", "TAG", |_| {});
    assert_eq!(fs::read_to_string(&p).unwrap(), "");
}

#[test]
fn refuses_wrong_dir_owner() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    debug_line_for_uid(&d, euid() + 1, euid(), "a", "TAG", |_| {});
    assert_eq!(fs::read_to_string(&p).unwrap(), "");
}

#[test]
fn refuses_wrong_mode() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    line(&d, "a", "TAG");
    assert_eq!(fs::read_to_string(&p).unwrap(), "");
}

#[test]
fn refuses_nlink_two() {
    let d = fresh_dir();
    let p = precreate(&d, "a");
    fs::hard_link(&p, d.join("other")).unwrap();
    line(&d, "a", "TAG");
    assert_eq!(fs::read_to_string(&p).unwrap(), "");
}

#[test]
fn refuses_symlink() {
    let d = fresh_dir();
    let target = d.join("target");
    fs::write(&target, "").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, d.join("a.log")).unwrap();
    line(&d, "a", "TAG");
    assert_eq!(fs::read_to_string(&target).unwrap(), "");
}

#[test]
fn refuses_group_or_other_writable_dir() {
    for mode in [0o770, 0o707] {
        let d = fresh_dir();
        let p = precreate(&d, "a");
        fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
        line(&d, "a", "TAG");
        assert_eq!(fs::read_to_string(&p).unwrap(), "", "mode {mode:o}");
    }
}
