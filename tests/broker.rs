use albox_ipc::broker::{
    app_answer_matches, verify_daemon, Broker, BrokerConfig, Identity, ProcView, BROKER_ID,
    DISPATCHER_ID,
};
use albox_ipc::{
    send_message, BusClient, ConnectState, Deadline, Error, Kind, Message, ReconnectPolicy,
    ReconnectingBus, MAX_REQUEST_LEN,
};
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};
fn base(tag: &str) -> (PathBuf, PathBuf) {
    let n = format!("{}-{}", std::process::id(), tag);
    (
        std::env::temp_dir().join(format!("albox-{n}.sock")),
        std::env::temp_dir().join(format!("albox-ident-{n}")),
    )
}
fn connect(
    path: impl AsRef<std::path::Path>,
    id: impl Into<String>,
    wait: Duration,
) -> Result<BusClient, Error> {
    BusClient::connect(path, id, wait, unsafe { libc::geteuid() })
}
fn broker(tag: &str) -> (Broker, PathBuf, PathBuf) {
    let (s, d) = base(tag);
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let mut c = BrokerConfig::new(&s, &d);
    c.root_uid = unsafe { libc::getuid() };
    c.trusted_owner = c.root_uid;
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.test", &exe, c.root_uid);
    identity_file(&d, "com.albox.system.caller", &exe, c.root_uid);
    identity_file(&d, "com.albox.system.worker", &exe, c.root_uid);
    identity_file(&d, "com.albox.system.other", &exe, c.root_uid);
    identity_file(&d, DISPATCHER_ID, &exe, c.root_uid);
    (Broker::start(c).unwrap(), s, d)
}
fn identity_file(d: &std::path::Path, id: &str, exe: &std::path::Path, uid: u32) {
    let p = d.join(format!("{id}.toml"));
    fs::write(
        &p,
        format!("id = \"{id}\"\nexe = \"{}\"\nuid = {uid}\n", exe.display()),
    )
    .unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
}
fn hello(s: &UnixStream, id: &str) -> Result<(), Error> {
    let m = Message::new(Kind::Request, 1, "hello", json!({"id":id})).with_to(BROKER_ID);
    send_message(
        s,
        m,
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(2)),
    )
}
#[test]
fn root_identity_and_rebind() {
    let (b, s, d) = broker("hello");
    let a = connect(&s, "root", Duration::from_secs(1)).unwrap();
    assert_eq!(a.id(), "root");
    let err = match connect(&s, "root", Duration::from_millis(500)) {
        Err(e) => e,
        Ok(_) => panic!("duplicate identity bound"),
    };
    assert!(matches!(err,Error::Remote{ref code,..} if code=="id_in_use"));
    drop(a);
    let a = connect(&s, "root", Duration::from_secs(1)).unwrap();
    drop(a);
    b.shutdown();
    let (s2, d2) = base("wrong-root");
    let _ = fs::remove_file(&s2);
    let _ = fs::remove_dir_all(&d2);
    fs::create_dir_all(&d2).unwrap();
    let mut cfg = BrokerConfig::new(&s2, &d2);
    cfg.root_uid = unsafe { libc::getuid() + 1 };
    cfg.trusted_owner = unsafe { libc::getuid() };
    let wrong_root_broker = Broker::start(cfg).unwrap();
    let refused = match connect(&s2, "root", Duration::from_millis(300)) {
        Err(e) => e,
        Ok(_) => panic!("wrong root uid accepted"),
    };
    assert!(matches!(refused, Error::Remote { ref code, .. } if code == "identity_refused"));
    wrong_root_broker.shutdown();
    let _ = fs::remove_dir_all(d2);
    let _ = fs::remove_dir_all(d);
    println!("BROKER_HELLO_ROOT PASS");
    println!("BROKER_REBIND_AFTER_EOF PASS");
}
#[test]
fn identity_file_uid_and_starttime_matrix() {
    let (s, d) = base("identity");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.test", &exe, uid);
    identity_file(&d, "com.albox.system.wronguid", &exe, uid + 1);
    identity_file(
        &d,
        "com.albox.system.wrongexe",
        PathBuf::from("/no/such/exe").as_path(),
        uid,
    );
    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    let b = Broker::start(cfg).unwrap();
    let bound = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    drop(bound);
    let wrong_exe_bound = connect(&s, "com.albox.system.wrongexe", Duration::from_secs(1)).unwrap();
    drop(wrong_exe_bound);
    for bad_id in ["com.albox.system.wronguid", "com.albox.app.nope"] {
        let err = match connect(&s, bad_id, Duration::from_millis(300)) {
            Err(e) => e,
            Ok(_) => panic!("invalid identity accepted: {bad_id}"),
        };
        assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));
    }
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_IDENTITY_FILE PASS");
    println!("BROKER_IDENTITY_UID PASS");
}

struct FakeProc {
    starttime: Option<u64>,
}
impl ProcView for FakeProc {
    fn exe(&self, _: i32) -> Option<PathBuf> {
        panic!("verify_daemon must not read /proc/<pid>/exe");
    }
    fn starttime(&self, _: i32) -> Option<u64> {
        self.starttime
    }
}
#[test]
fn starttime_recheck() {
    let entry = Identity {
        id: "com.albox.system.test".into(),
        exe: PathBuf::from("/x"),
        uid: 1,
    };
    let cred = albox_ipc::PeerCred {
        uid: 1,
        gid: 1,
        pid: 1,
    };
    assert!(verify_daemon(
        &entry,
        cred,
        &FakeProc { starttime: Some(1) }
    ));
    assert!(!verify_daemon(&entry, cred, &FakeProc { starttime: None }));
    assert!(!verify_daemon(
        &entry,
        albox_ipc::PeerCred {
            uid: 2,
            gid: 1,
            pid: 1,
        },
        &FakeProc { starttime: Some(1) },
    ));
    assert!(!verify_daemon(
        &entry,
        albox_ipc::PeerCred {
            uid: 1,
            gid: 1,
            pid: 0,
        },
        &FakeProc { starttime: Some(1) },
    ));
    println!("BROKER_STARTTIME_RECHECK PASS");
}
#[test]
fn hello_retry_and_prehello_deadline() {
    let (s, d) = base("retry");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.test", &exe, unsafe { libc::getuid() });
    let path = s.clone();
    let dir = d.clone();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        let mut c = BrokerConfig::new(path, dir);
        c.root_uid = unsafe { libc::getuid() };
        c.trusted_owner = c.root_uid;
        Broker::start(c).unwrap()
    });
    let a = connect(&s, "root", Duration::from_secs(3)).unwrap();
    drop(a);
    let invalid_start = Instant::now();
    let invalid = connect(&s, "com.albox.system.never", Duration::from_secs(3));
    assert!(matches!(invalid, Err(Error::Remote { ref code, .. }) if code == "identity_refused"));
    assert!(
        (Duration::from_millis(2800)..=Duration::from_secs(4)).contains(&invalid_start.elapsed())
    );
    let b = h.join().unwrap();
    b.shutdown();
    let (b, s, d) = broker("hello-deadline");
    let silent = UnixStream::connect(&s).unwrap();
    let now = Instant::now();
    let mut x = silent;
    x.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    use std::io::Read;
    let mut byte = [0];
    let _ = x.read(&mut byte);
    assert!(now.elapsed() >= Duration::from_millis(1800));
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_HELLO_RETRY PASS");
    println!("BROKER_LIMITS PASS");
}
#[test]
fn routed_error_event_idle_shutdown() {
    let (b, s, d) = broker("route");
    let mut a = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let mut target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let r = target.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(r.from.as_deref(), Some("root"));
        target.reply(&r, json!({"ok":true})).unwrap();
        let event = target.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(event.kind, Kind::Event);
        assert_eq!(event.from.as_deref(), Some("root"));
    });
    let r = a
        .request(
            "com.albox.system.test",
            "ping",
            json!(null),
            Duration::from_secs(7),
        )
        .unwrap();
    assert_eq!(r.payload, json!({"ok":true}));
    assert_eq!(r.from.as_deref(), Some("com.albox.system.test"));
    a.send_event("com.albox.system.test", "notice", json!({"x":1}))
        .unwrap();
    h.join().unwrap();
    let e = a
        .request("nobody", "missing", json!(null), Duration::from_secs(1))
        .unwrap_err();
    assert!(matches!(e,Error::Remote{ref code,..} if code=="target_unavailable"));
    drop(a);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_ROUTE_STAMP PASS");
}
#[test]
fn no_fd_and_socket_path_cases() {
    let (b, s, d) = broker("fd");
    let raw = UnixStream::connect(&s).unwrap();
    hello(&raw, "root").unwrap();
    let greeting = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert_eq!(greeting.message.kind, Kind::Reply);
    let (read_end, write_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut fdmsg =
        Message::new(Kind::Request, 2, "fdtest", json!({})).with_to("com.albox.system.test");
    fdmsg.fd = true;
    send_message(
        &raw,
        fdmsg,
        MAX_REQUEST_LEN,
        Some(write_end.as_fd()),
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let refusal = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert_eq!(refusal.message.payload["code"], "fd_not_allowed");
    let mut target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let responder = std::thread::spawn(move || {
        let req = target.recv(Duration::from_secs(1)).unwrap();
        target.reply(&req, json!("still-open")).unwrap();
    });
    let routed =
        Message::new(Kind::Request, 3, "after-fd", json!(null)).with_to("com.albox.system.test");
    send_message(
        &raw,
        routed,
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let routed_reply = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert_eq!(routed_reply.message.payload, json!("still-open"));
    responder.join().unwrap();
    let mut stray_reply = Message::new(Kind::Reply, 77, "stray", json!(null));
    stray_reply.fd = true;
    send_message(
        &raw,
        stray_reply,
        albox_ipc::MAX_REPLY_LEN,
        Some(write_end.as_fd()),
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    for _ in 0..30 {
        if b.drop_notes().iter().any(|n| n.contains("non_request_fd")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(b
        .drop_notes()
        .iter()
        .any(|n| n.contains("drop non_request_fd from=root id=77")));
    drop(write_end);
    let mut byte = [0];
    use std::io::Read;
    assert_eq!((&read_end).read(&mut byte).unwrap(), 0);
    let path = base("stale").0;
    let _ = fs::remove_file(&path);
    let l = UnixListener::bind(&path).unwrap();
    drop(l);
    albox_ipc::broker::prepare_socket_path(&path).unwrap();
    assert!(!path.exists());
    assert!(albox_ipc::broker::prepare_socket_path(&s).is_err());
    let regular = base("regular").0;
    fs::write(&regular, b"file").unwrap();
    assert!(albox_ipc::broker::prepare_socket_path(&regular).is_err());
    let _ = fs::remove_file(regular);
    drop(raw);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_NO_FD PASS");
}
#[test]
fn slow_peer_other_route_survives() {
    let (b, s, d) = broker("slow");
    let mut flood = connect(&s, "com.albox.system.caller", Duration::from_secs(1)).unwrap();
    let mut slow = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let start = Instant::now();
    for _ in 0..100 {
        if flood
            .send_event("com.albox.system.test", "flood", json!("x".repeat(60_000)))
            .is_err()
        {
            break;
        }
    }
    let mut worker = connect(&s, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let mut other = connect(&s, "com.albox.system.other", Duration::from_secs(1)).unwrap();
    let answer = std::thread::spawn(move || {
        let req = other.recv(Duration::from_secs(1)).unwrap();
        other.reply(&req, json!("ok")).unwrap();
    });
    let result = worker
        .request(
            "com.albox.system.other",
            "quick",
            json!(null),
            Duration::from_millis(500),
        )
        .unwrap();
    assert_eq!(result.payload, json!("ok"));
    assert!(start.elapsed() < Duration::from_secs(3));
    answer.join().unwrap();
    let end = Instant::now() + Duration::from_secs(3);
    let mut closed = false;
    while Instant::now() < end {
        match slow.recv(Duration::from_millis(150)) {
            Err(Error::Closed) => {
                closed = true;
                break;
            }
            Err(Error::Timeout) => {}
            Ok(_) => {}
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    assert!(
        closed,
        "non-reading target was not closed within the deadline"
    );
    drop(flood);
    drop(slow);
    drop(worker);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_SLOW_PEER PASS");
}

#[test]
fn identity_files_refuse_bad_mode_stem_symlink() {
    let d = base("files").1;
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let exe = std::env::current_exe().unwrap();
    let good = d.join("com.albox.system.good.toml");
    identity_file(&d, "com.albox.system.good", &exe, unsafe { libc::getuid() });
    let bad = d.join("com.albox.system.mode.toml");
    identity_file(&d, "com.albox.system.mode", &exe, unsafe { libc::getuid() });
    fs::set_permissions(&bad, fs::Permissions::from_mode(0o666)).unwrap();
    fs::write(
        d.join("wrong-stem.toml"),
        format!(
            "id = \"com.albox.system.stem\"\nexe = \"{}\"\nuid = {}\n",
            exe.display(),
            unsafe { libc::getuid() }
        ),
    )
    .unwrap();
    let link = d.join("com.albox.system.link.toml");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let ids = albox_ipc::broker::load_identities(&d, unsafe { libc::getuid() });
    assert!(ids.contains_key("com.albox.system.good"));
    assert!(!ids.contains_key("com.albox.system.mode"));
    assert!(!ids.contains_key("com.albox.system.stem"));
    assert!(!ids.contains_key("com.albox.system.link"));
    let _ = fs::remove_dir_all(d);
    println!("BROKER_IDENTITY_FILE PASS");
}
#[test]
fn pending_limit_and_unbound_cap() {
    let (b, s, d) = broker("pending");
    let caller = UnixStream::connect(&s).unwrap();
    hello(&caller, "root").unwrap();
    let _ = albox_ipc::recv_message(
        &caller,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let mut target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    for id in 1..=65 {
        let m = Message::new(Kind::Request, id, "hold", json!({})).with_to("com.albox.system.test");
        send_message(
            &caller,
            m,
            MAX_REQUEST_LEN,
            None,
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
    }
    let got = albox_ipc::recv_message(
        &caller,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(2)),
    )
    .unwrap();
    assert_eq!(got.message.payload["code"], "too_many_pending");
    assert_eq!(b.pending_len(), 64);
    drop(caller);
    for _ in 0..50 {
        if b.pending_len() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(b.pending_len(), 0);
    let _ = target.recv(Duration::from_millis(30));
    drop(target);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_LIMITS PASS");
}

#[test]
fn prehello_connection_cap() {
    let (s, d) = base("prehello-cap");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = unsafe { libc::getuid() };
    cfg.trusted_owner = cfg.root_uid;
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.test", &exe, cfg.root_uid);
    let b = Broker::start(cfg).unwrap();
    let mut root = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let mut peer = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let mut silent = Vec::new();
    for _ in 0..16 {
        silent.push(UnixStream::connect(&s).unwrap());
    }
    std::thread::sleep(Duration::from_millis(50));
    let mut rejected = UnixStream::connect(&s).unwrap();
    rejected
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    use std::io::Read;
    let mut byte = [0];
    assert_eq!(rejected.read(&mut byte).unwrap(), 0);
    let responder = std::thread::spawn(move || {
        let req = peer.recv(Duration::from_secs(1)).unwrap();
        peer.reply(&req, json!("ok")).unwrap();
    });
    let response = root
        .request(
            "com.albox.system.test",
            "after-flood",
            json!(null),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(response.payload, json!("ok"));
    responder.join().unwrap();
    drop(silent);
    drop(root);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_LIMITS PASS");
}

#[test]
fn hard_connection_cap_and_slowloris_request_limit() {
    let (s, d) = base("hard-cap");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.max_unbound = 64;
    cfg.root_uid = unsafe { libc::getuid() };
    cfg.trusted_owner = cfg.root_uid;
    let b = Broker::start(cfg).unwrap();
    let mut open = Vec::new();
    for _ in 0..64 {
        open.push(UnixStream::connect(&s).unwrap());
    }
    std::thread::sleep(Duration::from_millis(100));
    let mut extra = UnixStream::connect(&s).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut byte = [0];
    assert_eq!(extra.read(&mut byte).unwrap(), 0);
    drop(open);
    b.shutdown();
    let _ = fs::remove_dir_all(d);

    let (b, s, d) = broker("slowloris");
    let mut raw = UnixStream::connect(&s).unwrap();
    hello(&raw, "com.albox.system.caller").unwrap();
    let _ = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    raw.write_all(&[50, 0]).unwrap();
    let mut worker = connect(&s, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let mut other = connect(&s, "com.albox.system.other", Duration::from_secs(1)).unwrap();
    let responder = std::thread::spawn(move || {
        let request = other.recv(Duration::from_secs(1)).unwrap();
        other.reply(&request, json!("unblocked")).unwrap();
    });
    let independent = worker
        .request(
            "com.albox.system.other",
            "quick",
            json!(null),
            Duration::from_millis(500),
        )
        .unwrap();
    assert_eq!(independent.payload, json!("unblocked"));
    responder.join().unwrap();
    let started = Instant::now();
    raw.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    assert_eq!(raw.read(&mut byte).unwrap(), 0);
    assert!((Duration::from_millis(1800)..=Duration::from_secs(3)).contains(&started.elapsed()));
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_LIMITS PASS");
}

#[test]
fn oversized_request_and_wrong_target_reply_are_rejected() {
    let (b, s, d) = broker("spoof");
    let mut a = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let mut target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let mut attacker = connect(&s, "com.albox.system.caller", Duration::from_secs(1)).unwrap();
    let (req_tx, req_rx) = std::sync::mpsc::channel();
    let target_thread = std::thread::spawn(move || {
        let req = target.recv(Duration::from_secs(3)).unwrap();
        req_tx.send(req.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        target.reply(&req, json!("genuine")).unwrap();
    });
    let req = std::thread::spawn(move || {
        a.request(
            "com.albox.system.test",
            "verify",
            json!(null),
            Duration::from_secs(3),
        )
        .unwrap()
    });
    let forwarded = req_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    attacker.reply(&forwarded, json!("spoofed")).unwrap();
    let response = req.join().unwrap();
    assert_eq!(response.payload, json!("genuine"));
    target_thread.join().unwrap();
    assert!(b
        .drop_notes()
        .iter()
        .any(|n| n.contains("drop reply_unmatched from=com.albox.system.caller")));
    drop(attacker);

    let mut raw = UnixStream::connect(&s).unwrap();
    hello(&raw, "com.albox.system.caller").unwrap();
    let _ = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let large = Message::new(Kind::Request, 9, "big", json!("x".repeat(5000)))
        .with_to("com.albox.system.test");
    let body = albox_ipc::encode(&large).unwrap();
    raw.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
    raw.write_all(&body).unwrap();
    let refused = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert_eq!(refused.message.payload["code"], "too_large");
    drop(raw);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_ROUTE_STAMP PASS");
    println!("BROKER_LIMITS PASS");
}

#[test]
fn broker_exit_wakes_blocked_recv() {
    let (b, s, d) = broker("exit-eof");
    let mut client = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let (thread_tx, thread_rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        thread_tx.send(()).unwrap();
        client.recv(Duration::from_secs(5))
    });
    thread_rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    b.shutdown();
    assert!(matches!(waiter.join().unwrap(), Err(Error::Closed)));
    let _ = fs::remove_dir_all(d);
    println!("BROKER_EXIT_EOF PASS");
}

#[test]
fn target_disconnect_fails_pending_request() {
    let (b, s, d) = broker("target-drop");
    let mut caller = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let mut target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let wait = std::thread::spawn(move || {
        let _ = target.recv(Duration::from_secs(2));
        drop(target);
    });
    let err = caller
        .request(
            "com.albox.system.test",
            "will-drop",
            json!(null),
            Duration::from_secs(3),
        )
        .unwrap_err();
    assert!(matches!(err,Error::Remote{ref code,..} if code=="target_unavailable"));
    wait.join().unwrap();
    drop(caller);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_ROUTE_STAMP PASS");
}

#[test]
fn malformed_envelope_and_first_frame_are_refused() {
    let (b, s, d) = broker("envelope");
    let raw = UnixStream::connect(&s).unwrap();
    hello(&raw, "root").unwrap();
    let _ = albox_ipc::recv_message(
        &raw,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let mut with_from =
        Message::new(Kind::Request, 2, "bad-from", json!(null)).with_to("com.albox.system.test");
    with_from.from = Some("spoof".into());
    for (id, msg) in [
        (2, with_from),
        (3, Message::new(Kind::Request, 3, "missing-to", json!(null))),
    ] {
        let mut msg = msg;
        msg.id = id;
        send_message(
            &raw,
            msg,
            MAX_REQUEST_LEN,
            None,
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
        let err = albox_ipc::recv_message(
            &raw,
            albox_ipc::MAX_REPLY_LEN,
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(err.message.payload["code"], "bad_envelope");
    }
    let mut with_from_reply = Message::new(Kind::Reply, 91, "reply", json!(null));
    with_from_reply.from = Some("spoof".into());
    send_message(
        &raw,
        with_from_reply,
        albox_ipc::MAX_REPLY_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    send_message(
        &raw,
        Message::new(Kind::Reply, 92, "unmatched", json!(null)),
        albox_ipc::MAX_REPLY_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let mut event_from = Message::new(Kind::Event, 0, "event", json!(null)).with_to("root");
    event_from.from = Some("spoof".into());
    send_message(
        &raw,
        event_from,
        albox_ipc::MAX_REPLY_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    send_message(
        &raw,
        Message::new(Kind::Event, 0, "event-no-to", json!(null)),
        albox_ipc::MAX_REPLY_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    send_message(
        &raw,
        Message::new(Kind::Event, 0, "event-gone", json!(null)).with_to("absent"),
        albox_ipc::MAX_REPLY_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    for _ in 0..30 {
        if b.drop_notes().len() >= 5 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let notes = b.drop_notes();
    for reason in [
        "reply_with_from",
        "reply_unmatched",
        "event_with_from",
        "event_without_to",
        "event_target_gone",
    ] {
        assert!(
            notes
                .iter()
                .any(|n| n.contains(&format!("drop {reason} from=root"))),
            "missing drop note {reason}: {notes:?}"
        );
    }
    let mut invalid = UnixStream::connect(&s).unwrap();
    let not_hello =
        Message::new(Kind::Request, 1, "ordinary", json!({"id":"root"})).with_to(BROKER_ID);
    send_message(
        &invalid,
        not_hello,
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    invalid
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut byte = [0];
    assert_eq!(invalid.read(&mut byte).unwrap(), 0);
    drop(raw);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_ROUTE_STAMP PASS");
    println!("BROKER_LIMITS PASS");
}

#[test]
fn bus_inbound_queue_saturation_is_terminal() {
    let (b, s, d) = broker("queue-full");
    let mut waiter = connect(&s, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let target = connect(&s, "com.albox.system.test", Duration::from_secs(1)).unwrap();
    let sender = connect(&s, "com.albox.system.caller", Duration::from_secs(1)).unwrap();
    let waiting = std::thread::spawn(move || {
        let result = waiter.request(
            "com.albox.system.test",
            "never",
            json!(null),
            Duration::from_secs(5),
        );
        (waiter, result)
    });
    std::thread::sleep(Duration::from_millis(100));
    let mut sender = sender;
    for _ in 0..257 {
        sender
            .send_event("com.albox.system.worker", "fill", json!(null))
            .unwrap();
    }
    let (mut waiter, result) = waiting.join().unwrap();
    assert!(matches!(result, Err(Error::Closed)));
    assert!(matches!(
        waiter.recv(Duration::from_millis(100)),
        Err(Error::Closed)
    ));
    assert!(matches!(
        waiter.send_event("root", "closed", json!(null)),
        Err(Error::Closed)
    ));
    assert!(matches!(
        waiter.request("root", "closed", json!(null), Duration::from_millis(100)),
        Err(Error::Closed)
    ));
    let request = Message::new(Kind::Request, 9, "closed", json!(null));
    assert!(matches!(
        waiter.reply(&request, json!(null)),
        Err(Error::Closed)
    ));
    assert!(matches!(
        waiter.reply_error(&request, "closed", "closed"),
        Err(Error::Closed)
    ));
    drop(waiter);
    drop(target);
    drop(sender);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_LIMITS PASS");
}

fn start_dispatcher(
    path: PathBuf,
    scripted: &'static str,
) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Receiver<()>) {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut dispatcher = connect(&path, DISPATCHER_ID, Duration::from_secs(1)).unwrap();
        ready_tx.send(()).unwrap();
        let request = dispatcher.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(request.op, "identify_pid");
        assert_eq!(request.from.as_deref(), Some(BROKER_ID));
        assert_eq!(request.payload["pid"], std::process::id());
        if scripted == "unknown_pid" {
            dispatcher
                .reply_error(&request, "unknown_pid", "not found")
                .unwrap();
        } else {
            let pid = request.payload["pid"].as_i64().unwrap() as i32;
            let start_time = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .unwrap()
                .rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                .unwrap()
                .parse::<u64>()
                .unwrap();
            dispatcher
                .reply(
                    &request,
                    json!({
                        "app_id": if scripted == "wrong" { "com.albox.app.other" } else { "com.albox.app.demo" },
                        "start_time": if scripted == "stale" { start_time + 1 } else { start_time },
                        "preferences": {}
                    }),
                )
                .unwrap();
        }
    });
    (handle, ready_rx)
}

#[test]
fn app_verify_through_dispatcher() {
    let (b, s, d) = broker("app-verify");
    let (dispatcher_thread, ready) = start_dispatcher(s.clone(), "right");
    ready.recv_timeout(Duration::from_secs(1)).unwrap();
    let app = connect(&s, "com.albox.app.demo", Duration::from_millis(100));
    let app = app.unwrap();
    dispatcher_thread.join().unwrap();
    let mut daemon = connect(&s, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let worker = std::thread::spawn(move || {
        let request = daemon.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(request.from.as_deref(), Some("com.albox.app.demo"));
        daemon.reply(&request, json!({"ok":true})).unwrap();
    });
    let mut app = app;
    let reply = app
        .request(
            "com.albox.system.worker",
            "ping",
            json!(null),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(reply.payload, json!({"ok":true}));
    worker.join().unwrap();
    drop(app);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_APP_VERIFY PASS");
}

#[test]
fn app_spoof_denied() {
    let (b, s, d) = broker("app-deny");
    let one_attempt = Duration::from_millis(100);

    // No dispatcher bound.
    let err = match connect(&s, "com.albox.app.demo", one_attempt) {
        Err(e) => e,
        Ok(_) => panic!("app accepted without dispatcher"),
    };
    assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));

    for response in ["wrong", "stale", "unknown_pid"] {
        let (handle, ready) = start_dispatcher(s.clone(), response);
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        let err = match connect(&s, "com.albox.app.demo", one_attempt) {
            Err(e) => e,
            Ok(_) => panic!("spoof accepted"),
        };
        assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));
        handle.join().unwrap();
    }
    for id in [
        "com.albox.app.",
        "com.albox.app.A",
        &format!("com.albox.app.{}", "a".repeat(51)),
    ] {
        let err = match connect(&s, id, one_attempt) {
            Err(e) => e,
            Ok(_) => panic!("bad app id accepted"),
        };
        assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));
    }

    // A silent dispatcher holds the verification slot, but not other connections.
    let silent = connect(&s, DISPATCHER_ID, Duration::from_secs(1)).unwrap();
    let mut worker = connect(&s, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let worker_thread = std::thread::spawn(move || {
        let req = worker.recv(Duration::from_secs(2)).unwrap();
        worker.reply(&req, json!({"alive":true})).unwrap();
    });
    let began = Instant::now();
    let s_for_app = s.clone();
    let app_thread = std::thread::spawn(move || {
        connect(&s_for_app, "com.albox.app.demo", Duration::from_millis(100))
    });
    let mut root = connect(&s, "root", Duration::from_secs(1)).unwrap();
    let answer = root
        .request(
            "com.albox.system.worker",
            "ping",
            json!(null),
            Duration::from_millis(500),
        )
        .unwrap();
    assert_eq!(answer.payload, json!({"alive":true}));
    worker_thread.join().unwrap();
    let err = match app_thread.join().unwrap() {
        Err(e) => e,
        Ok(_) => panic!("silent dispatcher accepted app"),
    };
    assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));
    assert!(began.elapsed() < Duration::from_secs(2));
    drop(silent);
    drop(root);

    // End-to-end smoke for a non-reading dispatcher; the refusing path is not
    // asserted here. The single-deadline behavior is proved by broker unit tests.
    let raw_dispatcher = UnixStream::connect(&s).unwrap();
    let hello =
        Message::new(Kind::Request, 1, "hello", json!({"id":DISPATCHER_ID})).with_to(BROKER_ID);
    send_message(
        &raw_dispatcher,
        hello,
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let hello_reply = albox_ipc::recv_message(
        &raw_dispatcher,
        albox_ipc::MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert_eq!(hello_reply.message.kind, Kind::Reply);
    let s_for_filler = s.clone();
    let filler = std::thread::spawn(move || {
        let mut root = connect(&s_for_filler, "root", Duration::from_secs(1)).unwrap();
        let payload = json!({"data":"x".repeat(32 * 1024)});
        for _ in 0..256 {
            if root
                .send_event(DISPATCHER_ID, "fill", payload.clone())
                .is_err()
            {
                break;
            }
        }
    });
    std::thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    let err = match connect(&s, "com.albox.app.demo", one_attempt) {
        Err(e) => e,
        Ok(_) => panic!("app accepted with non-reading dispatcher"),
    };
    assert!(matches!(err, Error::Remote { ref code, .. } if code == "identity_refused"));
    assert!(began.elapsed() < Duration::from_secs(2));
    filler.join().unwrap();
    drop(raw_dispatcher);

    let answer = Message::new(
        Kind::Reply,
        1,
        "identify_pid",
        json!({"app_id":"com.albox.app.demo","start_time":7,"preferences":[]}),
    );
    assert!(app_answer_matches(
        "com.albox.app.demo",
        7,
        Some(7),
        &answer
    ));
    for (claim, before, after, msg) in [
        ("com.albox.app.other", 7, Some(7), answer.clone()),
        ("com.albox.app.demo", 8, Some(7), answer.clone()),
        ("com.albox.app.demo", 7, Some(8), answer.clone()),
        ("com.albox.app.demo", 7, None, answer.clone()),
        (
            "com.albox.app.demo",
            7,
            Some(7),
            Message::new(Kind::Error, 1, "identify_pid", answer.payload.clone()),
        ),
        (
            "com.albox.app.demo",
            7,
            Some(7),
            Message::new(Kind::Reply, 1, "identify_pid", json!({"start_time":7})),
        ),
        (
            "com.albox.app.demo",
            7,
            Some(7),
            Message::new(
                Kind::Reply,
                1,
                "identify_pid",
                json!({"app_id":"com.albox.app.demo"}),
            ),
        ),
    ] {
        assert!(!app_answer_matches(claim, before, after, &msg));
    }
    assert_eq!(b.pending_len(), 0);
    b.shutdown();
    let _ = fs::remove_dir_all(d);
    println!("BROKER_APP_SPOOF_DENY PASS");
}

#[test]
fn connect_rejects_unexpected_broker_uid() {
    let (s, _) = base("wrong-broker-uid");
    let _ = fs::remove_file(&s);
    let uid = unsafe { libc::geteuid() };
    let expected = uid.wrapping_add(1);
    let listener = UnixListener::bind(&s).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 64];
        match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                0
            }
            Err(e) => panic!("unexpected read error: {e}"),
        }
    });
    let began = Instant::now();
    let err = match BusClient::connect(&s, "root", Duration::from_secs(3), expected) {
        Err(e) => e,
        Ok(_) => panic!("connect accepted unexpected broker uid"),
    };
    let elapsed = began.elapsed();
    assert!(
        matches!(
            err,
            Error::UnexpectedPeerUid {
                expected: e,
                got: g,
            } if e == expected && g == uid
        ),
        "unexpected error: {err:?}"
    );
    assert!(elapsed < Duration::from_millis(500), "took {elapsed:?}");
    let bytes_read = server.join().unwrap();
    assert_eq!(bytes_read, 0, "sent {bytes_read} bytes to impostor broker");
    let _ = fs::remove_file(&s);
    println!("BROKER_PEER_UID_CHECK PASS");
}

struct PolicyFixture {
    root: PathBuf,
    socket: PathBuf,
    ident_dir: PathBuf,
    iface_dir: PathBuf,
    acl_dir: PathBuf,
}

impl PolicyFixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("albox-policy-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ident_dir = root.join("identity.d");
        let iface_dir = root.join("interfaces");
        let acl_dir = root.join("acl.d");
        for d in [&root, &ident_dir, &iface_dir, &acl_dir] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let uid = unsafe { libc::getuid() };
        let exe = std::env::current_exe().unwrap();
        for id in [
            "com.albox.system.test",
            "com.albox.system.caller",
            "com.albox.system.worker",
            "com.albox.system.noacl",
            DISPATCHER_ID,
        ] {
            identity_file(&ident_dir, id, &exe, uid);
        }
        let write_0644 = |path: PathBuf, body: &str| {
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        };
        write_0644(
            iface_dir.join("com.albox.system.test.toml"),
            r#"
schema = 1
service = "com.albox.system.test"
version = 1

[requests.ping]
[requests.admin]
[requests.omitted]
[requests.subscribe]

[events.notice]
subscribed_via = "subscribe"
wrapped = false
payload = {}
[events.omitted_ev]
subscribed_via = "subscribe"
wrapped = false
payload = {}
"#,
        );
        write_0644(
            iface_dir.join("com.albox.system.noacl.toml"),
            r#"
schema = 1
service = "com.albox.system.noacl"
version = 1

[requests.hello_noacl]
"#,
        );
        write_0644(
            iface_dir.join("com.albox.system.dispatcher.toml"),
            r#"
schema = 1
service = "com.albox.system.dispatcher"
version = 1

[requests.identify_pid]
"#,
        );
        write_0644(
            acl_dir.join("com.albox.system.test.toml"),
            r#"
schema = 1
service = "com.albox.system.test"

[requests]
ping = ["root", "com.albox.system.*", "com.albox.app.*"]
admin = ["com.albox.system.worker"]
subscribe = ["com.albox.system.caller"]

[events.notice]
to = ["com.albox.system.caller"]
"#,
        );
        write_0644(
            acl_dir.join("com.albox.system.dispatcher.toml"),
            r#"
schema = 1
service = "com.albox.system.dispatcher"

[requests]
identify_pid = ["com.albox.system.ipc-broker"]
"#,
        );
        let socket = root.join("bus.sock");
        Self {
            root,
            socket,
            ident_dir,
            iface_dir,
            acl_dir,
        }
    }

    fn config(&self, policy_on: bool) -> BrokerConfig {
        let mut c = BrokerConfig::new(&self.socket, &self.ident_dir);
        c.root_uid = unsafe { libc::getuid() };
        c.trusted_owner = c.root_uid;
        if policy_on {
            c.interface_dir = Some(self.iface_dir.clone());
            c.acl_dir = Some(self.acl_dir.clone());
        }
        c
    }
}

impl Drop for PolicyFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_policy_traffic(socket: &std::path::Path, policy_on: bool) -> Vec<String> {
    let mut root = connect(socket, "root", Duration::from_secs(1)).unwrap();
    let mut caller = connect(socket, "com.albox.system.caller", Duration::from_secs(1)).unwrap();
    let mut worker = connect(socket, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
    let mut target = connect(socket, "com.albox.system.test", Duration::from_secs(1)).unwrap();

    // Allowed request when both on and off: root -> test.ping
    let target_thread = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline {
            match target.recv(Duration::from_millis(100)) {
                Ok(m) if m.kind == Kind::Request => {
                    seen.push(format!("req:{}:{}", m.from.as_deref().unwrap_or(""), m.op));
                    target.reply(&m, json!({"ok":true})).unwrap();
                }
                Ok(m) if m.kind == Kind::Event => {
                    seen.push(format!("ev:{}:{}", m.from.as_deref().unwrap_or(""), m.op));
                }
                Err(Error::Timeout) => {
                    if !policy_on && seen.len() >= 3 {
                        break;
                    }
                    if policy_on && seen.len() >= 2 {
                        break;
                    }
                }
                Err(_) => break,
                Ok(_) => {}
            }
        }
        // Emit one allowed event (to caller) and one denied event (to worker)
        target
            .send_event("com.albox.system.caller", "notice", json!({"n":1}))
            .unwrap();
        target
            .send_event("com.albox.system.worker", "notice", json!({"n":2}))
            .unwrap();
        target
            .send_event("com.albox.system.caller", "omitted_ev", json!({"n":3}))
            .unwrap();
        seen
    });

    // Allowed: root -> test.ping
    let r = root
        .request(
            "com.albox.system.test",
            "ping",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(r.payload, json!({"ok":true}));

    // Allowed: worker -> test.admin
    let r = worker
        .request(
            "com.albox.system.test",
            "admin",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(r.payload, json!({"ok":true}));

    // Undeclared caller: caller -> test.admin
    let res_caller = caller.request(
        "com.albox.system.test",
        "admin",
        json!({}),
        Duration::from_secs(1),
    );
    // Undeclared op: caller -> test.bogus
    let res_op = caller.request(
        "com.albox.system.test",
        "bogus",
        json!({}),
        Duration::from_secs(1),
    );
    // Omitted op: caller -> test.omitted
    let res_omitted = caller.request(
        "com.albox.system.test",
        "omitted",
        json!({}),
        Duration::from_secs(1),
    );

    let seen = target_thread.join().unwrap();

    if policy_on {
        assert!(
            matches!(res_caller, Err(Error::Remote { ref code, .. }) if code == "permission_denied"),
            "{res_caller:?}"
        );
        assert!(
            matches!(res_op, Err(Error::Remote { ref code, .. }) if code == "unknown_op"),
            "{res_op:?}"
        );
        assert!(
            matches!(res_omitted, Err(Error::Remote { ref code, .. }) if code == "permission_denied"),
            "{res_omitted:?}"
        );
        // caller receives allowed notice
        let ev = caller.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(ev.op, "notice");
        // caller does NOT receive omitted_ev
        assert!(matches!(
            caller.recv(Duration::from_millis(150)),
            Err(Error::Timeout)
        ));
        // worker does NOT receive notice
        assert!(matches!(
            worker.recv(Duration::from_millis(150)),
            Err(Error::Timeout)
        ));
    } else {
        assert!(res_caller.is_ok(), "{res_caller:?}");
        assert!(res_op.is_ok(), "{res_op:?}");
        assert!(res_omitted.is_ok(), "{res_omitted:?}");
        // caller receives both notice and omitted_ev
        let ev1 = caller.recv(Duration::from_secs(1)).unwrap();
        let ev2 = caller.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(ev1.op, "notice");
        assert_eq!(ev2.op, "omitted_ev");
        // worker receives notice
        let evw = worker.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(evw.op, "notice");
    }
    seen
}

#[test]
fn policy_on_and_off_same_traffic() {
    let fx_off = PolicyFixture::new("traffic-off");
    let b_off = Broker::start(fx_off.config(false)).unwrap();
    assert!(b_off.policy_stats().is_none());
    let _seen_off = run_policy_traffic(&fx_off.socket, false);
    b_off.shutdown();

    let fx_on = PolicyFixture::new("traffic-on");
    let b_on = Broker::start(fx_on.config(true)).unwrap();
    let stats = b_on.policy_stats().unwrap();
    assert_eq!(stats.interfaces, 3);
    assert_eq!(stats.acl_files, 2);
    // omitted + omitted_ev on test, hello_noacl on noacl
    assert_eq!(stats.denied_ops, 3);
    let _seen_on = run_policy_traffic(&fx_on.socket, true);

    let notes = b_on.drop_notes();
    assert!(notes
        .iter()
        .any(|n| n.contains("albox-ipc-broker: drop request_denied")
            && n.contains("to=com.albox.system.test op=admin")));
    assert!(notes
        .iter()
        .any(|n| n.contains("albox-ipc-broker: drop unknown_op")
            && n.contains("to=com.albox.system.test op=bogus")));
    assert!(notes
        .iter()
        .any(|n| n.contains("albox-ipc-broker: drop event_denied")
            && n.contains("to=com.albox.system.worker op=notice")));

    // Peer identify_pid is refused; invalid op/to log as "-"
    let mut caller = connect(
        &fx_on.socket,
        "com.albox.system.caller",
        Duration::from_secs(1),
    )
    .unwrap();
    let err = caller
        .request(
            DISPATCHER_ID,
            "identify_pid",
            json!({"pid": 1}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Remote { ref code, .. } if code == "permission_denied"));

    let err_noacl_decl = caller
        .request(
            "com.albox.system.noacl",
            "hello_noacl",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(
        matches!(err_noacl_decl, Error::Remote { ref code, .. } if code == "permission_denied")
    );

    let err_noacl_unk = caller
        .request(
            "com.albox.system.noacl",
            "nope",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(err_noacl_unk, Error::Remote { ref code, .. } if code == "unknown_op"));

    let err_unlisted = caller
        .request("BAD TO", "BAD OP", json!({}), Duration::from_secs(1))
        .unwrap_err();
    assert!(matches!(err_unlisted, Error::Remote { ref code, .. } if code == "permission_denied"));
    assert!(b_on.drop_notes().iter().any(|n| n.contains("to=- op=-")));

    // verify_app() identify_pid works with policy on, and com.albox.app.* matches it
    let mut dispatcher = connect(&fx_on.socket, DISPATCHER_ID, Duration::from_secs(1)).unwrap();
    let my_pid = std::process::id() as i32;
    let stat = fs::read_to_string(format!("/proc/{my_pid}/stat")).unwrap();
    let start_time: u64 = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap();
    let disp_thread = std::thread::spawn(move || {
        let req = dispatcher.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(req.from.as_deref(), Some(BROKER_ID));
        assert_eq!(req.op, "identify_pid");
        dispatcher
            .reply(
                &req,
                json!({"app_id": "com.albox.app.demo", "start_time": start_time}),
            )
            .unwrap();
    });
    let mut app = connect(&fx_on.socket, "com.albox.app.demo", Duration::from_secs(2)).unwrap();
    disp_thread.join().unwrap();
    // app is allowed on ping (com.albox.app.*) and refused on admin (worker only)
    let mut target = connect(
        &fx_on.socket,
        "com.albox.system.test",
        Duration::from_secs(1),
    )
    .unwrap();
    let t_thread = std::thread::spawn(move || {
        let req = target.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(req.from.as_deref(), Some("com.albox.app.demo"));
        target.reply(&req, json!({"ok": "app"})).unwrap();
    });
    let app_reply = app
        .request(
            "com.albox.system.test",
            "ping",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(app_reply.payload, json!({"ok": "app"}));
    t_thread.join().unwrap();
    let app_denied = app
        .request(
            "com.albox.system.test",
            "admin",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(app_denied, Error::Remote { ref code, .. } if code == "permission_denied"));
    drop(app);

    // 65 denied requests do not consume pending slots
    for _ in 0..65 {
        let e = caller
            .request(
                "com.albox.system.test",
                "admin",
                json!({}),
                Duration::from_secs(1),
            )
            .unwrap_err();
        assert!(matches!(e, Error::Remote { ref code, .. } if code == "permission_denied"));
    }
    assert_eq!(b_on.pending_len(), 0);
    drop(caller);
    b_on.shutdown();

    // Empty valid dirs succeed with 0/0/0
    let fx_empty = PolicyFixture::new("empty");
    for ent in fs::read_dir(&fx_empty.iface_dir).unwrap() {
        fs::remove_file(ent.unwrap().path()).unwrap();
    }
    for ent in fs::read_dir(&fx_empty.acl_dir).unwrap() {
        fs::remove_file(ent.unwrap().path()).unwrap();
    }
    let b_empty = Broker::start(fx_empty.config(true)).unwrap();
    let estats = b_empty.policy_stats().unwrap();
    assert_eq!(estats.interfaces, 0);
    assert_eq!(estats.acl_files, 0);
    assert_eq!(estats.denied_ops, 0);
    b_empty.shutdown();
}

#[test]
fn policy_load_fails_closed() {
    // Positive control
    let ok_fx = PolicyFixture::new("fc-ok");
    let b = Broker::start(ok_fx.config(true)).unwrap();
    b.shutdown();

    let check_fails =
        |tag: &str, needle: &str, mutate: fn(&mut PolicyFixture, &mut BrokerConfig)| {
            let mut fx = PolicyFixture::new(tag);
            let mut cfg = fx.config(true);
            mutate(&mut fx, &mut cfg);
            let err = match Broker::start(cfg) {
                Ok(b) => {
                    b.shutdown();
                    panic!("{tag}: expected failure containing {needle:?}, but started");
                }
                Err(e) => e,
            };
            assert!(
                !fx.socket.exists(),
                "{tag}: socket must not be created on failure"
            );
            let msg = err.to_string();
            assert!(
                msg.contains(needle),
                "{tag}: error {msg:?} missing {needle:?}"
            );
        };

    check_fails("fc-half-iface", "both be set", |_, c| {
        c.acl_dir = None;
    });
    check_fails("fc-half-acl", "both be set", |_, c| {
        c.interface_dir = None;
    });
    check_fails("fc-missing-dir", "interface dir", |fx, c| {
        c.interface_dir = Some(fx.root.join("missing"));
    });
    check_fails("fc-symlink-dir", "symlink", |fx, c| {
        let link = fx.root.join("iface-link");
        std::os::unix::fs::symlink(&fx.iface_dir, &link).unwrap();
        c.interface_dir = Some(link);
    });
    check_fails("fc-writable-parent", "writable", |fx, _| {
        fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o777)).unwrap();
    });
    check_fails("fc-writable-dir", "writable", |fx, _| {
        fs::set_permissions(&fx.iface_dir, fs::Permissions::from_mode(0o777)).unwrap();
    });
    check_fails("fc-symlink-file", "symlink", |fx, _| {
        let target = fx.iface_dir.join("com.albox.system.test.toml");
        std::os::unix::fs::symlink(&target, fx.iface_dir.join("com.albox.system.link.toml"))
            .unwrap();
    });
    check_fails("fc-non-toml", "non-.toml", |fx, _| {
        let p = fx.iface_dir.join("README.txt");
        fs::write(&p, "hi").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-writable-file", "unsafe", |fx, _| {
        fs::set_permissions(
            fx.iface_dir.join("com.albox.system.test.toml"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
    });
    check_fails("fc-wrong-owner", "owner uid", |_, c| {
        c.trusted_owner = c.trusted_owner.wrapping_add(1);
    });
    check_fails("fc-bad-toml", "interface", |fx, _| {
        let p = fx.iface_dir.join("com.albox.system.test.toml");
        fs::write(&p, "not = [valid toml").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-unknown-field", "unknown field", |fx, _| {
        let p = fx.iface_dir.join("com.albox.system.test.toml");
        fs::write(
            &p,
            "schema = 1\nservice = \"com.albox.system.test\"\nversion = 1\nextra = true\n[requests.ping]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-bad-schema", "schema", |fx, _| {
        let p = fx.iface_dir.join("com.albox.system.test.toml");
        fs::write(
            &p,
            "schema = 2\nservice = \"com.albox.system.test\"\nversion = 1\n[requests.ping]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-stem-mismatch", "com.albox.system.test", |fx, _| {
        let p = fx.iface_dir.join("com.albox.system.test.toml");
        fs::write(
            &p,
            "schema = 1\nservice = \"com.albox.system.other\"\nversion = 1\n[requests.ping]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-acl-unbound", "unbound", |fx, _| {
        let p = fx.acl_dir.join("com.albox.system.test.toml");
        fs::write(
            &p,
            "schema = 1\nservice = \"com.albox.system.test\"\n[requests]\nping = [\"unbound\"]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-acl-unknown-service", "no loaded interface", |fx, _| {
        let p = fx.acl_dir.join("com.albox.system.ghost.toml");
        fs::write(
            &p,
            "schema = 1\nservice = \"com.albox.system.ghost\"\n[requests]\nping = [\"root\"]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-acl-broker", BROKER_ID, |fx, _| {
        let p = fx.acl_dir.join("com.albox.system.ipc-broker.toml");
        fs::write(
            &p,
            "schema = 1\nservice = \"com.albox.system.ipc-broker\"\n[requests]\nhello = [\"any\"]\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-dup-iface", "duplicate interface", |fx, _| {
        let src = fx.iface_dir.join("com.albox.system.test.toml");
        let dup = fx.iface_dir.join("com.albox.system.test.interface.toml");
        fs::copy(&src, &dup).unwrap();
        fs::set_permissions(&dup, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-dup-acl", "duplicate acl", |fx, _| {
        let src = fx.acl_dir.join("com.albox.system.test.toml");
        let dup = fx.acl_dir.join("com.albox.system.test.acl.toml");
        fs::copy(&src, &dup).unwrap();
        fs::set_permissions(&dup, fs::Permissions::from_mode(0o644)).unwrap();
    });
    check_fails("fc-setuid-file", "unsafe", |fx, _| {
        fs::set_permissions(
            fx.iface_dir.join("com.albox.system.test.toml"),
            fs::Permissions::from_mode(0o4644),
        )
        .unwrap();
    });
    check_fails("fc-subdir-in-dir", "must be a regular file", |fx, _| {
        let sub = fx.iface_dir.join("nested");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    });
    check_fails("fc-bad-acl-stem", "not a valid service id", |fx, _| {
        let p = fx.acl_dir.join("bad-name.acl.toml");
        fs::write(&p, "schema = 1\nservice = \"com.albox.system.test\"\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    });
}

#[test]
fn cli_policy_flags_validation() {
    let bin = env!("CARGO_BIN_EXE_albox-ipc-broker");
    let fx = PolicyFixture::new("cli");

    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();
    let s = fx.socket.to_str().unwrap();
    let id = fx.ident_dir.to_str().unwrap();
    let iface = fx.iface_dir.to_str().unwrap();
    let acl = fx.acl_dir.to_str().unwrap();

    for bad in [
        vec![
            "--socket",
            s,
            "--identity-dir",
            id,
            "--interface-dir",
            iface,
        ],
        vec!["--socket", s, "--identity-dir", id, "--acl-dir", acl],
        vec!["--socket", s, "--identity-dir", id, "--interface-dir"],
        vec!["--socket", s, "--identity-dir", id, "--acl-dir"],
    ] {
        let out = run(&bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
        assert!(!fx.socket.exists());
    }

    let missing = fx.root.join("missing");
    let out = run(&[
        "--socket",
        s,
        "--identity-dir",
        id,
        "--interface-dir",
        missing.to_str().unwrap(),
        "--acl-dir",
        acl,
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!fx.socket.exists());
}

fn write_uid_file(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn uid_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "albox-ipc-broker-uid-{label}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn read_broker_uid_accepts_valid_files() {
    assert_eq!(
        albox_ipc::broker::BROKER_UID_FILE,
        "/etc/albox-ipc-broker/broker-uid"
    );
    let dir = uid_temp_dir("valid");
    let me = unsafe { libc::geteuid() };
    let max = u32::MAX.to_string();

    for (name, content, expected) in [
        ("plain", "12345".as_bytes(), 12345u32),
        ("newline", b"12345\n", 12345),
        ("zero", b"0", 0),
        ("max", max.as_bytes(), u32::MAX),
    ] {
        let path = dir.join(name);
        write_uid_file(&path, content);
        assert_eq!(
            albox_ipc::broker::read_broker_uid(&path, me).unwrap(),
            expected
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_broker_uid_rejects_missing_symlink_dir_fifo_owner_and_mode() {
    let dir = uid_temp_dir("reject-meta");
    let me = unsafe { libc::geteuid() };

    let missing = dir.join("missing");
    let err = albox_ipc::broker::read_broker_uid(&missing, me).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");

    let target = dir.join("target");
    write_uid_file(&target, b"12345\n");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = albox_ipc::broker::read_broker_uid(&link, me).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");

    let sub = dir.join("subdir");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    let err = albox_ipc::broker::read_broker_uid(&sub, me).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(err.to_string().contains("regular file"), "{err}");

    let fifo = dir.join("fifo");
    let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
    let err = albox_ipc::broker::read_broker_uid(&fifo, me).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(err.to_string().contains("regular file"), "{err}");

    let wrong_owner = me.wrapping_add(1);
    let err = albox_ipc::broker::read_broker_uid(&target, wrong_owner).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(err.to_string().contains("owner uid"), "{err}");

    for mode in [0o664u32, 0o646, 0o4644] {
        let p = dir.join(format!("mode-{mode:o}"));
        write_uid_file(&p, b"12345\n");
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        let err = albox_ipc::broker::read_broker_uid(&p, me).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "{mode:o}: {err}"
        );
        assert!(err.to_string().contains("mode"), "{mode:o}: {err}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_broker_uid_rejects_malformed_and_oversized() {
    let dir = uid_temp_dir("reject-content");
    let me = unsafe { libc::geteuid() };

    let bad_inputs: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("only_nl", b"\n"),
        ("double_nl", b"12345\n\n"),
        ("crlf", b"12345\r\n"),
        ("lead_space", b" 12345"),
        ("trail_space", b"12345 "),
        ("plus", b"+12345"),
        ("minus", b"-1"),
        ("alpha", b"abc"),
        ("non_utf8", &[0xff, 0xfe]),
        ("overflow", b"4294967296"),
    ];
    for (name, bytes) in bad_inputs {
        let p = dir.join(name);
        write_uid_file(&p, bytes);
        let err = albox_ipc::broker::read_broker_uid(&p, me).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}: {err}");
        assert!(
            err.to_string().contains("invalid broker uid file"),
            "{name}: {err}"
        );
    }

    let oversized = dir.join("oversized");
    write_uid_file(&oversized, "1".repeat(33).as_bytes());
    let err = albox_ipc::broker::read_broker_uid(&oversized, me).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(err.to_string().contains("exceeds"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconnecting_bus_survives_broker_restart() {
    let (b1, s, d) = broker("reconnect");
    let uid = unsafe { libc::geteuid() };
    let policy = ReconnectPolicy {
        initial_delay: Duration::from_millis(20),
        max_delay: Duration::from_millis(100),
        connect_timeout: Duration::from_millis(500),
    };
    let mut caller = ReconnectingBus::new(&s, "com.albox.system.caller", uid, policy);
    assert_eq!(caller.expected_uid(), uid);
    assert_eq!(caller.ensure_connected().unwrap(), ConnectState::Connected);
    assert_eq!(caller.generation(), 1);

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let ws = s.clone();
    let w1 = std::thread::spawn(move || {
        let mut worker = connect(&ws, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
        ready_tx.send(()).unwrap();
        let req = worker.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(req.from.as_deref(), Some("com.albox.system.caller"));
        worker.reply(&req, json!({"round": 1})).unwrap();
        let ev = worker.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(ev.kind, Kind::Event);
        assert_eq!(ev.from.as_deref(), Some("com.albox.system.caller"));
    });
    ready_rx.recv().unwrap();
    let r1 = caller
        .request(
            "com.albox.system.worker",
            "ping",
            json!(null),
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(r1.payload, json!({"round": 1}));
    caller
        .send_event("com.albox.system.worker", "ev", json!({"n": 1}))
        .unwrap();
    w1.join().unwrap();

    let missing = caller
        .request("nobody", "missing", json!(null), Duration::from_secs(1))
        .unwrap_err();
    assert!(matches!(missing, Error::Remote { ref code, .. } if code == "target_unavailable"));
    assert!(caller.is_connected());
    assert_eq!(caller.generation(), 1);

    b1.shutdown();
    assert!(matches!(
        caller.recv(Duration::from_secs(2)),
        Err(Error::Closed)
    ));
    assert!(!caller.is_connected());

    let s2 = s.clone();
    let d2 = d.clone();
    let starter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let mut c = BrokerConfig::new(&s2, &d2);
        c.root_uid = unsafe { libc::getuid() };
        c.trusted_owner = c.root_uid;
        Broker::start(c).unwrap()
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "timed out waiting to reconnect");
        match caller.ensure_connected() {
            Ok(ConnectState::Reconnected) => break,
            Ok(ConnectState::Backoff(_)) | Err(_) => {
                std::thread::sleep(caller.retry_after().unwrap_or(Duration::from_millis(5)));
            }
            Ok(other) => panic!("unexpected state: {other:?}"),
        }
    }
    assert_eq!(caller.generation(), 2);
    assert!(caller.is_connected());
    assert!(caller.retry_after().is_none());
    let b2 = starter.join().unwrap();

    let (ready_tx2, ready_rx2) = std::sync::mpsc::channel();
    let ws2 = s.clone();
    let w2 = std::thread::spawn(move || {
        let mut worker = connect(&ws2, "com.albox.system.worker", Duration::from_secs(1)).unwrap();
        ready_tx2.send(()).unwrap();
        let req = worker.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(req.from.as_deref(), Some("com.albox.system.caller"));
        worker.reply(&req, json!({"round": 2})).unwrap();
        let ev = worker.recv(Duration::from_secs(2)).unwrap();
        assert_eq!(ev.kind, Kind::Event);
        assert_eq!(ev.from.as_deref(), Some("com.albox.system.caller"));
        worker
            .send_event("com.albox.system.caller", "back", json!({"ok": true}))
            .unwrap();
    });
    ready_rx2.recv().unwrap();
    let r2 = caller
        .request(
            "com.albox.system.worker",
            "ping",
            json!(null),
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(r2.payload, json!({"round": 2}));
    caller
        .send_event("com.albox.system.worker", "ev", json!({"n": 2}))
        .unwrap();
    let (g_ev, back) = caller.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(g_ev, 2);
    assert_eq!(back.kind, Kind::Event);
    assert_eq!(back.from.as_deref(), Some("com.albox.system.worker"));
    w2.join().unwrap();

    caller.disconnect();
    assert!(!caller.is_connected());
    b2.shutdown();
    let _ = fs::remove_dir_all(&d);
    println!("BROKER_RECONNECT PASS");
}

#[test]
fn reconnecting_bus_rejects_stale_reply_across_restart() {
    let (b1, s, d) = broker("stale-reply");
    let uid = unsafe { libc::geteuid() };
    let mut worker = ReconnectingBus::new(
        &s,
        "com.albox.system.worker",
        uid,
        ReconnectPolicy::default(),
    );
    assert_eq!(worker.ensure_connected().unwrap(), ConnectState::Connected);
    assert_eq!(worker.generation(), 1);

    let (c1_ready_tx, c1_ready_rx) = std::sync::mpsc::channel();
    let s1 = s.clone();
    let c1 = std::thread::spawn(move || {
        let mut caller = connect(&s1, "com.albox.system.caller", Duration::from_secs(1)).unwrap();
        c1_ready_tx.send(()).unwrap();
        caller.request(
            "com.albox.system.worker",
            "caller_op",
            json!({}),
            Duration::from_secs(2),
        )
    });
    c1_ready_rx.recv().unwrap();
    let (g1, held_req) = worker.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(g1, 1);

    b1.shutdown();
    assert!(matches!(c1.join().unwrap(), Err(Error::Closed)));
    assert!(matches!(
        worker.recv(Duration::from_secs(2)),
        Err(Error::Closed)
    ));
    assert!(!worker.is_connected());

    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = unsafe { libc::getuid() };
    cfg.trusted_owner = cfg.root_uid;
    let b2 = Broker::start(cfg).unwrap();

    assert_eq!(
        worker.ensure_connected().unwrap(),
        ConnectState::Reconnected
    );
    assert_eq!(worker.generation(), 2);

    let (c2_ready_tx, c2_ready_rx) = std::sync::mpsc::channel();
    let s2 = s.clone();
    let c2 = std::thread::spawn(move || {
        let mut other = connect(&s2, "com.albox.system.other", Duration::from_secs(1)).unwrap();
        c2_ready_tx.send(()).unwrap();
        other
            .request(
                "com.albox.system.worker",
                "other_op",
                json!({}),
                Duration::from_secs(2),
            )
            .unwrap()
    });
    c2_ready_rx.recv().unwrap();
    let (g_fresh, fresh_req) = worker.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(g_fresh, 2);
    assert_eq!(held_req.id, fresh_req.id);

    assert!(matches!(
        worker.reply(g1, &held_req, json!({"answer_for": "caller"})),
        Err(Error::Closed)
    ));
    assert!(worker.is_connected());
    assert!(matches!(
        worker.reply_error(g1, &held_req, "stale", "old"),
        Err(Error::Closed)
    ));
    assert!(worker.is_connected());

    worker
        .reply(g_fresh, &fresh_req, json!({"answer_for": "other"}))
        .unwrap();
    let other_reply = c2.join().unwrap();
    assert_eq!(other_reply.payload, json!({"answer_for": "other"}));

    worker.disconnect();
    b2.shutdown();
    let _ = fs::remove_dir_all(&d);
    println!("BROKER_STALE_REPLY_REJECTED PASS");
}

fn write_policy_for_fd_tests(base_dir: &std::path::Path, owner: u32) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let iface_dir = base_dir.join("interfaces");
    let acl_dir = base_dir.join("acl.d");
    fs::create_dir_all(&iface_dir).unwrap();
    fs::create_dir_all(&acl_dir).unwrap();
    fs::set_permissions(base_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&iface_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&acl_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let svc_iface = r#"
schema = 1
service = "com.albox.system.svc"
version = 1

[requests.get_fd]
reply_fd = true

[requests.no_fd]
reply_fd = false
"#;
    let svc_acl = r#"
schema = 1
service = "com.albox.system.svc"

[requests]
get_fd = ["root", "com.albox.system.*"]
no_fd = ["root", "com.albox.system.*"]
"#;
    let _ = owner;
    let iface_path = iface_dir.join("com.albox.system.svc.toml");
    let acl_path = acl_dir.join("com.albox.system.svc.toml");
    fs::write(&iface_path, svc_iface).unwrap();
    fs::write(&acl_path, svc_acl).unwrap();
    fs::set_permissions(&iface_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&acl_path, fs::Permissions::from_mode(0o644)).unwrap();
    (iface_dir, acl_dir)
}

fn assert_peer_eof(stream: &mut UnixStream) {
    use std::io::Read;
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(stream.read(&mut buf).unwrap(), 0, "expected fd EOF");
}

#[test]
fn reply_fd_forwarded_and_closed_on_error_paths() {
    use albox_ipc::{recv_message, MAX_REPLY_LEN};
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    let (s, d) = base("reply-fd");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.svc", &exe, uid);
    identity_file(&d, "com.albox.system.client", &exe, uid);
    let (iface_dir, acl_dir) = write_policy_for_fd_tests(&d, uid);

    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    cfg.interface_dir = Some(iface_dir);
    cfg.acl_dir = Some(acl_dir);
    let b = Broker::start(cfg).unwrap();

    let mut svc = connect(&s, "com.albox.system.svc", Duration::from_secs(1)).unwrap();
    let mut cli = connect(&s, "com.albox.system.client", Duration::from_secs(1)).unwrap();

    // 1. Policy on, reply_fd = true -> forwarded working fd.
    let srv = std::thread::spawn(move || {
        let req = svc.recv(Duration::from_secs(1)).unwrap();
        let (a, mut b_end) = UnixStream::pair().unwrap();
        svc.reply_with_fd(&req, json!({"ok": true}), Some(a.as_fd()))
            .unwrap();
        drop(a);
        b_end.write_all(b"hi").unwrap();
        drop(b_end);

        // 2. Policy on, reply_fd = false -> error reply, fd closed.
        let req2 = svc.recv(Duration::from_secs(1)).unwrap();
        let (fd2_a, mut fd2_b) = UnixStream::pair().unwrap();
        svc.reply_with_fd(&req2, json!({"ok": true}), Some(fd2_a.as_fd()))
            .unwrap();
        drop(fd2_a);
        assert_peer_eof(&mut fd2_b);
    });
    let got = cli
        .request_with_fd(
            "com.albox.system.svc",
            "get_fd",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap();
    let mut fd_stream = UnixStream::from(got.fd.expect("expected forwarded fd"));
    let mut buf = [0u8; 2];
    fd_stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hi");
    assert_peer_eof(&mut fd_stream);

    let err2 = cli
        .request_with_fd(
            "com.albox.system.svc",
            "no_fd",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(err2, Error::Remote { ref code, .. } if code == "fd_not_allowed"));
    assert_eq!(b.pending_len(), 0);
    srv.join().unwrap();

    // 3. Raw svc sends matched Kind::Error with fd for get_fd (reply_fd=true) and no_fd (reply_fd=false).
    let raw_svc = UnixStream::connect(&s).unwrap();
    send_message(
        &raw_svc,
        Message::new(
            Kind::Request,
            1,
            "hello",
            json!({"id": "com.albox.system.svc"}),
        )
        .with_to(albox_ipc::broker::BROKER_ID),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let _ = recv_message(
        &raw_svc,
        MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();

    for op_name in ["get_fd", "no_fd"] {
        let raw_svc_c = raw_svc.try_clone().unwrap();
        let op_owned = op_name.to_owned();
        let srv_err = std::thread::spawn(move || {
            let req = recv_message(
                &raw_svc_c,
                MAX_REPLY_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap()
            .message;
            let (fd_a, mut fd_b) = UnixStream::pair().unwrap();
            let mut err_msg = Message::new(
                Kind::Error,
                req.id,
                &op_owned,
                json!({"code": "boom", "message": "x"}),
            );
            err_msg.fd = true;
            send_message(
                &raw_svc_c,
                err_msg,
                MAX_REPLY_LEN,
                Some(fd_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(fd_a);
            assert_peer_eof(&mut fd_b);
        });
        let err_r = cli
            .request_with_fd(
                "com.albox.system.svc",
                op_name,
                json!({}),
                Duration::from_secs(1),
            )
            .unwrap_err();
        assert!(
            matches!(err_r, Error::Remote { ref code, .. } if code == "fd_not_allowed"),
            "expected fd_not_allowed on {op_name}, got {err_r:?}"
        );
        assert_eq!(b.pending_len(), 0);
        srv_err.join().unwrap();
    }
    drop(raw_svc);

    // 4. Unmatched reply with fd + Kind::Request with fd + Kind::Event with fd via raw root stream.
    let raw = UnixStream::connect(&s).unwrap();
    send_message(
        &raw,
        Message::new(Kind::Request, 1, "hello", json!({"id": "root"}))
            .with_to(albox_ipc::broker::BROKER_ID),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let _ = recv_message(&raw, MAX_REPLY_LEN, Deadline::after(Duration::from_secs(1))).unwrap();

    let (ev_a, mut ev_b) = UnixStream::pair().unwrap();
    let mut ev = Message::new(Kind::Event, 777, "ev", json!({})).with_to("com.albox.system.client");
    ev.fd = true;
    send_message(
        &raw,
        ev,
        MAX_REPLY_LEN,
        Some(ev_a.as_fd()),
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    drop(ev_a);
    assert_peer_eof(&mut ev_b);

    let (unm_a, mut unm_b) = UnixStream::pair().unwrap();
    let mut unm = Message::new(Kind::Reply, 9999, "get_fd", json!({}));
    unm.fd = true;
    send_message(
        &raw,
        unm,
        MAX_REPLY_LEN,
        Some(unm_a.as_fd()),
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    drop(unm_a);
    assert_peer_eof(&mut unm_b);

    let (rq_a, mut rq_b) = UnixStream::pair().unwrap();
    let mut rq =
        Message::new(Kind::Request, 42, "get_fd", json!({})).with_to("com.albox.system.svc");
    rq.fd = true;
    send_message(
        &raw,
        rq,
        MAX_REQUEST_LEN,
        Some(rq_a.as_fd()),
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    drop(rq_a);
    let rq_err = recv_message(&raw, MAX_REPLY_LEN, Deadline::after(Duration::from_secs(1)))
        .unwrap()
        .message;
    assert_eq!(rq_err.kind, Kind::Error);
    assert_eq!(rq_err.payload["code"].as_str(), Some("fd_not_allowed"));
    assert_peer_eof(&mut rq_b);
    let notes = b.drop_notes();
    assert!(
        notes.iter().any(|n| n.contains("drop request_fd")),
        "expected request_fd drop note, got {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("drop non_request_fd from=root id=777")),
        "expected event non_request_fd drop note for id=777, got {notes:?}"
    );

    drop(cli);
    drop(raw);
    b.shutdown();

    // 5. Policy off refuses matched reply fd.
    let mut cfg_off = BrokerConfig::new(&s, &d);
    cfg_off.root_uid = uid;
    cfg_off.trusted_owner = uid;
    let b_off = Broker::start(cfg_off).unwrap();
    let mut svc = connect(&s, "com.albox.system.svc", Duration::from_secs(1)).unwrap();
    let mut cli = connect(&s, "com.albox.system.client", Duration::from_secs(1)).unwrap();
    let srv_off = std::thread::spawn(move || {
        let req = svc.recv(Duration::from_secs(1)).unwrap();
        let (a, mut b_end) = UnixStream::pair().unwrap();
        svc.reply_with_fd(&req, json!({}), Some(a.as_fd())).unwrap();
        drop(a);
        assert_peer_eof(&mut b_end);
    });
    let err_off = cli
        .request_with_fd(
            "com.albox.system.svc",
            "get_fd",
            json!({}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(err_off, Error::Remote { ref code, .. } if code == "fd_not_allowed"));
    assert_eq!(b_off.pending_len(), 0);
    srv_off.join().unwrap();
    drop(cli);
    b_off.shutdown();

    let _ = fs::remove_dir_all(&d);
    println!("BROKER_REPLY_FD_PATHS PASS");
}

#[test]
fn reply_fd_siocoutq_limit_and_busy_receiver() {
    use albox_ipc::{recv_message, MAX_REPLY_LEN};
    use std::os::fd::AsFd;
    let (s, d) = base("reply-fd-limit");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.svc", &exe, uid);
    identity_file(&d, "com.albox.system.client", &exe, uid);
    let (iface_dir, acl_dir) = write_policy_for_fd_tests(&d, uid);

    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    cfg.interface_dir = Some(iface_dir);
    cfg.acl_dir = Some(acl_dir);
    let b = Broker::start(cfg).unwrap();

    // Busy-reading receiver succeeds on 20 consecutive reply_fd = true replies.
    let mut svc = connect(&s, "com.albox.system.svc", Duration::from_secs(1)).unwrap();
    let mut cli = connect(&s, "com.albox.system.client", Duration::from_secs(1)).unwrap();
    let srv = std::thread::spawn(move || {
        for _ in 0..20 {
            let req = svc.recv(Duration::from_secs(1)).unwrap();
            let (a, _b) = UnixStream::pair().unwrap();
            svc.reply_with_fd(&req, json!({}), Some(a.as_fd())).unwrap();
        }
        svc
    });
    for _ in 0..20 {
        let got = cli
            .request_with_fd(
                "com.albox.system.svc",
                "get_fd",
                json!({}),
                Duration::from_secs(1),
            )
            .unwrap();
        assert!(got.fd.is_some());
    }
    let mut svc = srv.join().unwrap();
    drop(cli);

    // Non-reading caller with pipelined big replies triggers TIOCOUTQ fd_limit.
    let raw = UnixStream::connect(&s).unwrap();
    send_message(
        &raw,
        Message::new(
            Kind::Request,
            1,
            "hello",
            json!({"id": "com.albox.system.client"}),
        )
        .with_to(albox_ipc::broker::BROKER_ID),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    let _ = recv_message(&raw, MAX_REPLY_LEN, Deadline::after(Duration::from_secs(1))).unwrap();

    for i in 10..30u64 {
        send_message(
            &raw,
            Message::new(Kind::Request, i, "get_fd", json!({})).with_to("com.albox.system.svc"),
            MAX_REQUEST_LEN,
            None,
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
    }
    let big = "x".repeat(2048);
    let mut saw_eof = false;
    for _ in 10..30u64 {
        let req = svc.recv(Duration::from_secs(1)).unwrap();
        let (a, mut b_end) = UnixStream::pair().unwrap();
        svc.reply_with_fd(&req, json!({"pad": big}), Some(a.as_fd()))
            .unwrap();
        drop(a);
        b_end
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut buf = [0u8; 1];
        if matches!(std::io::Read::read(&mut b_end, &mut buf), Ok(0)) {
            saw_eof = true;
        }
    }
    assert!(saw_eof, "expected at least one fd closed by TIOCOUTQ");
    let mut saw_fd_limit = false;
    for _ in 10..30u64 {
        let r = recv_message(&raw, MAX_REPLY_LEN, Deadline::after(Duration::from_secs(1)))
            .unwrap()
            .message;
        if r.kind == Kind::Error && r.payload["code"].as_str() == Some("fd_limit") {
            saw_fd_limit = true;
        }
    }
    assert!(saw_fd_limit, "expected fd_limit error reply");
    assert!(
        b.drop_notes().iter().any(|n| n.contains("drop fd_limit")),
        "expected fd_limit drop note"
    );
    drop(svc);
    drop(raw);
    b.shutdown();
    let _ = fs::remove_dir_all(&d);
    println!("BROKER_REPLY_FD_LIMIT PASS");
}

#[test]
fn watch_peer_and_peer_state_lifecycle_and_cleanup() {
    let (s, d) = base("watch-peer");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity_file(&d, "com.albox.system.watcher", &exe, uid);
    identity_file(&d, "com.albox.system.target", &exe, uid);

    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    let b = Broker::start(cfg).unwrap();

    let mut watcher = connect(&s, "com.albox.system.watcher", Duration::from_secs(1)).unwrap();

    // Absent target -> { present: false, instance_id: 0 }.
    let r = watcher
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "com.albox.system.target"}),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(r.payload, json!({"present": false, "instance_id": 0}));

    // Target binds -> peer_state { id, present: true, instance_id: i1 }.
    let target1 = connect(&s, "com.albox.system.target", Duration::from_secs(1)).unwrap();
    let ev1 = watcher.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(ev1.kind, Kind::Event);
    assert_eq!(ev1.op, "peer_state");
    assert_eq!(ev1.from.as_deref(), Some(albox_ipc::broker::BROKER_ID));
    let i1 = ev1.payload["instance_id"].as_u64().unwrap();
    assert!(i1 >= 1);
    assert_eq!(ev1.payload["present"], json!(true));
    assert_eq!(ev1.payload["id"], json!("com.albox.system.target"));

    // Duplicate watch_peer is idempotent.
    let dup = watcher
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "com.albox.system.target"}),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(dup.payload, json!({"present": true, "instance_id": i1}));

    // Target disconnects -> peer_state { id, present: false, instance_id: i1 }.
    drop(target1);
    let ev2 = watcher.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(ev2.op, "peer_state");
    assert_eq!(
        ev2.payload,
        json!({"id": "com.albox.system.target", "present": false, "instance_id": i1})
    );

    // Target rebinds -> instance_id strictly increases.
    let target2 = connect(&s, "com.albox.system.target", Duration::from_secs(1)).unwrap();
    let ev3 = watcher.recv(Duration::from_secs(1)).unwrap();
    let i2 = ev3.payload["instance_id"].as_u64().unwrap();
    assert!(i2 > i1);
    assert_eq!(ev3.payload["present"], json!(true));
    drop(target2);
    let _ = watcher.recv(Duration::from_secs(1)).unwrap();

    // Cap: 64 distinct watched ids succeed; re-watch succeeds; 65th fails with too_many_pending.
    for i in 1..64 {
        let id = format!("com.albox.system.peer-{i}");
        watcher
            .request(
                albox_ipc::broker::BROKER_ID,
                "watch_peer",
                json!({"id": id}),
                Duration::from_secs(1),
            )
            .unwrap();
    }
    assert_eq!(b.watcher_count(), 64);
    watcher
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "com.albox.system.target"}),
            Duration::from_secs(1),
        )
        .unwrap();
    let over = watcher
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "com.albox.system.peer-64"}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(over, Error::Remote { ref code, .. } if code == "too_many_pending"));

    // Invalid id returns bad_envelope.
    let bad = watcher
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "bad"}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(bad, Error::Remote { ref code, .. } if code == "bad_envelope"));

    // Watcher disconnect cleans up watchers.
    drop(watcher);
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while b.watcher_count() != 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(b.watcher_count(), 0);

    // Pre-hello watch_peer closes the peer.
    let pre = UnixStream::connect(&s).unwrap();
    send_message(
        &pre,
        Message::new(
            Kind::Request,
            1,
            "watch_peer",
            json!({"id": "com.albox.system.target"}),
        )
        .with_to(albox_ipc::broker::BROKER_ID),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    pre.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut pre_buf = [0u8; 1];
    assert_eq!(
        std::io::Read::read(&mut (&pre), &mut pre_buf).unwrap(),
        0,
        "pre-hello watch_peer must close peer"
    );

    // App caller sending watch_peer gets permission_denied.
    identity_file(&d, "com.albox.system.dispatcher", &exe, uid);
    b.shutdown();
    let mut cfg_app = BrokerConfig::new(&s, &d);
    cfg_app.root_uid = uid;
    cfg_app.trusted_owner = uid;
    let b_app = Broker::start(cfg_app).unwrap();
    let mut disp = connect(&s, "com.albox.system.dispatcher", Duration::from_secs(1)).unwrap();
    let disp_th = std::thread::spawn(move || {
        let req = disp.recv(Duration::from_secs(1)).unwrap();
        let pid = req.payload["pid"].as_i64().unwrap() as i32;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let st: u64 = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        disp.reply(
            &req,
            json!({"app_id": "com.albox.app.demo", "start_time": st}),
        )
        .unwrap();
        // Second app hello: reply with an attached fd -> broker drops fd and refuses hello.
        let req2 = disp.recv(Duration::from_secs(1)).unwrap();
        let (fd_a, mut fd_b) = UnixStream::pair().unwrap();
        disp.reply_with_fd(
            &req2,
            json!({"app_id": "com.albox.app.demo", "start_time": st}),
            Some(std::os::fd::AsFd::as_fd(&fd_a)),
        )
        .unwrap();
        drop(fd_a);
        assert_peer_eof(&mut fd_b);
    });
    let mut app = connect(&s, "com.albox.app.demo", Duration::from_secs(1)).unwrap();
    let app_err = app
        .request(
            albox_ipc::broker::BROKER_ID,
            "watch_peer",
            json!({"id": "com.albox.system.target"}),
            Duration::from_secs(1),
        )
        .unwrap_err();
    assert!(matches!(app_err, Error::Remote { ref code, .. } if code == "permission_denied"));
    drop(app);
    let app_fd_err = match connect(&s, "com.albox.app.demo", Duration::from_secs(1)) {
        Err(e) => e,
        Ok(_) => panic!("expected identity_refused when dispatcher replies with fd"),
    };
    assert!(matches!(app_fd_err, Error::Remote { ref code, .. } if code == "identity_refused"));
    disp_th.join().unwrap();
    b_app.shutdown();
    let _ = fs::remove_dir_all(&d);
    println!("BROKER_WATCH_PEER PASS");
}

#[test]
fn reply_fd_dead_caller_closes_only_caller() {
    use albox_ipc::{recv_message, MAX_REPLY_LEN};
    use std::os::fd::AsFd;
    let (s, d) = base("reply-fd-dead-caller");
    let _ = fs::remove_file(&s);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    for id in [
        "com.albox.system.svc",
        "com.albox.system.client",
        "com.albox.system.watcher",
    ] {
        identity_file(&d, id, &exe, uid);
    }
    let (i, a) = write_policy_for_fd_tests(&d, uid);
    let mut cfg = BrokerConfig::new(&s, &d);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    cfg.interface_dir = Some(i);
    cfg.acl_dir = Some(a);
    let b = Broker::start(cfg).unwrap();
    let t = Duration::from_secs(1);
    let mut svc = connect(&s, "com.albox.system.svc", t).unwrap();
    let mut w = connect(&s, "com.albox.system.watcher", t).unwrap();
    let raw = UnixStream::connect(&s).unwrap();
    send_message(
        &raw,
        Message::new(
            Kind::Request,
            1,
            "hello",
            json!({"id": "com.albox.system.client"}),
        )
        .with_to(albox_ipc::broker::BROKER_ID),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(t),
    )
    .unwrap();
    recv_message(&raw, MAX_REPLY_LEN, Deadline::after(t)).unwrap();
    w.request(
        albox_ipc::broker::BROKER_ID,
        "watch_peer",
        json!({"id": "com.albox.system.client"}),
        t,
    )
    .unwrap();
    send_message(
        &raw,
        Message::new(Kind::Request, 2, "get_fd", json!({})).with_to("com.albox.system.svc"),
        MAX_REQUEST_LEN,
        None,
        Deadline::after(t),
    )
    .unwrap();
    let req = svc.recv(t).unwrap();
    raw.shutdown(std::net::Shutdown::Read).unwrap();
    let (x, mut y) = UnixStream::pair().unwrap();
    svc.reply_with_fd(&req, json!({}), Some(x.as_fd())).unwrap();
    drop(x);
    assert_peer_eof(&mut y);
    let ev = w.recv(t).expect("caller must be closed");
    assert_eq!(ev.payload["present"], json!(false));
    b.shutdown();
    let _ = fs::remove_dir_all(&d);
    println!("BROKER_REPLY_FD_DEAD_CALLER PASS");
}
