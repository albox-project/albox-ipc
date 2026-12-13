use albox_ipc::*;
use serde_json::json;
use std::process::Command;
use std::time::Duration;

fn ctl() -> Command {
    Command::new(std::env::var_os("ALBOXCTL_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_alboxctl").into()))
}

fn sock(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("albox-ipc-ctl-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn help_lists_usage() {
    let out = ctl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("--socket") && text.contains("OP [JSON_PAYLOAD]"));
}

#[test]
fn request_reply_against_test_server() {
    let path = sock("ok");
    let server = Server::bind(&path, Duration::from_secs(2)).unwrap();
    let h = std::thread::spawn(move || {
        let conn = server.accept(Duration::from_secs(5)).unwrap();
        let req = conn.receive().unwrap().message;
        assert_eq!(req.op, "status");
        assert_eq!(req.payload, json!({"verbose": true}));
        conn.reply(req.id, "status", json!({"up": true}), None)
            .unwrap();
        // second connection: error reply
        let conn = server.accept(Duration::from_secs(5)).unwrap();
        let req = conn.receive().unwrap().message;
        conn.reply_error(req.id, &req.op, "denied", "nope").unwrap();
        // third: events after the reply
        let conn = server.accept(Duration::from_secs(5)).unwrap();
        let req = conn.receive().unwrap().message;
        conn.reply(req.id, "sub", json!(null), None).unwrap();
        conn.send_event("tick", json!(1)).unwrap();
        conn.send_event("tick", json!(2)).unwrap();
    });
    let out = ctl()
        .arg("--socket")
        .arg(&path)
        .args(["status", r#"{"verbose":true}"#])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let reply: Message = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (reply.kind, reply.payload),
        (Kind::Reply, json!({"up": true}))
    );

    let out = ctl().arg("--socket").arg(&path).arg("x").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("denied"));

    let out = ctl()
        .arg("--socket")
        .arg(&path)
        .args(["--watch", "--timeout", "500", "sub"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 3);
    h.join().unwrap();
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn failures_exit_nonzero() {
    // nonexistent socket
    let out = ctl()
        .args(["--socket", "/nonexistent/x.sock", "ping"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    // malformed reply
    let path = sock("bad");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let h = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf);
        let body = b"not json";
        s.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        s.write_all(body).unwrap();
    });
    let out = ctl()
        .arg("--socket")
        .arg(&path)
        .arg("ping")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("malformed"));
    h.join().unwrap();
    std::fs::remove_file(&path).unwrap();
    // bad usage
    assert!(!ctl().arg("ping").output().unwrap().status.success());
}
