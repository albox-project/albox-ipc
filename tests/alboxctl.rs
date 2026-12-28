use albox_ipc::broker::{Broker, BrokerConfig};
use albox_ipc::*;
use serde_json::json;
use std::process::Command;
use std::time::Duration;

fn ctl() -> Command {
    Command::new(
        std::env::var_os("ALBOXCTL_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_alboxctl").into()),
    )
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
    assert!(
        text.contains("--socket")
            && text.contains("--bus")
            && text.contains("--broker-uid")
            && text.contains("--to")
            && text.contains("--as")
            && text.contains("OP [JSON_PAYLOAD]")
    );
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

#[test]
fn bus_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("albox-ctl-ident-{}", std::process::id()));
    let path = sock("bus");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    let ctl_exe = std::fs::canonicalize(
        std::env::var_os("ALBOXCTL_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_alboxctl").into()),
    )
    .unwrap();
    for (id, executable) in [
        ("com.albox.system.worker", exe),
        ("com.albox.system.ctl", ctl_exe),
    ] {
        let file = dir.join(format!("{id}.toml"));
        std::fs::write(
            &file,
            format!(
                "id = \"{id}\"\nexe = \"{}\"\nuid = {uid}\n",
                executable.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut config = BrokerConfig::new(&path, &dir);
    config.root_uid = uid;
    config.trusted_owner = uid;
    let broker = Broker::start(config).unwrap();
    let mut worker =
        BusClient::connect(&path, "com.albox.system.worker", Duration::from_secs(1), uid)
            .unwrap();
    let thread = std::thread::spawn(move || {
        let mut observed = Vec::new();
        for _ in 0..3 {
            let request = worker.recv(Duration::from_secs(5)).unwrap();
            observed.push(request.from.clone().unwrap());
            if request.op == "deny" {
                worker.reply_error(&request, "denied", "deny").unwrap();
            } else {
                worker.reply(&request, json!({"a":1})).unwrap();
            }
        }
        observed
    });
    let uid_arg = uid.to_string();
    let bin =
        std::env::var_os("ALBOXCTL_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_alboxctl").into());
    let out = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid_arg,
            "--to",
            "com.albox.system.worker",
            "ping",
            r#"{"a":1}"#,
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let reply: Message = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reply.from.as_deref(), Some("com.albox.system.worker"));
    let out = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid_arg,
            "--as",
            "com.albox.system.ctl",
            "--to",
            "com.albox.system.worker",
            "ping",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let out = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid_arg,
            "--to",
            "com.albox.system.worker",
            "deny",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("deny"));
    let out = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid_arg,
            "--to",
            "com.albox.system.nobody",
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("target_unavailable"));
    assert_eq!(
        thread.join().unwrap(),
        vec!["root", "com.albox.system.ctl", "root"]
    );
    let refused = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid_arg,
            "--as",
            "com.albox.app.demo",
            "--to",
            "com.albox.system.worker",
            "--timeout",
            "1000",
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("identity_refused"));
    let unreachable = ctl()
        .args(["--bus"])
        .arg(path.with_extension("missing"))
        .args([
            "--broker-uid",
            &uid_arg,
            "--to",
            "com.albox.system.worker",
            "--timeout",
            "1000",
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(unreachable.status.code(), Some(2), "{unreachable:?}");
    let wrong_uid = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            &uid.wrapping_add(1).to_string(),
            "--to",
            "com.albox.system.worker",
            "--timeout",
            "1000",
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(wrong_uid.status.code(), Some(2), "{wrong_uid:?}");
    assert!(String::from_utf8_lossy(&wrong_uid.stderr).contains("unexpected peer uid"));
    let missing_uid = ctl()
        .args(["--bus"])
        .arg(&path)
        .args(["--to", "com.albox.system.worker", "ping"])
        .output()
        .unwrap();
    assert_eq!(missing_uid.status.code(), Some(2), "{missing_uid:?}");
    assert!(
        String::from_utf8_lossy(&missing_uid.stderr).contains("--bus requires --broker-uid"),
        "{missing_uid:?}"
    );
    let bad_uid = ctl()
        .args(["--bus"])
        .arg(&path)
        .args([
            "--broker-uid",
            "not-a-uid",
            "--to",
            "com.albox.system.worker",
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_uid.status.code(), Some(2), "{bad_uid:?}");
    assert!(
        String::from_utf8_lossy(&bad_uid.stderr).contains("bad --broker-uid"),
        "{bad_uid:?}"
    );
    let socket_with_uid = ctl()
        .args([
            "--socket",
            "/tmp/x",
            "--broker-uid",
            &uid_arg,
            "ping",
        ])
        .output()
        .unwrap();
    assert_eq!(socket_with_uid.status.code(), Some(2), "{socket_with_uid:?}");
    assert!(
        String::from_utf8_lossy(&socket_with_uid.stderr).contains("require --bus"),
        "{socket_with_uid:?}"
    );
    assert_eq!(
        ctl()
            .args(["--bus"])
            .arg(&path)
            .args(["--broker-uid", &uid_arg, "ping"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        ctl()
            .args(["--bus"])
            .arg(&path)
            .args(["--socket", "/tmp/x", "--to", "x", "ping"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        ctl()
            .args(["--as", "x", "ping"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    drop(bin);
    broker.shutdown();
    let _ = std::fs::remove_dir_all(dir);
    println!("ALBOXCTL_BUS PASS");
}
