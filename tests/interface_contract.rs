use albox_ipc::broker::{Broker, BrokerConfig, BrokerOp, BROKER_ID};
use albox_ipc::{
    recv_message, send_message, Deadline, Kind, Message, MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use albox_ipc_codegen::schema::{parse_acl, parse_interface, FieldSpec};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn extract_toml_fences(md: &str) -> Vec<String> {
    let mut fences = Vec::new();
    let mut in_toml = false;
    let mut buf = String::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !in_toml {
            if trimmed == "```toml" {
                in_toml = true;
                buf.clear();
            }
        } else if trimmed == "```" {
            fences.push(buf.clone());
            in_toml = false;
        } else {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    assert!(!in_toml, "unclosed ```toml fence in docs/interfaces.md");
    fences
}

fn check_value_type(ty: &str, val: &Value) -> bool {
    match ty {
        "string" => val.is_string(),
        "int" => val.is_i64(),
        "uint" => val.is_u64(),
        "bool" => val.is_boolean(),
        "object" => val.is_object(),
        "array" => val.is_array(),
        "any" => true,
        _ => false,
    }
}

fn assert_exact_object_shape(ctx: &str, val: &Value, fields: &BTreeMap<String, FieldSpec>) {
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("{ctx}: expected JSON object, got {val}"));
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = fields.keys().map(String::as_str).collect();
    assert_eq!(actual, expected, "{ctx}: key mismatch");
    for (k, spec) in fields {
        assert!(
            check_value_type(&spec.ty, &obj[k]),
            "{ctx}.{k}: expected type {}, got {}",
            spec.ty,
            obj[k]
        );
    }
}

fn temp_paths(tag: &str) -> (PathBuf, PathBuf) {
    let n = format!("{}-{tag}", std::process::id());
    (
        std::env::temp_dir().join(format!("albox-contract-{n}.sock")),
        std::env::temp_dir().join(format!("albox-contract-ident-{n}")),
    )
}

fn send_raw(stream: &UnixStream, msg: Message) {
    send_message(
        stream,
        msg,
        MAX_REQUEST_LEN,
        None,
        Deadline::after(Duration::from_secs(2)),
    )
    .unwrap();
}

fn recv_raw(stream: &UnixStream) -> Message {
    recv_message(
        stream,
        MAX_REPLY_LEN,
        Deadline::after(Duration::from_secs(2)),
    )
    .unwrap()
    .message
}

#[test]
fn interface_broker_contract() {
    let docs_md = include_str!("../docs/interfaces.md");
    let fences = extract_toml_fences(docs_md);
    let mut iface_fences = 0usize;
    let mut acl_fences = 0usize;
    for fence in &fences {
        let table: toml::Table = toml::from_str(fence).expect("doc TOML fence must parse");
        if table.contains_key("version") {
            parse_interface(fence, None).expect("doc interface fence must satisfy schema");
            iface_fences += 1;
        } else {
            parse_acl(fence, None).expect("doc ACL fence must satisfy schema");
            acl_fences += 1;
        }
    }
    assert!(
        iface_fences >= 1,
        "expected at least one interface TOML fence"
    );
    assert!(acl_fences >= 1, "expected at least one ACL TOML fence");

    let broker_toml = include_str!("../files/albox-ipc/com.albox.system.ipc-broker.interface.toml");
    let broker_iface = parse_interface(broker_toml, Some(BROKER_ID))
        .expect("broker interface TOML must satisfy schema");
    let peer_state = broker_iface
        .events
        .get("peer_state")
        .expect("broker interface must declare peer_state");
    assert!(!peer_state.wrapped);
    assert_eq!(peer_state.subscribed_via, "watch_peer");
    assert_exact_object_shape(
        "peer_state.payload",
        &json!({"id": "com.albox.system.demo", "present": true, "instance_id": 1}),
        &peer_state.payload,
    );
    let watch_spec = &broker_iface.requests[BrokerOp::WatchPeer.as_str()];
    let watch_errors: BTreeSet<&str> = watch_spec.errors.iter().map(String::as_str).collect();
    let expected_watch_errors: BTreeSet<&str> =
        ["bad_envelope", "permission_denied", "too_many_pending"]
            .into_iter()
            .collect();
    assert_eq!(watch_errors, expected_watch_errors);

    let acl_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("files/albox-ipc/com.albox.system.ipc-broker.acl.toml");
    assert!(!acl_path.exists(), "broker must not ship an ACL file");

    let declared_ops: BTreeSet<&str> = broker_iface.requests.keys().map(String::as_str).collect();
    let enum_ops: BTreeSet<&str> = BrokerOp::ALL.iter().map(|op| op.as_str()).collect();
    assert_eq!(
        declared_ops, enum_ops,
        "declared ops must match BrokerOp::ALL"
    );
    for op in BrokerOp::ALL {
        assert_eq!(BrokerOp::parse(op.as_str()), Some(*op));
    }
    assert_eq!(BrokerOp::parse("unknown"), None);

    let hello_spec = &broker_iface.requests[BrokerOp::Hello.as_str()];
    assert!(!hello_spec.strict_request);
    assert_exact_object_shape("hello.payload", &json!({"id": "root"}), &hello_spec.payload);

    let (sock, ident_dir) = temp_paths("broker");
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_dir_all(&ident_dir);
    fs::create_dir_all(&ident_dir).unwrap();

    let mut cfg = BrokerConfig::new(&sock, &ident_dir);
    cfg.root_uid = unsafe { libc::getuid() };
    cfg.trusted_owner = cfg.root_uid;
    let broker = Broker::start(cfg).unwrap();

    let mut exercised_errors = BTreeSet::new();

    // 1. Connect as root with an extra field (strict_request = false must accept it).
    let root_stream = UnixStream::connect(&sock).unwrap();
    send_raw(
        &root_stream,
        Message::new(
            Kind::Request,
            1,
            BrokerOp::Hello.as_str(),
            json!({"id": "root", "extra": 1}),
        )
        .with_to(BROKER_ID),
    );
    let reply = recv_raw(&root_stream);
    assert_eq!(reply.kind, Kind::Reply);
    assert_eq!(reply.op, BrokerOp::Hello.as_str());
    assert_eq!(reply.from.as_deref(), Some(BROKER_ID));
    assert_exact_object_shape("hello.reply", &reply.payload, &hello_spec.reply);

    // 2. While root is still open, a second hello for root must return id_in_use.
    let dup_stream = UnixStream::connect(&sock).unwrap();
    send_raw(
        &dup_stream,
        Message::new(
            Kind::Request,
            2,
            BrokerOp::Hello.as_str(),
            json!({"id": "root"}),
        )
        .with_to(BROKER_ID),
    );
    let dup_err = recv_raw(&dup_stream);
    assert_eq!(dup_err.kind, Kind::Error);
    let dup_code = dup_err.payload["code"].as_str().unwrap().to_owned();
    assert_eq!(dup_code, "id_in_use");
    exercised_errors.insert(dup_code);

    // 3. Unknown daemon id must return identity_refused.
    let bad_stream = UnixStream::connect(&sock).unwrap();
    send_raw(
        &bad_stream,
        Message::new(
            Kind::Request,
            3,
            BrokerOp::Hello.as_str(),
            json!({"id": "com.albox.system.nope"}),
        )
        .with_to(BROKER_ID),
    );
    let bad_err = recv_raw(&bad_stream);
    assert_eq!(bad_err.kind, Kind::Error);
    let bad_code = bad_err.payload["code"].as_str().unwrap().to_owned();
    assert_eq!(bad_code, "identity_refused");
    exercised_errors.insert(bad_code);

    let declared_errors: BTreeSet<String> = hello_spec.errors.iter().cloned().collect();
    assert_eq!(
        exercised_errors, declared_errors,
        "exercised errors must match declared [requests.hello].errors"
    );

    // 4. Post-hello request to BROKER_ID with hello must return unknown_op.
    send_raw(
        &root_stream,
        Message::new(Kind::Request, 4, BrokerOp::Hello.as_str(), json!({})).with_to(BROKER_ID),
    );
    let post_err = recv_raw(&root_stream);
    assert_eq!(post_err.kind, Kind::Error);
    assert_eq!(post_err.payload["code"].as_str(), Some("unknown_op"));

    // 5. watch_peer as root for absent target and invalid payload.
    send_raw(
        &root_stream,
        Message::new(
            Kind::Request,
            5,
            BrokerOp::WatchPeer.as_str(),
            json!({"id": "com.albox.system.absent"}),
        )
        .with_to(BROKER_ID),
    );
    let watch_reply = recv_raw(&root_stream);
    assert_eq!(watch_reply.kind, Kind::Reply);
    assert_eq!(watch_reply.from.as_deref(), Some(BROKER_ID));
    assert_eq!(
        watch_reply.payload,
        json!({"present": false, "instance_id": 0})
    );

    send_raw(
        &root_stream,
        Message::new(
            Kind::Request,
            6,
            BrokerOp::WatchPeer.as_str(),
            json!({"id": "not-valid"}),
        )
        .with_to(BROKER_ID),
    );
    let watch_bad = recv_raw(&root_stream);
    assert_eq!(watch_bad.kind, Kind::Error);
    assert_eq!(watch_bad.payload["code"].as_str(), Some("bad_envelope"));

    drop(root_stream);
    broker.shutdown();
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_dir_all(&ident_dir);

    println!("INTERFACE_BROKER_CONTRACT PASS");
}
