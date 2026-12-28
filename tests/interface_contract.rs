use albox_ipc::broker::{Broker, BrokerConfig, BrokerOp, BROKER_ID};
use albox_ipc::{recv_message, send_message, Deadline, Kind, Message, MAX_REPLY_LEN, MAX_REQUEST_LEN};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfaceFile {
    schema: u32,
    service: String,
    version: u32,
    #[allow(dead_code)]
    summary: Option<String>,
    #[serde(default)]
    requests: BTreeMap<String, RequestSpec>,
    #[serde(default)]
    events: BTreeMap<String, EventSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSpec {
    #[allow(dead_code)]
    summary: Option<String>,
    #[allow(dead_code)]
    auth_note: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    strict_request: bool,
    #[serde(default)]
    errors: Vec<String>,
    #[serde(default)]
    payload: BTreeMap<String, FieldSpec>,
    #[serde(default)]
    reply: BTreeMap<String, FieldSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSpec {
    #[allow(dead_code)]
    summary: Option<String>,
    subscribed_via: String,
    #[serde(default = "default_true")]
    wrapped: bool,
    payload: BTreeMap<String, FieldSpec>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldSpec {
    #[serde(rename = "type")]
    ty: String,
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    required: bool,
    items: Option<ArrayItems>,
    fields: Option<BTreeMap<String, FieldSpec>>,
    discriminator: Option<String>,
    variants: Option<BTreeMap<String, BTreeMap<String, FieldSpec>>>,
    #[allow(dead_code)]
    summary: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ArrayItems {
    Scalar(String),
    Object {
        #[serde(rename = "type")]
        ty: String,
        fields: BTreeMap<String, FieldSpec>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AclFile {
    schema: u32,
    service: String,
    #[serde(default)]
    requests: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    events: BTreeMap<String, EventAcl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventAcl {
    to: Vec<String>,
}

fn is_valid_op_or_code(s: &str, max_len: Option<usize>) -> bool {
    if s.is_empty() {
        return false;
    }
    if let Some(max) = max_len {
        if s.len() > max {
            return false;
        }
    }
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

fn is_valid_concrete_id(s: &str, prefix: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    let Some(name) = s.strip_prefix(prefix) else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn is_valid_service_id(s: &str) -> bool {
    is_valid_concrete_id(s, "com.albox.system.")
}

fn is_valid_pattern(s: &str) -> bool {
    matches!(
        s,
        "any" | "root" | "com.albox.system.*" | "com.albox.app.*"
    ) || is_valid_concrete_id(s, "com.albox.system.")
        || is_valid_concrete_id(s, "com.albox.app.")
}

fn is_valid_scalar_type(s: &str) -> bool {
    matches!(s, "string" | "int" | "uint" | "bool" | "object" | "array" | "any")
}

fn validate_field(name: &str, spec: &FieldSpec) {
    assert!(
        is_valid_scalar_type(&spec.ty),
        "field {name}: invalid type {:?}",
        spec.ty
    );
    match spec.ty.as_str() {
        "array" => {
            let items = spec
                .items
                .as_ref()
                .unwrap_or_else(|| panic!("field {name}: array requires items"));
            match items {
                ArrayItems::Scalar(s) => assert!(
                    is_valid_scalar_type(s),
                    "field {name}: invalid array item scalar type {s:?}"
                ),
                ArrayItems::Object { ty, fields } => {
                    assert_eq!(ty, "object", "field {name}: array object items must have type = \"object\"");
                    for (k, v) in fields {
                        validate_field(&format!("{name}[].{k}"), v);
                    }
                }
            }
            assert!(spec.fields.is_none(), "field {name}: array cannot have fields");
            assert!(
                spec.discriminator.is_none(),
                "field {name}: array cannot have discriminator"
            );
            assert!(
                spec.variants.is_none(),
                "field {name}: array cannot have variants"
            );
        }
        "object" => {
            assert!(spec.items.is_none(), "field {name}: object cannot have items");
            if let Some(fields) = &spec.fields {
                for (k, v) in fields {
                    validate_field(&format!("{name}.{k}"), v);
                }
            }
            if let Some(variants) = &spec.variants {
                assert!(
                    spec.discriminator.is_some(),
                    "field {name}: variants requires discriminator"
                );
                for (tag, vfields) in variants {
                    for (k, v) in vfields {
                        validate_field(&format!("{name}<{tag}>.{k}"), v);
                    }
                }
            }
        }
        _ => {
            assert!(spec.items.is_none(), "field {name}: non-array cannot have items");
            assert!(spec.fields.is_none(), "field {name}: non-object cannot have fields");
            assert!(
                spec.discriminator.is_none(),
                "field {name}: non-object cannot have discriminator"
            );
            assert!(
                spec.variants.is_none(),
                "field {name}: non-object cannot have variants"
            );
        }
    }
}

fn validate_interface(iface: &InterfaceFile) {
    assert_eq!(iface.schema, 1, "interface schema must be 1");
    assert!(iface.version >= 1, "interface version must be >= 1");
    assert!(
        is_valid_service_id(&iface.service),
        "invalid service id {:?}",
        iface.service
    );
    for (op, req) in &iface.requests {
        assert!(
            is_valid_op_or_code(op, Some(64)),
            "invalid request op {op:?}"
        );
        for err in &req.errors {
            assert!(
                is_valid_op_or_code(err, None),
                "invalid error code {err:?} in request {op}"
            );
        }
        for (k, v) in &req.payload {
            validate_field(&format!("requests.{op}.payload.{k}"), v);
        }
        for (k, v) in &req.reply {
            validate_field(&format!("requests.{op}.reply.{k}"), v);
        }
    }
    for (op, ev) in &iface.events {
        assert!(
            is_valid_op_or_code(op, Some(64)),
            "invalid event op {op:?}"
        );
        assert!(
            iface.requests.contains_key(&ev.subscribed_via),
            "event {op}: subscribed_via {:?} missing from requests",
            ev.subscribed_via
        );
        for (k, v) in &ev.payload {
            validate_field(&format!("events.{op}.payload.{k}"), v);
        }
        if ev.wrapped {
            let keys: BTreeSet<&str> = ev.payload.keys().map(String::as_str).collect();
            let expected: BTreeSet<&str> = ["epoch", "seq", "data"].into_iter().collect();
            assert_eq!(
                keys, expected,
                "wrapped event {op} payload must have exact keys epoch, seq, data"
            );
            assert_eq!(ev.payload["epoch"].ty, "uint", "event {op}: epoch must be uint");
            assert_eq!(ev.payload["seq"].ty, "uint", "event {op}: seq must be uint");
        }
    }
}

fn validate_pattern_list(ctx: &str, patterns: &[String]) {
    assert!(!patterns.is_empty(), "{ctx}: pattern list must be non-empty");
    let mut seen = BTreeSet::new();
    for p in patterns {
        assert!(is_valid_pattern(p), "{ctx}: invalid pattern {p:?}");
        assert!(seen.insert(p.as_str()), "{ctx}: duplicate pattern {p:?}");
    }
}

fn validate_acl(acl: &AclFile) {
    assert_eq!(acl.schema, 1, "acl schema must be 1");
    assert!(
        is_valid_service_id(&acl.service),
        "invalid service id {:?}",
        acl.service
    );
    for (op, callers) in &acl.requests {
        assert!(
            is_valid_op_or_code(op, Some(64)),
            "invalid acl request op {op:?}"
        );
        validate_pattern_list(&format!("acl.requests.{op}"), callers);
    }
    for (op, ev) in &acl.events {
        assert!(
            is_valid_op_or_code(op, Some(64)),
            "invalid acl event op {op:?}"
        );
        validate_pattern_list(&format!("acl.events.{op}.to"), &ev.to);
    }
}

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
            let iface: InterfaceFile =
                toml::from_str(fence).expect("doc interface fence must satisfy schema");
            validate_interface(&iface);
            iface_fences += 1;
        } else {
            let acl: AclFile = toml::from_str(fence).expect("doc ACL fence must satisfy schema");
            validate_acl(&acl);
            acl_fences += 1;
        }
    }
    assert!(iface_fences >= 1, "expected at least one interface TOML fence");
    assert!(acl_fences >= 1, "expected at least one ACL TOML fence");

    let broker_toml = include_str!("../files/albox-ipc/com.albox.system.ipc-broker.interface.toml");
    let broker_iface: InterfaceFile =
        toml::from_str(broker_toml).expect("broker interface TOML must satisfy schema");
    validate_interface(&broker_iface);
    assert_eq!(broker_iface.service, BROKER_ID);
    assert!(broker_iface.events.is_empty());

    let acl_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("files/albox-ipc/com.albox.system.ipc-broker.acl.toml");
    assert!(!acl_path.exists(), "broker must not ship an ACL file");

    let declared_ops: BTreeSet<&str> = broker_iface.requests.keys().map(String::as_str).collect();
    let enum_ops: BTreeSet<&str> = BrokerOp::ALL.iter().map(|op| op.as_str()).collect();
    assert_eq!(declared_ops, enum_ops, "declared ops must match BrokerOp::ALL");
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

    // 4. Post-hello request to BROKER_ID must return unknown_op.
    send_raw(
        &root_stream,
        Message::new(Kind::Request, 4, BrokerOp::Hello.as_str(), json!({})).with_to(BROKER_ID),
    );
    let post_err = recv_raw(&root_stream);
    assert_eq!(post_err.kind, Kind::Error);
    assert_eq!(post_err.payload["code"].as_str(), Some("unknown_op"));

    drop(root_stream);
    broker.shutdown();
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_dir_all(&ident_dir);

    println!("INTERFACE_BROKER_CONTRACT PASS");
}
