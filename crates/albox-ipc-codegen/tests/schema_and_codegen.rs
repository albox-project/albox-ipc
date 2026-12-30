use albox_ipc_codegen::schema::{parse_acl, parse_interface, service_stem_from_path};
use albox_ipc_codegen::{generate_rust, output_filename, CodegenError};
use std::path::Path;

const VALID_MINIMAL: &str = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.ping]
errors = ["busy"]

[requests.ping.reply]
ok = { type = "bool" }
"#;

#[test]
fn valid_minimal_interface_generates_without_events() {
    let iface = parse_interface(VALID_MINIMAL, Some("com.albox.system.demo")).unwrap();
    let rust = generate_rust(&iface).unwrap();
    assert!(rust.contains("pub const SERVICE_ID: &str = \"com.albox.system.demo\";"));
    assert!(rust.contains("pub enum DemoOp"));
    assert!(rust.contains("pub trait DemoServer"));
    assert!(rust.contains("pub struct DemoClient<'a>"));
    assert!(!rust.contains("pub enum DemoEvent"));
    assert!(!rust.contains("pub fn parse_event"));
    assert_eq!(
        output_filename("com.albox.system.ipc-broker"),
        "com_albox_system_ipc_broker.rs"
    );
}

#[test]
fn stem_from_path_strips_interface_or_toml() {
    assert_eq!(
        service_stem_from_path(Path::new("/a/b/com.albox.system.demo.interface.toml")).unwrap(),
        "com.albox.system.demo"
    );
    assert_eq!(
        service_stem_from_path(Path::new("com.albox.system.demo.toml")).unwrap(),
        "com.albox.system.demo"
    );
    assert!(service_stem_from_path(Path::new("com.albox.system.demo.txt")).is_err());
    assert!(service_stem_from_path(Path::new("not-a-service.interface.toml")).is_err());
}

#[test]
fn t1052_unknown_key_in_array_object_items_is_rejected() {
    let valid = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.list]
[requests.list.reply]
items = { type = "array", items = { type = "object", fields = { id = { type = "string" } } } }
"#;
    let invalid = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.list]
[requests.list.reply]
items = { type = "array", items = { type = "object", bogus = 1, fields = { id = { type = "string" } } } }
"#;
    assert!(
        parse_interface(valid, None).is_ok(),
        "valid reply array items must pass"
    );
    assert!(
        parse_interface(invalid, None).is_err(),
        "bogus key in array items must fail"
    );
}

#[test]
fn reply_fd_defaults_false_accepts_true_and_rejects_non_bool() {
    let iface = parse_interface(VALID_MINIMAL, Some("com.albox.system.demo")).unwrap();
    assert!(!iface.requests["ping"].reply_fd);

    let with_true = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.ping]
reply_fd = true
"#;
    let iface_true = parse_interface(with_true, Some("com.albox.system.demo")).unwrap();
    assert!(iface_true.requests["ping"].reply_fd);

    let with_non_bool = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.ping]
reply_fd = "yes"
"#;
    assert!(parse_interface(with_non_bool, Some("com.albox.system.demo")).is_err());
}

#[test]
fn empty_requests_is_rejected() {
    let src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
"#;
    let err = parse_interface(src, None).unwrap_err();
    assert!(
        err.to_string().contains("at least one request"),
        "got: {err}"
    );
}

#[test]
fn nested_structured_object_in_request_payload_is_rejected() {
    let with_fields = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.set]
[requests.set.payload]
data = { type = "object", fields = { id = { type = "string" } } }
"#;
    let err = parse_interface(with_fields, None).unwrap_err();
    assert!(
        err.to_string().contains("requests.set.payload.data"),
        "got: {err}"
    );

    let with_variants = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.set]
[requests.set.payload]
data = { type = "object", discriminator = "kind", variants = { a = {} } }
"#;
    let err = parse_interface(with_variants, None).unwrap_err();
    assert!(
        err.to_string().contains("requests.set.payload.data"),
        "got: {err}"
    );

    let with_array_obj = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.set]
[requests.set.payload]
items = { type = "array", items = { type = "object", fields = { id = { type = "string" } } } }
"#;
    let err = parse_interface(with_array_obj, None).unwrap_err();
    assert!(
        err.to_string().contains("requests.set.payload.items"),
        "got: {err}"
    );
}

#[test]
fn array_of_array_scalar_is_rejected() {
    let src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.list]
[requests.list.reply]
matrix = { type = "array", items = "array" }
"#;
    assert!(parse_interface(src, None).is_err());
}

#[test]
fn negative_schema_cases() {
    // schema != 1
    assert!(parse_interface(&VALID_MINIMAL.replace("schema = 1", "schema = 2"), None).is_err());
    // version == 0
    assert!(parse_interface(&VALID_MINIMAL.replace("version = 1", "version = 0"), None).is_err());
    // stem mismatch
    assert!(parse_interface(VALID_MINIMAL, Some("com.albox.system.other")).is_err());
    // invalid service id
    assert!(parse_interface(
        &VALID_MINIMAL.replace("com.albox.system.demo", "com.albox.app.demo"),
        None
    )
    .is_err());
    // missing items on array
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "array" }
"#,
        None
    )
    .is_err());
    // items on non-array
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "string", items = "string" }
"#,
        None
    )
    .is_err());
    // fields + discriminator ambiguity
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", fields = { a = { type = "string" } }, discriminator = "k", variants = { v = {} } }
"#,
        None
    )
    .is_err());
    // variants without discriminator
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", variants = { v = {} } }
"#,
        None
    )
    .is_err());
    // discriminator without variants
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", discriminator = "k" }
"#,
        None
    )
    .is_err());
    // variant field equal to discriminator
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", discriminator = "kind", variants = { v = { kind = { type = "string" } } } }
"#,
        None
    )
    .is_err());
    // missing subscribed_via
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.ping]
[events.changed]
subscribed_via = "missing"
wrapped = false
[events.changed.payload]
epoch = { type = "uint" }
"#,
        None
    )
    .is_err());
    // wrapped event with wrong keys
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.sub]
[events.changed]
subscribed_via = "sub"
wrapped = true
[events.changed.payload]
epoch = { type = "uint" }
seq = { type = "uint" }
"#,
        None
    )
    .is_err());
    // wrapped event with non-uint epoch
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.sub]
[events.changed]
subscribed_via = "sub"
wrapped = true
[events.changed.payload]
epoch = { type = "string" }
seq = { type = "uint" }
data = { type = "any" }
"#,
        None
    )
    .is_err());
    // invalid op name (uppercase)
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.Ping]
"#,
        None
    )
    .is_err());
    // invalid error code
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.ping]
errors = ["Bad"]
"#,
        None
    )
    .is_err());
}

#[test]
fn identifier_validation_and_keyword_escaping() {
    for bad in [
        "_", "fooBar", "a__b", "1abc", "a-b", "self", "super", "crate",
    ] {
        let src = format!(
            r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.ping.payload]
"{bad}" = {{ type = "string" }}
"#
        );
        let iface = parse_interface(&src, None).unwrap();
        let err = generate_rust(&iface).unwrap_err();
        assert!(
            matches!(err, CodegenError::Ident(_)),
            "bad={bad}, got={err:?}"
        );
    }

    // `type` rawable keyword emits r#type with #[serde(rename = "type")].
    let src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.ping.payload]
type = { type = "string" }
"#;
    let iface = parse_interface(src, None).unwrap();
    let rust = generate_rust(&iface).unwrap();
    assert!(rust.contains("#[serde(rename = \"type\")]"));
    assert!(rust.contains("pub r#type: String,"));
}

#[test]
fn collisions_and_new_op_are_rejected() {
    // PascalCase op collision: foo_bar vs foo_bar_
    let src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.foo_bar]
[requests.foo_bar_]
"#;
    let iface = parse_interface(src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");

    // Request op named "new" collides with DemoClient::new
    let src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.new]
"#;
    let iface = parse_interface(src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");

    // Duplicate top-level type name: requests.a.reply.b_payload vs requests.a_reply_b -> AReplyBPayload
    let collision_src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
b_payload = { type = "object", fields = { x = { type = "string" } } }
[requests.a_reply_b]
"#;
    let iface = parse_interface(collision_src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");

    // Client type name collision: service com.albox.system.ping-reply + reply field `client` object
    let client_collision_src = r#"
schema = 1
service = "com.albox.system.ping-reply"
version = 1
[requests.ping.reply]
client = { type = "object", fields = { x = { type = "string" } } }
"#;
    let iface = parse_interface(client_collision_src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");

    // Variant tag PascalCase collision: a1 vs a_1
    let variant_collision_src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.ping.reply]
data = { type = "object", discriminator = "kind", variants = { a1 = {}, a_1 = {} } }
"#;
    let iface = parse_interface(variant_collision_src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");

    // Event op PascalCase collision: a1 vs a_1
    let event_collision_src = r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.sub]
[events.a1]
subscribed_via = "sub"
wrapped = false
[events.a1.payload]
x = { type = "uint" }
[events.a_1]
subscribed_via = "sub"
wrapped = false
[events.a_1.payload]
x = { type = "uint" }
"#;
    let iface = parse_interface(event_collision_src, None).unwrap();
    let err = generate_rust(&iface).unwrap_err();
    assert!(matches!(err, CodegenError::Collision(_)), "got={err:?}");
}

#[test]
fn remaining_schema_and_ident_guards() {
    // Invalid field type
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "float" }
"#,
        None
    )
    .is_err());
    // Array object items with type != "object"
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "array", items = { type = "string", fields = {} } }
"#,
        None
    )
    .is_err());
    // Array with fields / discriminator / variants
    for extra in [
        "fields = { a = { type = \"string\" } }",
        "discriminator = \"k\"",
        "variants = { v = {} }",
    ] {
        let src = format!(
            "schema = 1\nservice = \"com.albox.system.demo\"\nversion = 1\n[requests.a.reply]\nx = {{ type = \"array\", items = \"string\", {extra} }}\n"
        );
        assert!(parse_interface(&src, None).is_err(), "array extra={extra}");
    }
    // Object with items
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", items = "string" }
"#,
        None
    )
    .is_err());
    // Empty discriminator / empty variants
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", discriminator = "", variants = { v = {} } }
"#,
        None
    )
    .is_err());
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.a.reply]
x = { type = "object", discriminator = "k", variants = {} }
"#,
        None
    )
    .is_err());
    // Non-object with fields / discriminator / variants
    for extra in [
        "fields = { a = { type = \"string\" } }",
        "discriminator = \"k\"",
        "variants = { v = {} }",
    ] {
        let src = format!(
            "schema = 1\nservice = \"com.albox.system.demo\"\nversion = 1\n[requests.a.reply]\nx = {{ type = \"string\", {extra} }}\n"
        );
        assert!(parse_interface(&src, None).is_err(), "string extra={extra}");
    }
    // Invalid event op
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.sub]
[events.BadOp]
subscribed_via = "sub"
wrapped = false
[events.BadOp.payload]
x = { type = "uint" }
"#,
        None
    )
    .is_err());
    // Wrapped event with non-uint seq
    assert!(parse_interface(
        r#"
schema = 1
service = "com.albox.system.demo"
version = 1
[requests.sub]
[events.changed]
subscribed_via = "sub"
wrapped = true
[events.changed.payload]
epoch = { type = "uint" }
seq = { type = "string" }
data = { type = "any" }
"#,
        None
    )
    .is_err());
    // ACL schema != 1, invalid service id, invalid request op, invalid event op
    assert!(parse_acl("schema = 2\nservice = \"com.albox.system.demo\"\n", None).is_err());
    assert!(parse_acl("schema = 1\nservice = \"com.albox.app.demo\"\n", None).is_err());
    assert!(parse_acl(
        "schema = 1\nservice = \"com.albox.system.demo\"\n[requests]\nBadOp = [\"root\"]\n",
        None
    )
    .is_err());
    assert!(parse_acl(
        "schema = 1\nservice = \"com.albox.system.demo\"\n[events.BadOp]\nto = [\"root\"]\n",
        None
    )
    .is_err());
    // Bad or keyword variant tag & key "self_" -> "Self"
    for tag in ["BadTag", "self", "super", "self_"] {
        let src = format!(
            "schema = 1\nservice = \"com.albox.system.demo\"\nversion = 1\n[requests.a.reply]\nx = {{ type = \"object\", discriminator = \"kind\", variants = {{ \"{tag}\" = {{}} }} }}\n"
        );
        let iface = parse_interface(&src, None).unwrap();
        let err = generate_rust(&iface).unwrap_err();
        assert!(
            matches!(err, CodegenError::Ident(_)),
            "tag={tag}, got={err:?}"
        );
    }
    // Service prefix starting with a digit (com.albox.system.1abc)
    let digit_svc = parse_interface(
        "schema = 1\nservice = \"com.albox.system.1abc\"\nversion = 1\n[requests.ping]\n",
        None,
    )
    .unwrap();
    assert!(matches!(
        generate_rust(&digit_svc),
        Err(CodegenError::Ident(_))
    ));
    // Server trait name collision: service com.albox.system.ping-reply + reply field `server` object
    let server_collision = parse_interface(
        "schema = 1\nservice = \"com.albox.system.ping-reply\"\nversion = 1\n[requests.ping.reply]\nserver = { type = \"object\", fields = { x = { type = \"string\" } } }\n",
        None,
    )
    .unwrap();
    assert!(matches!(
        generate_rust(&server_collision),
        Err(CodegenError::Collision(_))
    ));
}

#[test]
fn acl_negative_and_positive_cases() {
    let valid = r#"
schema = 1
service = "com.albox.system.demo"

[requests]
list = ["any", "root", "com.albox.system.*", "com.albox.app.*", "com.albox.system.a", "com.albox.app.b"]

[events.changed]
to = ["com.albox.system.watcher"]
"#;
    assert!(parse_acl(valid, Some("com.albox.system.demo")).is_ok());
    assert!(parse_acl(valid, Some("com.albox.system.other")).is_err());

    // Reject unknown field `default`
    assert!(parse_acl(
        r#"
schema = 1
service = "com.albox.system.demo"
default = "allow"
"#,
        None
    )
    .is_err());

    // Reject empty list
    assert!(parse_acl(
        r#"
schema = 1
service = "com.albox.system.demo"
[requests]
list = []
"#,
        None
    )
    .is_err());

    // Reject duplicate pattern
    assert!(parse_acl(
        r#"
schema = 1
service = "com.albox.system.demo"
[requests]
list = ["root", "root"]
"#,
        None
    )
    .is_err());

    // Reject invalid patterns
    for bad in [
        "unbound",
        "com.albox.foo.bar",
        "com.albox.system.Bad",
        "com.albox.system.",
        "com.albox.system.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let src = format!(
            r#"
schema = 1
service = "com.albox.system.demo"
[requests]
list = ["{bad}"]
"#
        );
        assert!(parse_acl(&src, None).is_err(), "pattern {bad:?} must fail");
    }
}
