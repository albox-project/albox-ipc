use albox_ipc::broker::{Broker, BrokerConfig, BROKER_ID};
use albox_ipc::{BusClient, Kind, Message};
use albox_ipc_codegen_fixtures::{broker_fixture, fixture};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn with_from(mut msg: Message, from: &str) -> Message {
    msg.from = Some(from.to_owned());
    msg
}

fn temp_paths(tag: &str) -> (PathBuf, PathBuf) {
    let n = format!("{}-{tag}", std::process::id());
    (
        std::env::temp_dir().join(format!("albox-codegen-fixture-{n}.sock")),
        std::env::temp_dir().join(format!("albox-codegen-fixture-ident-{n}")),
    )
}

fn write_identity(dir: &std::path::Path, id: &str) {
    let exe = std::env::current_exe().unwrap();
    let uid = unsafe { libc::getuid() };
    let path = dir.join(format!("{id}.toml"));
    let body = format!("id = \"{id}\"\nexe = \"{}\"\nuid = {uid}\n", exe.display());
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn fixture_parse_request_and_serde_shapes() {
    use fixture::*;

    // strict_request = true accepts exact object
    let ok = Message::new(
        Kind::Request,
        1,
        "strict_set",
        json!({ "name": "a", "count": -3, "enabled": true, "type": "t" }),
    );
    assert!(matches!(
        parse_request(&ok),
        Ok(FixtureRequest::StrictSet(StrictSetPayload {
            ref name,
            count: -3,
            enabled: true,
            ref r#type,
        })) if name == "a" && r#type == "t"
    ));

    // strict_request = true rejects extra key, array, null, scalar, wrong type
    for bad in [
        json!({ "name": "a", "count": 1, "enabled": true, "type": "t", "extra": 1 }),
        json!(["com.albox.app.x"]),
        json!([123]),
        json!(null),
        json!("str"),
        json!({ "name": "a", "count": "nope", "enabled": true, "type": "t" }),
    ] {
        let msg = Message::new(Kind::Request, 2, "strict_set", bad);
        assert!(matches!(
            parse_request(&msg),
            Err(ParseError::BadRequest(_))
        ));
    }

    // strict_request = false with empty payload accepts {}, null, scalar, array
    for ok_val in [json!({}), json!(null), json!(42), json!(["extra"])] {
        let msg = Message::new(Kind::Request, 3, "list", ok_val);
        assert!(matches!(
            parse_request(&msg),
            Ok(FixtureRequest::List(ListPayload {}))
        ));
    }

    // strict_request = false with non-empty payload accepts extra keys, rejects array/null/scalar
    let ok_get = Message::new(
        Kind::Request,
        4,
        "get",
        json!({ "keys": ["k1"], "extra": true }),
    );
    assert!(matches!(
        parse_request(&ok_get),
        Ok(FixtureRequest::Get(GetPayload { ref keys, hint: None })) if keys == &vec!["k1".to_owned()]
    ));
    for bad in [json!(["k"]), json!(null), json!("str")] {
        let msg = Message::new(Kind::Request, 5, "get", bad);
        assert!(matches!(
            parse_request(&msg),
            Err(ParseError::BadRequest(_))
        ));
    }

    // Unknown op
    let unknown = Message::new(Kind::Request, 6, "no_such_op", json!({}));
    assert_eq!(parse_request(&unknown), Err(ParseError::UnknownOp));

    // Event parsing: wrong kind, wrong from, unknown op -> None
    let wrong_kind = with_from(
        Message::new(
            Kind::Request,
            7,
            "state_gap",
            json!({ "epoch": 1, "seq": 2 }),
        ),
        SERVICE_ID,
    );
    assert!(parse_event(&wrong_kind).is_none());

    let wrong_from = with_from(
        Message::new(Kind::Event, 8, "state_gap", json!({ "epoch": 1, "seq": 2 })),
        "com.albox.system.spoof",
    );
    assert!(parse_event(&wrong_from).is_none());

    let unknown_ev = with_from(Message::new(Kind::Event, 9, "nope", json!({})), SERVICE_ID);
    assert!(parse_event(&unknown_ev).is_none());

    // Discriminated variant round-trip (non-empty + empty unit variant + unknown tag)
    let ev_updated = with_from(
        Message::new(
            Kind::Event,
            10,
            "state_changed",
            json!({
                "epoch": 1,
                "seq": 2,
                "data": { "kind": "app_updated", "type": "pkg", "code": -5 }
            }),
        ),
        SERVICE_ID,
    );
    assert!(matches!(
        parse_event(&ev_updated),
        Some(Ok(FixtureEventPayload::StateChanged(StateChangedEvent {
            epoch: 1,
            seq: 2,
            data: StateChangedData::AppUpdated { ref r#type, code: -5 },
        }))) if r#type == "pkg"
    ));

    let ev_cleared = with_from(
        Message::new(
            Kind::Event,
            11,
            "state_changed",
            json!({
                "epoch": 1,
                "seq": 3,
                "data": { "kind": "apps_changed" }
            }),
        ),
        SERVICE_ID,
    );
    assert!(matches!(
        parse_event(&ev_cleared),
        Some(Ok(FixtureEventPayload::StateChanged(StateChangedEvent {
            epoch: 1,
            seq: 3,
            data: StateChangedData::AppsChanged,
        })))
    ));

    let ev_bad_tag = with_from(
        Message::new(
            Kind::Event,
            12,
            "state_changed",
            json!({
                "epoch": 1,
                "seq": 4,
                "data": { "kind": "unknown_variant" }
            }),
        ),
        SERVICE_ID,
    );
    assert!(matches!(parse_event(&ev_bad_tag), Some(Err(_))));

    // Wrapped plain-fields event
    let ev_changed = with_from(
        Message::new(
            Kind::Event,
            13,
            "changed",
            json!({ "epoch": 2, "seq": 9, "data": { "key": "k", "value": 123, "revision": 7 } }),
        ),
        SERVICE_ID,
    );
    assert!(matches!(
        parse_event(&ev_changed),
        Some(Ok(FixtureEventPayload::Changed(ChangedEvent {
            epoch: 2,
            seq: 9,
            data: ChangedData { ref key, ref value, revision: 7 },
        }))) if key == "k" && value == &json!(123)
    ));

    // Bare event
    let ev_gap = with_from(
        Message::new(
            Kind::Event,
            14,
            "state_gap",
            json!({ "epoch": 5, "seq": 10 }),
        ),
        SERVICE_ID,
    );
    assert!(matches!(
        parse_event(&ev_gap),
        Some(Ok(FixtureEventPayload::StateGap(StateGapEvent {
            epoch: 5,
            seq: 10
        })))
    ));
}

#[test]
fn broker_fixture_compiles_and_dispatches() {
    use broker_fixture::*;

    struct Srv;
    impl IpcBrokerServer for Srv {
        fn hello(
            &mut self,
            _ctx: &RequestContext<'_>,
            payload: HelloPayload,
        ) -> Result<HelloReply, ServiceError> {
            assert_eq!(payload.id, "root");
            Ok(HelloReply { id: payload.id })
        }

        fn watch_peer(
            &mut self,
            _ctx: &RequestContext<'_>,
            payload: WatchPeerPayload,
        ) -> Result<WatchPeerReply, ServiceError> {
            assert_eq!(payload.id, "com.albox.system.demo");
            Ok(WatchPeerReply {
                present: false,
                instance_id: 0,
            })
        }
    }

    let ok = Message::new(
        Kind::Request,
        1,
        "hello",
        json!({ "id": "root", "extra": 1 }),
    );
    let parsed = parse_request(&ok).unwrap();
    let ctx = RequestContext {
        from: "root",
        msg_id: 1,
    };
    let val = dispatch_parsed(&mut Srv, &ctx, parsed).unwrap();
    assert_eq!(val, json!({ "id": "root" }));

    let bad = Message::new(Kind::Request, 2, "hello", json!(["root"]));
    assert!(matches!(
        parse_request(&bad),
        Err(ParseError::BadRequest(_))
    ));

    assert_eq!(SERVICE_ID, BROKER_ID);
    assert_eq!(IpcBrokerOp::ALL.len(), 2);
}

#[test]
fn fixture_client_and_server_over_broker() {
    use fixture::*;

    struct Srv;
    impl FixtureServer for Srv {
        fn strict_set(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: StrictSetPayload,
        ) -> Result<StrictSetReply, ServiceError> {
            Ok(StrictSetReply { ok: true })
        }

        fn strict_empty(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: StrictEmptyPayload,
        ) -> Result<StrictEmptyReply, ServiceError> {
            Ok(StrictEmptyReply { ok: true })
        }

        fn list(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: ListPayload,
        ) -> Result<ListReply, ServiceError> {
            Ok(ListReply {
                meta: ListReplyMeta {
                    version: 1,
                    note: None,
                },
                raw: serde_json::Map::new(),
                tags: vec!["a".to_owned()],
                rows: vec![ListReplyRowsItem {
                    key: "k".to_owned(),
                    value: Some(json!(1)),
                    r#type: "int".to_owned(),
                }],
            })
        }

        fn get(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: GetPayload,
        ) -> Result<GetReply, ServiceError> {
            Ok(GetReply {
                found: true,
                value: Some(json!("v")),
            })
        }

        fn subscribe(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: SubscribePayload,
        ) -> Result<SubscribeReply, ServiceError> {
            Ok(SubscribeReply { epoch: 1 })
        }

        fn large(
            &mut self,
            _ctx: &RequestContext<'_>,
            _payload: LargePayload,
        ) -> Result<LargeReply, ServiceError> {
            Ok(LargeReply { ok: true })
        }
    }

    let (sock, ident_dir) = temp_paths("bus");
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_dir_all(&ident_dir);
    fs::create_dir_all(&ident_dir).unwrap();
    write_identity(&ident_dir, SERVICE_ID);

    let uid = unsafe { libc::getuid() };
    let mut cfg = BrokerConfig::new(&sock, &ident_dir);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    let broker = Broker::start(cfg).unwrap();

    let mut bus = BusClient::connect(&sock, SERVICE_ID, Duration::from_secs(2), uid).unwrap();
    let srv_thread = thread::spawn(move || {
        let req1 = bus.recv(Duration::from_secs(2)).unwrap();
        let reply1 = dispatch_request(&mut Srv, &req1).unwrap();
        bus.reply(&req1, reply1).unwrap();
        let req2 = bus.recv(Duration::from_secs(2)).unwrap();
        let reply2 = dispatch_request(&mut Srv, &req2).unwrap();
        bus.reply(&req2, reply2).unwrap();
        send_changed(
            &mut bus,
            "root",
            &ChangedEvent {
                epoch: 3,
                seq: 7,
                data: ChangedData {
                    key: "k".to_owned(),
                    value: json!("v"),
                    revision: 4,
                },
            },
        )
        .unwrap();
        send_state_gap(&mut bus, "root", &StateGapEvent { epoch: 3, seq: 8 }).unwrap();
    });

    let mut client_bus = BusClient::connect(&sock, "root", Duration::from_secs(2), uid).unwrap();
    let mut client = FixtureClient::new(&mut client_bus);
    let reply = client
        .strict_set(
            &StrictSetPayload {
                name: "x".to_owned(),
                count: 1,
                enabled: true,
                r#type: "demo".to_owned(),
            },
            Duration::from_secs(2),
        )
        .unwrap();
    assert!(reply.ok);

    let list_reply = client
        .list(&ListPayload {}, Duration::from_secs(2))
        .unwrap();
    let list_json = serde_json::to_value(&list_reply).unwrap();
    assert!(
        list_json["meta"].get("note").is_none(),
        "None must be omitted"
    );
    assert_eq!(list_json["rows"][0]["type"], json!("int"));
    assert_eq!(list_reply.rows[0].r#type, "int");

    let ev1 = client_bus.recv(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        parse_event(&ev1),
        Some(Ok(FixtureEventPayload::Changed(ChangedEvent {
            epoch: 3,
            seq: 7,
            data: ChangedData { ref key, ref value, revision: 4 },
        }))) if key == "k" && value == &json!("v")
    ));

    let ev2 = client_bus.recv(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        parse_event(&ev2),
        Some(Ok(FixtureEventPayload::StateGap(StateGapEvent {
            epoch: 3,
            seq: 8
        })))
    ));

    srv_thread.join().unwrap();
    drop(client_bus);
    broker.shutdown();
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_dir_all(&ident_dir);
}
