use albox_ipc::*;
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn dl() -> Deadline {
    Deadline::after(Duration::from_secs(2))
}

fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().unwrap()
}

fn raw_frame(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn recv_req(s: &UnixStream) -> Result<Received> {
    recv_message(s, MAX_REQUEST_LEN, dl())
}

#[test]
fn round_trip_and_unknown_minor_fields() {
    let (a, b) = pair();
    let msg = Message::new(Kind::Request, 7, "ping", json!({"x": [1, 2]}));
    send_message(&a, msg.clone(), MAX_REQUEST_LEN, None, dl()).unwrap();
    assert_eq!(recv_req(&b).unwrap().message, msg);

    let body = br#"{"version":{"major":1,"minor":9},"id":1,"kind":"request","op":"x","payload":null,"future":{"k":1}}"#;
    a.try_clone().unwrap().write_all(&raw_frame(body)).unwrap();
    let got = recv_req(&b).unwrap().message;
    assert_eq!(got.extra["future"], json!({"k": 1}));
    // and it is preserved on re-encode
    assert!(String::from_utf8(encode(&got).unwrap())
        .unwrap()
        .contains("\"future\""));
}

#[test]
fn bad_version_malformed_and_missing_fields() {
    let (mut a, b) = pair();
    for (body, want) in [
        (&br#"{"version":{"major":2,"minor":0},"id":1,"kind":"request","op":"x","payload":null}"#[..], "major"),
        (&br#"{"version":{"major":1,"minor":0},"id":1,"kind":"request","op":"x"}"#[..], "malformed"),
        (&br#"{"version":{"major":1,"minor":0},"id":1,"kind":"bogus","op":"x","payload":1}"#[..], "malformed"),
        (&br#"{"id":1}"#[..], "malformed"),
        (&b"not json"[..], "malformed"),
        (&b"[1,2,3]"[..], "malformed"),
        (&[0xff, 0xfe, 0x00][..], "malformed"),
    ] {
        a.write_all(&raw_frame(body)).unwrap();
        match (recv_req(&b), want) {
            (Err(Error::UnsupportedMajor(2)), "major") => {}
            (Err(Error::Malformed(_)), "malformed") => {}
            (other, _) => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn frame_limits() {
    // Oversize is rejected from the 4-byte prefix alone: no body is ever sent.
    let (mut a, b) = pair();
    a.write_all(&((MAX_REQUEST_LEN as u32 + 1).to_le_bytes()))
        .unwrap();
    assert!(
        matches!(recv_req(&b), Err(Error::Oversize { len, max }) if len == 4097 && max == 4096)
    );
    // Client-side cap is 64 KiB.
    let (mut a, b) = pair();
    a.write_all(&((MAX_REPLY_LEN as u32 + 1).to_le_bytes()))
        .unwrap();
    assert!(matches!(
        recv_message(&b, MAX_REPLY_LEN, dl()),
        Err(Error::Oversize { .. })
    ));
    // Exactly at the cap is fine; one over is refused at send time.
    let (a, b) = pair();
    let pad = "a".repeat(MAX_REQUEST_LEN);
    let big = Message::new(Kind::Request, 1, "x", json!(pad));
    assert!(matches!(
        send_message(&a, big, MAX_REQUEST_LEN, None, dl()),
        Err(Error::Oversize { .. })
    ));
    let ok = Message::new(Kind::Request, 1, "x", json!("a".repeat(3000)));
    send_message(&a, ok, MAX_REQUEST_LEN, None, dl()).unwrap();
    recv_req(&b).unwrap();
    // Zero length.
    let (mut a, b) = pair();
    a.write_all(&0u32.to_le_bytes()).unwrap();
    assert!(matches!(recv_req(&b), Err(Error::ZeroLength)));
    // Truncated prefix, truncated body, clean close.
    let (mut a, b) = pair();
    a.write_all(&[5, 0]).unwrap();
    drop(a);
    assert!(matches!(recv_req(&b), Err(Error::Truncated)));
    let (mut a, b) = pair();
    a.write_all(&[10, 0, 0, 0, b'{']).unwrap();
    drop(a);
    assert!(matches!(recv_req(&b), Err(Error::Truncated)));
    let (a, b) = pair();
    drop(a);
    assert!(matches!(recv_req(&b), Err(Error::Closed)));
    println!("IPC_FRAME_LIMIT PASS");
}

#[test]
fn deadline_covers_partial_frames() {
    let (mut a, b) = pair();
    a.write_all(&[20, 0]).unwrap(); // partial prefix, peer stays open
    let t = Instant::now();
    let r = recv_message(
        &b,
        MAX_REQUEST_LEN,
        Deadline::after(Duration::from_millis(200)),
    );
    assert!(matches!(r, Err(Error::Timeout)));
    assert!(t.elapsed() < Duration::from_secs(1));
    // Trickling bytes does not reset the single deadline.
    let (a, b) = pair();
    let h = std::thread::spawn(move || {
        let mut a = a;
        a.write_all(&[100, 0, 0, 0]).unwrap();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(25));
            if a.write_all(b"x").is_err() {
                break;
            }
        }
    });
    let t = Instant::now();
    let r = recv_message(
        &b,
        MAX_REQUEST_LEN,
        Deadline::after(Duration::from_millis(300)),
    );
    assert!(matches!(r, Err(Error::Timeout)));
    assert!(t.elapsed() < Duration::from_millis(900));
    drop(b);
    h.join().unwrap();
}

#[test]
fn hostile_bytes_never_panic() {
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..300 {
        let (mut a, b) = pair();
        let mut junk = Vec::new();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let n = (x % 64) as usize;
        for i in 0..n {
            junk.push((x >> (i % 8 * 8)) as u8 ^ i as u8);
        }
        if x.is_multiple_of(2) {
            let mut framed = raw_frame(&junk);
            framed.truncate(framed.len().saturating_sub((x % 3) as usize));
            junk = framed;
        }
        let _ = a.write_all(&junk);
        drop(a);
        let _ = recv_message(
            &b,
            MAX_REQUEST_LEN,
            Deadline::after(Duration::from_millis(200)),
        );
    }
}

#[test]
fn client_matches_ids_and_kinds() {
    let (c, s) = pair();
    let mut client = Client::from_stream(c, Duration::from_secs(2));
    let h = std::thread::spawn(move || {
        let conn = Connection::new(s, Duration::from_secs(2)).unwrap();
        let req = conn.receive().unwrap().message;
        assert_eq!(req.op, "echo");
        conn.reply(req.id, "echo", req.payload, None).unwrap();
        let req = conn.receive().unwrap().message;
        conn.reply(req.id + 100, "echo", Value::Null, None).unwrap(); // wrong id
        let req = conn.receive().unwrap().message;
        conn.send_event("e", Value::Null).unwrap(); // wrong kind for a reply
        let _ = req;
        let req = conn.receive().unwrap().message;
        conn.reply_error(req.id, "x", "denied", "no").unwrap();
    });
    let r = client.request("echo", json!({"a": 1})).unwrap();
    assert_eq!(r.message.payload, json!({"a": 1}));
    assert!(matches!(
        client.request("echo", Value::Null),
        Err(Error::IdMismatch { .. })
    ));
    assert!(matches!(
        client.request("echo", Value::Null),
        Err(Error::UnexpectedKind(Kind::Event))
    ));
    let r = client.request("x", Value::Null).unwrap();
    assert_eq!(r.message.kind, Kind::Error);
    assert_eq!(r.message.payload["code"], "denied");
    h.join().unwrap();
}

#[test]
fn connect_to_missing_socket_fails() {
    assert!(Client::connect("/nonexistent/albox.sock", Duration::from_secs(1)).is_err());
}

#[test]
fn subscription_gap_and_resnapshot() {
    let mut log = EventLog::new(1, 3);
    let mut cur = log.head(); // snapshot at seq 0
    for i in 1..=3 {
        let ev = log.push(json!(i));
        cur.apply(&ev).unwrap();
    }
    assert_eq!(log.since(Cursor { epoch: 1, seq: 1 }).unwrap().len(), 2);
    // Overflow: cap 3, push 3 more; a subscriber stuck at seq 3 is fine, one at 1 is not.
    for i in 4..=6 {
        log.push(json!(i));
    }
    assert_eq!(log.since(cur).unwrap().len(), 3);
    let gap = log.since(Cursor { epoch: 1, seq: 1 }).unwrap_err();
    assert_eq!(gap, Gap { epoch: 1, seq: 6 });
    // Missed event on the subscriber side is detected too.
    let skipped = Event {
        epoch: 1,
        seq: 5,
        data: Value::Null,
    };
    assert!(cur.apply(&skipped).is_err());
    // New epoch (publisher restart) forces resnapshot.
    let log2 = EventLog::new(2, 3);
    assert_eq!(log2.since(cur).unwrap_err(), Gap { epoch: 2, seq: 0 });
    // After resnapshot from head the stream resumes.
    cur = log.head();
    let ev = log.push(json!(7));
    cur.apply(&ev).unwrap();
    println!("IPC_SUBSCRIBE_GAP PASS");
}
