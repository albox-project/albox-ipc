use albox_ipc::*;
use std::io::{Read, Write};
use std::mem;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn dl() -> Deadline {
    Deadline::after(Duration::from_secs(2))
}

fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().unwrap()
}

fn pipe() -> (std::fs::File, std::fs::File) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    }
}

/// Hand-built frame carrying `n` fds (all the same pipe end), marker as given.
fn send_raw(s: &UnixStream, marker: bool, n: usize) {
    let body = format!(
        r#"{{"version":{{"major":1,"minor":0}},"id":1,"kind":"request","op":"x","payload":null,"fd":{marker}}}"#
    );
    let mut data = (body.len() as u32).to_le_bytes().to_vec();
    data.extend_from_slice(body.as_bytes());
    let (r, _w) = pipe();
    let fds = vec![r.as_raw_fd(); n];
    let mut ctrl = vec![0u64; 16];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut _,
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if n > 0 {
        unsafe {
            msg.msg_control = ctrl.as_mut_ptr() as *mut _;
            msg.msg_controllen = libc::CMSG_SPACE((4 * n) as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN((4 * n) as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(c) as *mut i32, n);
        }
    }
    assert_eq!(
        unsafe { libc::sendmsg(s.as_raw_fd(), &msg, 0) },
        data.len() as isize
    );
}

fn recv(s: &UnixStream) -> Result<Received> {
    recv_message(s, MAX_REQUEST_LEN, dl())
}

#[test]
fn peercred_over_real_listener() {
    let path = std::env::temp_dir().join(format!("albox-ipc-peer-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let server = Server::bind(&path, Duration::from_secs(2)).unwrap();
    let p = path.clone();
    let h = std::thread::spawn(move || Client::connect(&p, Duration::from_secs(2)).unwrap());
    let conn = server.accept(Duration::from_secs(2)).unwrap();
    let _client = h.join().unwrap();
    let me = PeerCred {
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        pid: std::process::id() as i32,
    };
    assert_eq!(conn.peer(), me);
    // The peer's own claim in JSON is irrelevant: identity is only from the kernel.
    assert_eq!(peer_credentials(&conn.stream().as_fd()).unwrap(), me);
    assert!(matches!(
        Server::bind(&path, Duration::from_secs(1)).err(),
        Some(Error::Io(_))
    ));
    std::fs::remove_file(&path).unwrap();
    println!("IPC_PEERCRED PASS");
}

#[test]
fn fd_count_rules() {
    // Valid: one fd passes data, arrives CLOEXEC, marker round-trips.
    let (a, b) = pair();
    let (mut r, mut w) = pipe();
    let msg = Message::new(Kind::Request, 1, "give", serde_json::Value::Null);
    send_message(&a, msg, MAX_REQUEST_LEN, Some(r.as_fd()), dl()).unwrap();
    drop(r.try_clone());
    let got = recv(&b).unwrap();
    assert!(got.message.fd);
    let fd: OwnedFd = got.fd.unwrap();
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert!(flags & libc::FD_CLOEXEC != 0);
    w.write_all(b"hi").unwrap();
    let mut f = std::fs::File::from(fd);
    let mut buf = [0u8; 2];
    f.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hi");
    let _ = &mut r;

    // Zero fds, marker false: fine.
    let (a, b) = pair();
    send_raw(&a, false, 0);
    let got = recv(&b).unwrap();
    assert!(got.fd.is_none() && !got.message.fd);

    // Two fds: refused, and the stream is not left holding them.
    let (a, b) = pair();
    send_raw(&a, true, 2);
    assert!(matches!(recv(&b), Err(Error::BadFdCount(2))));

    // Unexpected fd on a frame whose marker says none.
    let (a, b) = pair();
    send_raw(&a, false, 1);
    assert!(matches!(
        recv(&b),
        Err(Error::FdMismatch {
            marked: false,
            attached: true
        })
    ));

    // Marker set but no fd attached.
    let (a, b) = pair();
    send_raw(&a, true, 0);
    assert!(matches!(
        recv(&b),
        Err(Error::FdMismatch {
            marked: true,
            attached: false
        })
    ));

    // Too many fds for the control buffer: MSG_CTRUNC.
    let (a, b) = pair();
    send_raw(&a, true, 16);
    assert!(matches!(recv(&b), Err(Error::ControlTruncated)));
    println!("IPC_FD_COUNT PASS");
}

#[test]
fn server_reply_can_carry_fd() {
    let (c, s) = pair();
    let (r, _w) = pipe();
    let conn = Connection::new(s, Duration::from_secs(2)).unwrap();
    let mut client = Client::from_stream(c, Duration::from_secs(2));
    let h = std::thread::spawn(move || {
        let req = conn.receive().unwrap().message;
        conn.reply(req.id, "grant", serde_json::json!("ok"), Some(r.as_fd()))
            .unwrap();
    });
    let got = client.request("grant", serde_json::Value::Null).unwrap();
    assert!(got.fd.is_some() && got.message.fd);
    h.join().unwrap();
}
