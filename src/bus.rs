use crate::{
    peer_credentials, recv_message, send_message, Deadline, Error, Kind, Message, Received, Result,
    MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

enum ConnectFailure {
    Fatal(Error),
    Retry(Error),
}

fn verify_broker_uid(stream: &UnixStream, expected_uid: u32) -> Result<()> {
    match peer_credentials(stream) {
        Ok(cred) if cred.uid != expected_uid => Err(Error::UnexpectedPeerUid {
            expected: expected_uid,
            got: cred.uid,
        }),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(()),
    }
}

fn try_connect_once(
    path: &Path,
    id: &str,
    expected_uid: u32,
    timeout: Duration,
) -> std::result::Result<BusClient, ConnectFailure> {
    let dl = Deadline::after(timeout);
    let stream = crate::client::connect_stream(path, dl).map_err(|e| match e {
        Error::PathTooLong => ConnectFailure::Fatal(e),
        other => ConnectFailure::Retry(other),
    })?;
    verify_broker_uid(&stream, expected_uid).map_err(ConnectFailure::Fatal)?;
    let hello = Message::new(Kind::Request, 1, "hello", json!({"id": id}))
        .with_to(crate::broker::BROKER_ID);
    send_message(&stream, hello, MAX_REQUEST_LEN, None, dl).map_err(ConnectFailure::Retry)?;
    let r = recv_message(&stream, MAX_REPLY_LEN, dl).map_err(ConnectFailure::Retry)?;
    match r.message.kind {
        Kind::Reply if r.message.id == 1 => Ok(BusClient {
            stream,
            id: id.to_owned(),
            next: 2,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        }),
        Kind::Reply => Err(ConnectFailure::Retry(Error::IdMismatch {
            expected: 1,
            got: r.message.id,
        })),
        Kind::Error => Err(ConnectFailure::Retry(remote(&r.message))),
        k => Err(ConnectFailure::Retry(Error::UnexpectedKind(k))),
    }
}

/// Bounded exponential backoff policy for [`ReconnectingBus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub connect_timeout: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
        }
    }
}

impl ReconnectPolicy {
    pub fn delay_for_attempt(&self, attempt: usize) -> Duration {
        let mut delay = self.initial_delay.min(self.max_delay);
        if delay.is_zero() || delay >= self.max_delay {
            return delay;
        }
        for _ in 0..attempt {
            delay = delay.saturating_mul(2).min(self.max_delay);
            if delay >= self.max_delay {
                break;
            }
        }
        delay
    }
}

/// Outcome of [`ReconnectingBus::ensure_connected`].
///
/// Callers must handle [`ConnectState::Backoff`] because `ensure_connected`
/// returns `Ok(ConnectState::Backoff(_))` while still disconnected.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectState {
    AlreadyConnected,
    Connected,
    Reconnected,
    Backoff(Duration),
}

/// Non-blocking single-attempt reconnecting wrapper around [`BusClient`].
pub struct ReconnectingBus {
    path: PathBuf,
    id: String,
    expected_uid: u32,
    policy: ReconnectPolicy,
    client: Option<BusClient>,
    generation: u64,
    failed_attempts: usize,
    last_failed_at: Option<Instant>,
    last_backoff: Duration,
}

impl ReconnectingBus {
    pub fn new(
        path: impl AsRef<Path>,
        id: impl Into<String>,
        expected_uid: u32,
        policy: ReconnectPolicy,
    ) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            id: id.into(),
            expected_uid,
            policy,
            client: None,
            generation: 0,
            failed_attempts: 0,
            last_failed_at: None,
            last_backoff: Duration::ZERO,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    pub fn is_connected(&self) -> bool {
        self.client.as_ref().is_some_and(|c| !c.closed)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn retry_after(&self) -> Option<Duration> {
        if self.is_connected() {
            return None;
        }
        let last = self.last_failed_at?;
        let rem = self.last_backoff.saturating_sub(last.elapsed());
        if rem.is_zero() {
            None
        } else {
            Some(rem)
        }
    }

    pub fn disconnect(&mut self) {
        if let Some(mut c) = self.client.take() {
            c.close();
        }
        self.failed_attempts = 0;
        self.last_failed_at = None;
        self.last_backoff = Duration::ZERO;
    }

    fn cleanup_if_closed(&mut self) {
        if self.client.as_ref().is_some_and(|c| c.closed) {
            self.disconnect();
        }
    }

    pub fn ensure_connected(&mut self) -> Result<ConnectState> {
        if self.client.as_ref().is_some_and(|c| c.closed) {
            self.disconnect();
        }
        if self.client.is_some() {
            return Ok(ConnectState::AlreadyConnected);
        }
        if let Some(last) = self.last_failed_at {
            let rem = self.last_backoff.saturating_sub(last.elapsed());
            if !rem.is_zero() {
                return Ok(ConnectState::Backoff(rem));
            }
        }
        match try_connect_once(
            &self.path,
            &self.id,
            self.expected_uid,
            self.policy.connect_timeout,
        ) {
            Ok(client) => {
                self.client = Some(client);
                self.failed_attempts = 0;
                self.last_failed_at = None;
                self.last_backoff = Duration::ZERO;
                self.generation = self.generation.wrapping_add(1);
                if self.generation == 1 {
                    Ok(ConnectState::Connected)
                } else {
                    Ok(ConnectState::Reconnected)
                }
            }
            Err(ConnectFailure::Fatal(err)) => Err(err),
            Err(ConnectFailure::Retry(err)) => {
                let delay = self.policy.delay_for_attempt(self.failed_attempts);
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                self.last_backoff = delay;
                self.last_failed_at = if delay.is_zero() {
                    None
                } else {
                    Some(Instant::now())
                };
                Err(err)
            }
        }
    }

    pub fn request_with_fd(
        &mut self,
        to: &str,
        op: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Received> {
        let res = match self.client.as_mut() {
            Some(c) => c.request_with_fd(to, op, payload, timeout),
            None => return Err(Error::Closed),
        };
        self.cleanup_if_closed();
        res
    }

    pub fn request(
        &mut self,
        to: &str,
        op: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Message> {
        let res = match self.client.as_mut() {
            Some(c) => c.request(to, op, payload, timeout),
            None => return Err(Error::Closed),
        };
        self.cleanup_if_closed();
        res
    }

    pub fn recv_received(&mut self, timeout: Duration) -> Result<(u64, Received)> {
        let res = match self.client.as_mut() {
            Some(c) => c.recv_received(timeout),
            None => return Err(Error::Closed),
        };
        self.cleanup_if_closed();
        res.map(|r| (self.generation, r))
    }

    pub fn recv(&mut self, timeout: Duration) -> Result<(u64, Message)> {
        let res = match self.client.as_mut() {
            Some(c) => c.recv(timeout),
            None => return Err(Error::Closed),
        };
        self.cleanup_if_closed();
        res.map(|m| (self.generation, m))
    }

    pub fn reply_with_fd(
        &mut self,
        req_generation: u64,
        req: &Message,
        payload: Value,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<()> {
        if self.client.is_none() || req_generation != self.generation {
            return Err(Error::Closed);
        }
        let res = self
            .client
            .as_mut()
            .unwrap()
            .reply_with_fd(req, payload, fd);
        self.cleanup_if_closed();
        res
    }

    pub fn reply(&mut self, req_generation: u64, req: &Message, payload: Value) -> Result<()> {
        self.reply_with_fd(req_generation, req, payload, None)
    }

    pub fn reply_error(
        &mut self,
        req_generation: u64,
        req: &Message,
        code: &str,
        msg: &str,
    ) -> Result<()> {
        if self.client.is_none() || req_generation != self.generation {
            return Err(Error::Closed);
        }
        let res = self.client.as_mut().unwrap().reply_error(req, code, msg);
        self.cleanup_if_closed();
        res
    }

    pub fn send_event(&mut self, to: &str, op: &str, payload: Value) -> Result<()> {
        let res = match self.client.as_mut() {
            Some(c) => c.send_event(to, op, payload),
            None => return Err(Error::Closed),
        };
        self.cleanup_if_closed();
        res
    }
}

pub struct BusClient {
    stream: UnixStream,
    id: String,
    next: u64,
    inbound: VecDeque<Received>,
    reader: crate::frame::FrameReader,
    closed: bool,
}
impl BusClient {
    pub fn connect(
        path: impl AsRef<Path>,
        id: impl Into<String>,
        wait: Duration,
        expected_uid: u32,
    ) -> Result<Self> {
        let id = id.into();
        let end = Instant::now() + wait;
        let mut last = Error::Closed;
        while Instant::now() < end {
            match try_connect_once(path.as_ref(), &id, expected_uid, Duration::from_secs(2)) {
                Ok(client) => return Ok(client),
                Err(ConnectFailure::Fatal(e)) => return Err(e),
                Err(ConnectFailure::Retry(e)) => last = e,
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(last)
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn request_with_fd(
        &mut self,
        to: &str,
        op: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Received> {
        self.ensure_open()?;
        let id = self.next;
        self.next += 1;
        let m = Message::new(Kind::Request, id, op, payload).with_to(to);
        if let Err(error) = send_message(
            &self.stream,
            m,
            MAX_REQUEST_LEN,
            None,
            Deadline::after(timeout),
        ) {
            self.close();
            return Err(error);
        }
        let dl = Deadline::after(timeout);
        loop {
            let r = self.receive(dl)?;
            let m = &r.message;
            if m.kind == Kind::Reply || m.kind == Kind::Error {
                if m.id == id
                    && ((m.kind == Kind::Error
                        && (m.from.as_deref() == Some(to)
                            || m.from.as_deref() == Some(crate::broker::BROKER_ID)))
                        || m.from.as_deref() == Some(to))
                {
                    if m.kind == Kind::Error {
                        let err = remote(m);
                        drop(r.fd);
                        return Err(err);
                    }
                    return Ok(r);
                } else {
                    drop(r.fd);
                    continue;
                }
            }
            self.queue(r)?
        }
    }
    pub fn request(
        &mut self,
        to: &str,
        op: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Message> {
        self.request_with_fd(to, op, payload, timeout)
            .and_then(expect_no_fd)
    }
    pub fn recv_received(&mut self, timeout: Duration) -> Result<Received> {
        self.ensure_open()?;
        if let Some(r) = self.inbound.pop_front() {
            return Ok(r);
        }
        self.receive(Deadline::after(timeout))
    }
    pub fn recv(&mut self, timeout: Duration) -> Result<Message> {
        self.recv_received(timeout).and_then(expect_no_fd)
    }
    fn queue(&mut self, r: Received) -> Result<()> {
        if self.inbound.len() >= 256 {
            self.close();
            return Err(Error::Closed);
        }
        self.inbound.push_back(r);
        Ok(())
    }
    fn receive(&mut self, deadline: Deadline) -> Result<Received> {
        self.ensure_open()?;
        let wait = deadline.remaining()?;
        match wait_readable(&self.stream, wait) {
            Ok(false) => return Err(Error::Timeout),
            Ok(true) => {}
            Err(error) => {
                self.close();
                return Err(error.into());
            }
        }
        match crate::frame::recv_message_with(
            &mut self.reader,
            &self.stream,
            MAX_REPLY_LEN,
            deadline,
        ) {
            Ok(got) => Ok(got),
            Err(Error::Timeout) => Err(Error::Timeout),
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }
    fn ensure_open(&self) -> Result<()> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn close(&mut self) {
        self.closed = true;
        self.inbound.clear();
        self.reader.clear();
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
    fn send_with_fd(
        &mut self,
        message: Message,
        max: usize,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<()> {
        self.ensure_open()?;
        match send_message(
            &self.stream,
            message,
            max,
            fd,
            Deadline::after(Duration::from_secs(1)),
        ) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }
    fn send(&mut self, message: Message, max: usize) -> Result<()> {
        self.send_with_fd(message, max, None)
    }
    pub fn reply_with_fd(
        &mut self,
        req: &Message,
        payload: Value,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<()> {
        let mut m = Message::new(Kind::Reply, req.id, &req.op, payload);
        m.to = req.from.clone();
        self.send_with_fd(m, MAX_REPLY_LEN, fd)
    }
    pub fn reply(&mut self, req: &Message, payload: Value) -> Result<()> {
        self.reply_with_fd(req, payload, None)
    }
    pub fn reply_error(&mut self, req: &Message, code: &str, msg: &str) -> Result<()> {
        let mut m = Message::new(
            Kind::Error,
            req.id,
            &req.op,
            json!({"code":code,"message":msg}),
        );
        m.to = req.from.clone();
        self.send(m, MAX_REPLY_LEN)
    }
    pub fn send_event(&mut self, to: &str, op: &str, payload: Value) -> Result<()> {
        let m = Message::new(Kind::Event, 0, op, payload).with_to(to);
        self.send(m, MAX_REPLY_LEN)
    }
}
fn expect_no_fd(r: Received) -> Result<Message> {
    if r.fd.is_some() {
        let marked = r.message.fd;
        drop(r.fd);
        return Err(Error::FdMismatch {
            marked,
            attached: true,
        });
    }
    Ok(r.message)
}

fn wait_readable(stream: &UnixStream, timeout: Duration) -> std::io::Result<bool> {
    let started = Instant::now();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Ok(false);
        }
        let remaining = timeout - elapsed;
        let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to one initialized pollfd and its fd is borrowed from stream.
        let result = unsafe { libc::poll(&mut pfd, 1, millis) };
        if result > 0 {
            return Ok(pfd.revents
                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                != 0);
        }
        if result == 0 {
            return Ok(false);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn remote(m: &Message) -> Error {
    Error::Remote {
        code: m
            .payload
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("remote_error")
            .to_owned(),
        message: m
            .payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    fn encode_frame(msg: &Message) -> Vec<u8> {
        let body = crate::encode(msg).unwrap();
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn partial_frame_timeout_resumes_on_same_connection() {
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let msg = Message::new(Kind::Event, 0, "ping", json!({"n": 1})).with_to("test");
        let frame = encode_frame(&msg);

        // Split mid-prefix.
        server_stream.write_all(&frame[..2]).unwrap();
        assert!(matches!(
            client.recv(Duration::from_millis(50)),
            Err(Error::Timeout)
        ));
        assert!(!client.closed);
        server_stream.write_all(&frame[2..]).unwrap();
        let got = client.recv(Duration::from_millis(500)).unwrap();
        assert_eq!(got, msg);
        assert!(!client.closed);

        // Split mid-body.
        let msg2 = Message::new(Kind::Event, 0, "pong", json!({"n": 2})).with_to("test");
        let frame2 = encode_frame(&msg2);
        server_stream.write_all(&frame2[..10]).unwrap();
        assert!(matches!(
            client.recv(Duration::from_millis(50)),
            Err(Error::Timeout)
        ));
        assert!(!client.closed);
        server_stream.write_all(&frame2[10..]).unwrap();
        let got2 = client.recv(Duration::from_millis(500)).unwrap();
        assert_eq!(got2, msg2);
        assert!(!client.closed);

        // Follow-up frame stays aligned on the same connection.
        let msg3 = Message::new(Kind::Event, 0, "done", json!({"n": 3})).with_to("test");
        let frame3 = encode_frame(&msg3);
        server_stream.write_all(&frame3).unwrap();
        let got3 = client.recv(Duration::from_millis(500)).unwrap();
        assert_eq!(got3, msg3);
        assert!(!client.closed);
    }

    #[test]
    fn partial_frame_preserves_fd_across_timeout() {
        use std::os::fd::AsFd;
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let (fd_a, _fd_b) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let mut msg = Message::new(Kind::Event, 0, "with_fd", json!({"ok": true})).with_to("test");
        msg.fd = true;
        let frame = encode_frame(&msg);

        crate::fd::send(&server_stream, &frame[..1], Some(fd_a.as_fd())).unwrap();
        assert!(matches!(
            client.recv(Duration::from_millis(50)),
            Err(Error::Timeout)
        ));
        assert!(!client.closed);

        server_stream.write_all(&frame[1..]).unwrap();
        let got = client.recv_received(Duration::from_millis(500)).unwrap();
        assert_eq!(got.message, msg);
        assert!(got.fd.is_some());
        assert!(!client.closed);
    }

    #[test]
    fn queued_event_preserves_fd_and_recv_rejects_it() {
        use std::io::Read;
        use std::os::fd::AsFd;
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let (ev_a, mut ev_b) = UnixStream::pair().unwrap();
        let mut ev = Message::new(Kind::Event, 0, "ev", json!({})).with_to("test");
        ev.fd = true;
        let (rep_a, mut rep_b) = UnixStream::pair().unwrap();
        let mut rep = Message::new(Kind::Reply, 1, "op", json!({"ok": true}));
        rep.from = Some("peer".into());
        rep.fd = true;
        let server = std::thread::spawn(move || {
            let _ = recv_message(
                &server_stream,
                MAX_REQUEST_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            send_message(
                &server_stream,
                ev,
                MAX_REPLY_LEN,
                Some(ev_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            send_message(
                &server_stream,
                rep,
                MAX_REPLY_LEN,
                Some(rep_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(ev_a);
            drop(rep_a);
            let _ = recv_message(
                &server_stream,
                MAX_REQUEST_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            let (ev2_a, mut ev2_b) = UnixStream::pair().unwrap();
            let mut ev2 = Message::new(Kind::Event, 0, "ev2", json!({})).with_to("test");
            ev2.fd = true;
            let mut rep2 = Message::new(Kind::Reply, 2, "op", json!({}));
            rep2.from = Some("peer".into());
            send_message(
                &server_stream,
                ev2,
                MAX_REPLY_LEN,
                Some(ev2_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            send_message(
                &server_stream,
                rep2,
                MAX_REPLY_LEN,
                None,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(ev2_a);
            ev2_b
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut b = [0u8; 1];
            assert_eq!(
                ev2_b.read(&mut b).unwrap(),
                0,
                "expected ev2 EOF after recv() drops queued fd"
            );

            let _ = recv_message(
                &server_stream,
                MAX_REQUEST_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            let (rep3_a, mut rep3_b) = UnixStream::pair().unwrap();
            let mut rep3 = Message::new(Kind::Reply, 3, "op", json!({}));
            rep3.from = Some("peer".into());
            rep3.fd = true;
            send_message(
                &server_stream,
                rep3,
                MAX_REPLY_LEN,
                Some(rep3_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(rep3_a);
            rep3_b
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            assert_eq!(
                rep3_b.read(&mut b).unwrap(),
                0,
                "expected rep3 EOF after request() drops fd"
            );
        });
        let got_rep = client
            .request_with_fd("peer", "op", json!({}), Duration::from_secs(1))
            .unwrap();
        assert!(got_rep.fd.is_some());
        drop(got_rep.fd);
        let mut buf = [0u8; 1];
        rep_b
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert_eq!(rep_b.read(&mut buf).unwrap(), 0);

        let got_ev = client.recv_received(Duration::from_millis(500)).unwrap();
        assert_eq!(got_ev.message.op, "ev");
        assert!(got_ev.fd.is_some());
        drop(got_ev.fd);
        ev_b.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert_eq!(ev_b.read(&mut buf).unwrap(), 0);

        client
            .request("peer", "op", json!({}), Duration::from_secs(1))
            .unwrap();
        let err = client.recv(Duration::from_millis(500)).unwrap_err();
        assert!(matches!(
            err,
            Error::FdMismatch {
                marked: true,
                attached: true
            }
        ));
        assert!(!client.closed);

        let err3 = client
            .request("peer", "op", json!({}), Duration::from_secs(1))
            .unwrap_err();
        assert!(matches!(
            err3,
            Error::FdMismatch {
                marked: true,
                attached: true
            }
        ));
        assert!(!client.closed);
        server.join().unwrap();
    }

    #[test]
    fn stale_reply_fd_is_discarded_not_queued() {
        use std::io::Read;
        use std::os::fd::AsFd;
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let (stale_a, mut stale_b) = UnixStream::pair().unwrap();
        let mut stale = Message::new(Kind::Reply, 999, "old", json!({}));
        stale.from = Some("peer".into());
        stale.fd = true;
        let (stale_err_a, mut stale_err_b) = UnixStream::pair().unwrap();
        let mut stale_err = Message::new(
            Kind::Error,
            998,
            "old",
            json!({"code": "x", "message": "y"}),
        );
        stale_err.from = Some("peer".into());
        stale_err.fd = true;
        let server = std::thread::spawn(move || {
            let _ = recv_message(
                &server_stream,
                MAX_REQUEST_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            send_message(
                &server_stream,
                stale,
                MAX_REPLY_LEN,
                Some(stale_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            send_message(
                &server_stream,
                stale_err,
                MAX_REPLY_LEN,
                Some(stale_err_a.as_fd()),
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(stale_a);
            drop(stale_err_a);
            let mut rep = Message::new(Kind::Reply, 1, "op", json!({"ok": true}));
            rep.from = Some("peer".into());
            send_message(
                &server_stream,
                rep,
                MAX_REPLY_LEN,
                None,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
        });
        let got = client
            .request("peer", "op", json!({}), Duration::from_secs(1))
            .unwrap();
        assert_eq!(got.id, 1);
        let mut buf = [0u8; 1];
        stale_b
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert_eq!(stale_b.read(&mut buf).unwrap(), 0);
        stale_err_b
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        assert_eq!(stale_err_b.read(&mut buf).unwrap(), 0);
        assert!(client.inbound.is_empty());
        assert!(client.recv_received(Duration::from_millis(50)).is_err());
        server.join().unwrap();
    }

    #[test]
    fn malformed_frame_makes_client_terminal() {
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let server = std::thread::spawn(move || {
            server_stream.write_all(&3u32.to_le_bytes()).unwrap();
            server_stream.write_all(b"bad").unwrap();
        });

        assert!(matches!(
            client.recv(Duration::from_secs(1)),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            client.recv(Duration::from_millis(100)),
            Err(Error::Closed)
        ));
        assert!(matches!(
            client.send_event("peer", "op", Value::Null),
            Err(Error::Closed)
        ));
        server.join().unwrap();
    }

    #[test]
    fn reconnect_policy_backoff_doubles_and_caps() {
        let p = ReconnectPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_millis(200),
            connect_timeout: Duration::from_secs(1),
        };
        assert_eq!(p.delay_for_attempt(0), Duration::from_millis(50));
        assert_eq!(p.delay_for_attempt(1), Duration::from_millis(100));
        assert_eq!(p.delay_for_attempt(2), Duration::from_millis(200));
        assert_eq!(p.delay_for_attempt(3), Duration::from_millis(200));
        assert_eq!(p.delay_for_attempt(usize::MAX), Duration::from_millis(200));

        let clamped = ReconnectPolicy {
            initial_delay: Duration::from_secs(5),
            max_delay: Duration::from_millis(200),
            connect_timeout: Duration::from_secs(1),
        };
        assert_eq!(clamped.delay_for_attempt(0), Duration::from_millis(200));
        assert_eq!(clamped.delay_for_attempt(5), Duration::from_millis(200));

        let zero_max = ReconnectPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::ZERO,
            connect_timeout: Duration::from_secs(1),
        };
        assert_eq!(zero_max.delay_for_attempt(0), Duration::ZERO);
        assert_eq!(zero_max.delay_for_attempt(usize::MAX), Duration::ZERO);

        let zero_init = ReconnectPolicy {
            initial_delay: Duration::ZERO,
            max_delay: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
        };
        assert_eq!(zero_init.delay_for_attempt(usize::MAX), Duration::ZERO);
    }

    #[test]
    fn reconnecting_bus_backoff_is_non_blocking_and_resets() {
        let path = std::env::temp_dir().join(format!("albox-abs-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(80),
            max_delay: Duration::from_millis(160),
            connect_timeout: Duration::from_millis(200),
        };
        let mut bus = ReconnectingBus::new(&path, "test", 0, policy);
        assert!(matches!(bus.ensure_connected(), Err(Error::Io(_))));
        let rem1 = bus.retry_after().unwrap();
        assert!(rem1 > Duration::ZERO && rem1 <= Duration::from_millis(80));

        let t0 = Instant::now();
        assert!(matches!(
            bus.ensure_connected(),
            Ok(ConnectState::Backoff(_))
        ));
        assert!(t0.elapsed() < Duration::from_millis(20));

        std::thread::sleep(rem1 + Duration::from_millis(5));
        assert!(matches!(bus.ensure_connected(), Err(Error::Io(_))));
        let rem2 = bus.retry_after().unwrap();
        assert!(rem2 > Duration::from_millis(80) && rem2 <= Duration::from_millis(160));

        bus.disconnect();
        assert!(bus.retry_after().is_none());

        let zero_policy = ReconnectPolicy {
            initial_delay: Duration::ZERO,
            max_delay: Duration::from_millis(100),
            connect_timeout: Duration::from_millis(200),
        };
        let mut zero_bus = ReconnectingBus::new(&path, "test", 0, zero_policy);
        assert!(matches!(zero_bus.ensure_connected(), Err(Error::Io(_))));
        assert!(zero_bus.retry_after().is_none());
    }

    #[test]
    fn bus_client_closed_distinguishes_idle_timeout_from_terminal() {
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        assert!(matches!(
            client.recv(Duration::from_millis(30)),
            Err(Error::Timeout)
        ));
        assert!(!client.closed);
        let msg = Message::new(Kind::Event, 0, "ev", json!({})).with_to("test");
        let frame = encode_frame(&msg);
        server_stream.write_all(&frame[..2]).unwrap();
        assert!(matches!(
            client.recv(Duration::from_millis(30)),
            Err(Error::Timeout)
        ));
        assert!(!client.closed);
        drop(server_stream);
        assert!(matches!(
            client.recv(Duration::from_millis(100)),
            Err(Error::Truncated)
        ));
        assert!(client.closed);

        let (cs, mut ss) = UnixStream::pair().unwrap();
        let c = BusClient {
            stream: cs,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            reader: crate::frame::FrameReader::default(),
            closed: false,
        };
        let mut bus = ReconnectingBus::new("/nonexistent", "test", 0, ReconnectPolicy::default());
        bus.client = Some(c);
        bus.generation = 1;
        assert!(matches!(
            bus.recv(Duration::from_millis(30)),
            Err(Error::Timeout)
        ));
        assert!(bus.is_connected());
        ss.write_all(&frame[..2]).unwrap();
        assert!(matches!(
            bus.recv(Duration::from_millis(30)),
            Err(Error::Timeout)
        ));
        assert!(bus.is_connected());
        assert_eq!(bus.generation(), 1);
        ss.write_all(&frame[2..]).unwrap();
        let (gen, got) = bus.recv(Duration::from_millis(500)).unwrap();
        assert_eq!(gen, 1);
        assert_eq!(got, msg);
        assert!(bus.is_connected());
        assert_eq!(bus.generation(), 1);
        drop(ss);
        assert!(matches!(
            bus.recv(Duration::from_millis(100)),
            Err(Error::Closed)
        ));
        assert!(!bus.is_connected());
    }

    #[test]
    fn reconnecting_bus_rejects_unexpected_peer_uid_on_connect_and_reconnect() {
        let path = std::env::temp_dir().join(format!("albox-uid-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            // Connection #1: valid hello reply, then EOF.
            let (s1, _) = listener.accept().unwrap();
            let req = recv_message(
                &s1,
                MAX_REQUEST_LEN,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            assert_eq!(req.message.id, 1);
            let reply = Message::new(Kind::Reply, 1, "hello", json!({"id": "test"}));
            send_message(
                &s1,
                reply,
                MAX_REPLY_LEN,
                None,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
            drop(s1);

            // Connection #2 and #3: expect 0 bytes written before client drops on uid mismatch.
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                let mut buf = [0u8; 16];
                let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
                assert_eq!(n, 0, "expected 0 bytes on uid mismatch");
            }
        });

        let uid = unsafe { libc::geteuid() };
        let mut bus = ReconnectingBus::new(&path, "test", uid, ReconnectPolicy::default());
        assert_eq!(bus.expected_uid(), uid);
        assert_eq!(bus.ensure_connected().unwrap(), ConnectState::Connected);
        assert_eq!(bus.generation(), 1);
        assert!(matches!(
            bus.recv(Duration::from_secs(1)),
            Err(Error::Closed)
        ));
        assert!(!bus.is_connected());

        bus.expected_uid = uid.wrapping_add(1);
        let t0 = Instant::now();
        let err = bus.ensure_connected().unwrap_err();
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert!(matches!(
            err,
            Error::UnexpectedPeerUid { expected, got }
                if expected == uid.wrapping_add(1) && got == uid
        ));
        assert!(!bus.is_connected());
        assert_eq!(bus.generation(), 1);
        assert!(bus.retry_after().is_none());

        let mut fresh = ReconnectingBus::new(
            &path,
            "test",
            uid.wrapping_add(1),
            ReconnectPolicy::default(),
        );
        let t1 = Instant::now();
        let err2 = fresh.ensure_connected().unwrap_err();
        assert!(t1.elapsed() < Duration::from_millis(500));
        assert!(matches!(
            err2,
            Error::UnexpectedPeerUid { expected, got }
                if expected == uid.wrapping_add(1) && got == uid
        ));
        assert_eq!(fresh.generation(), 0);
        assert!(fresh.retry_after().is_none());

        server.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reconnecting_bus_refuses_calls_when_disconnected() {
        let mut bus = ReconnectingBus::new("/nonexistent", "test", 0, ReconnectPolicy::default());
        let g = bus.generation();
        let msg = Message::new(Kind::Request, 1, "op", Value::Null);
        assert!(matches!(
            bus.request_with_fd("peer", "op", Value::Null, Duration::from_millis(10)),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.request("peer", "op", Value::Null, Duration::from_millis(10)),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.recv_received(Duration::from_millis(10)),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.recv(Duration::from_millis(10)),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.send_event("peer", "ev", Value::Null),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.reply_with_fd(g, &msg, Value::Null, None),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.reply(g, &msg, Value::Null),
            Err(Error::Closed)
        ));
        assert!(matches!(
            bus.reply_error(g, &msg, "code", "msg"),
            Err(Error::Closed)
        ));
    }

    #[test]
    fn reconnecting_bus_path_too_long_is_fatal() {
        let long_path = format!("/{}", "a".repeat(200));
        let mut bus = ReconnectingBus::new(long_path, "test", 0, ReconnectPolicy::default());
        assert!(matches!(bus.ensure_connected(), Err(Error::PathTooLong)));
        assert!(bus.retry_after().is_none());
        assert_eq!(bus.generation(), 0);
    }
}
