use crate::{
    peer_credentials, recv_message, send_message, Deadline, Error, Kind, Message, Result,
    MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub struct BusClient {
    stream: UnixStream,
    id: String,
    next: u64,
    inbound: VecDeque<Message>,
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
            match UnixStream::connect(path.as_ref()) {
                Ok(stream) => {
                    match peer_credentials(&stream) {
                        Ok(cred) if cred.uid != expected_uid => {
                            return Err(Error::UnexpectedPeerUid {
                                expected: expected_uid,
                                got: cred.uid,
                            });
                        }
                        Err(e) => return Err(e.into()),
                        Ok(_) => {}
                    }
                    let hello = Message::new(Kind::Request, 1, "hello", json!({"id":id}))
                        .with_to(crate::broker::BROKER_ID);
                    if send_message(
                        &stream,
                        hello.clone(),
                        MAX_REQUEST_LEN,
                        None,
                        Deadline::after(Duration::from_secs(2)),
                    )
                    .is_ok()
                    {
                        match recv_message(
                            &stream,
                            MAX_REPLY_LEN,
                            Deadline::after(Duration::from_secs(2)),
                        ) {
                            Ok(r) if r.message.kind == Kind::Reply => {
                                return Ok(Self {
                                    stream,
                                    id,
                                    next: 2,
                                    inbound: VecDeque::new(),
                                    closed: false,
                                })
                            }
                            Ok(r) => last = remote(&r.message),
                            Err(e) => last = e,
                        }
                    } else {
                        last = Error::Closed
                    }
                }
                Err(e) => last = e.into(),
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(last)
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn request(
        &mut self,
        to: &str,
        op: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Message> {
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
            let m = self.receive(dl)?;
            if m.kind == Kind::Reply || m.kind == Kind::Error {
                if m.id == id
                    && ((m.kind == Kind::Error
                        && (m.from.as_deref() == Some(to)
                            || m.from.as_deref() == Some(crate::broker::BROKER_ID)))
                        || m.from.as_deref() == Some(to))
                {
                    if m.kind == Kind::Error {
                        return Err(remote(&m));
                    }
                    return Ok(m);
                } else {
                    continue;
                }
            }
            self.queue(m)?
        }
    }
    pub fn recv(&mut self, timeout: Duration) -> Result<Message> {
        self.ensure_open()?;
        if let Some(m) = self.inbound.pop_front() {
            return Ok(m);
        }
        self.receive(Deadline::after(timeout))
    }
    fn queue(&mut self, m: Message) -> Result<()> {
        if self.inbound.len() >= 256 {
            self.close();
            return Err(Error::Closed);
        }
        self.inbound.push_back(m);
        Ok(())
    }
    fn receive(&mut self, deadline: Deadline) -> Result<Message> {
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
        match recv_message(&self.stream, MAX_REPLY_LEN, deadline) {
            Ok(got) => Ok(got.message),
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
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
    fn send(&mut self, message: Message, max: usize) -> Result<()> {
        self.ensure_open()?;
        match send_message(
            &self.stream,
            message,
            max,
            None,
            Deadline::after(Duration::from_secs(1)),
        ) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }
    pub fn reply(&mut self, req: &Message, payload: Value) -> Result<()> {
        let mut m = Message::new(Kind::Reply, req.id, &req.op, payload);
        m.to = req.from.clone();
        self.send(m, MAX_REPLY_LEN)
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

    #[test]
    fn partial_frame_timeout_makes_client_terminal() {
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
            closed: false,
        };
        server_stream.write_all(&[20, 0]).unwrap();
        assert!(matches!(
            client.recv(Duration::from_millis(50)),
            Err(Error::Timeout)
        ));
        assert!(matches!(
            client.recv(Duration::from_millis(50)),
            Err(Error::Closed)
        ));
    }

    #[test]
    fn malformed_frame_makes_client_terminal() {
        let (client_stream, mut server_stream) = UnixStream::pair().unwrap();
        let mut client = BusClient {
            stream: client_stream,
            id: "test".into(),
            next: 1,
            inbound: VecDeque::new(),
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
}
