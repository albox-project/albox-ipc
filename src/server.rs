use crate::frame::{
    recv_message, send_message, Deadline, Received, MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use crate::peer::{peer_credentials, PeerCred};
use crate::{Error, Kind, Message, Result};
use serde_json::{json, Value};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

/// Listening socket. `bind` fails if the path exists; stale-socket cleanup
/// is the owning daemon's decision, not this crate's.
pub struct Server {
    listener: UnixListener,
    io_timeout: Duration,
}

impl Server {
    pub fn bind(path: impl AsRef<Path>, io_timeout: Duration) -> Result<Server> {
        Ok(Server {
            listener: UnixListener::bind(path)?,
            io_timeout,
        })
    }

    pub fn from_listener(listener: UnixListener, io_timeout: Duration) -> Server {
        Server {
            listener,
            io_timeout,
        }
    }

    /// Accept one connection, waiting at most `wait`.
    pub fn accept(&self, wait: Duration) -> Result<Connection> {
        let dl = Deadline::after(wait);
        let mut pfd = libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let ms = dl.remaining()?.as_millis().clamp(1, i32::MAX as u128) as i32;
            // SAFETY: pfd is a valid pollfd array of length 1.
            let r = unsafe { libc::poll(&mut pfd, 1, ms) };
            if r > 0 {
                break;
            }
            if r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::last_os_error().into());
            }
        }
        let (stream, _) = self.listener.accept()?;
        Connection::new(stream, self.io_timeout)
    }
}

/// An accepted peer with kernel-reported identity.
pub struct Connection {
    stream: UnixStream,
    peer: PeerCred,
    pub timeout: Duration,
}

impl Connection {
    pub fn new(stream: UnixStream, timeout: Duration) -> Result<Connection> {
        let peer = peer_credentials(&stream)?;
        Ok(Connection {
            stream,
            peer,
            timeout,
        })
    }

    /// Identity from SO_PEERCRED, captured at accept. Services authorise on this.
    pub fn peer(&self) -> PeerCred {
        self.peer
    }

    /// Receive one request (4 KiB cap, enforced from the prefix).
    pub fn receive(&self) -> Result<Received> {
        let got = recv_message(&self.stream, MAX_REQUEST_LEN, Deadline::after(self.timeout))?;
        match got.message.kind {
            Kind::Request => Ok(got),
            k => Err(Error::UnexpectedKind(k)),
        }
    }

    pub fn reply(
        &self,
        id: u64,
        op: &str,
        payload: Value,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<()> {
        self.send(Message::new(Kind::Reply, id, op, payload), fd)
    }

    pub fn reply_error(&self, id: u64, op: &str, code: &str, message: &str) -> Result<()> {
        let payload = json!({ "code": code, "message": message });
        self.send(Message::new(Kind::Error, id, op, payload), None)
    }

    /// Events carry id 0 (unsolicited).
    pub fn send_event(&self, op: &str, payload: Value) -> Result<()> {
        self.send(Message::new(Kind::Event, 0, op, payload), None)
    }

    fn send(&self, msg: Message, fd: Option<BorrowedFd<'_>>) -> Result<()> {
        send_message(
            &self.stream,
            msg,
            MAX_REPLY_LEN,
            fd,
            Deadline::after(self.timeout),
        )
    }

    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }
}
