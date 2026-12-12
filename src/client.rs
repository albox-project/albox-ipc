use crate::frame::{
    recv_message, send_message, Deadline, Received, MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use crate::{Error, Kind, Message, Result};
use serde_json::Value;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Synchronous client. Every call gets one fresh deadline of `timeout`.
pub struct Client {
    stream: UnixStream,
    next_id: u64,
    pub timeout: Duration,
}

impl Client {
    /// Connect to a filesystem socket within `timeout`. A full listen backlog
    /// (EAGAIN on a non-blocking connect) is retried until the deadline.
    pub fn connect(path: impl AsRef<Path>, timeout: Duration) -> Result<Client> {
        let dl = Deadline::after(timeout);
        let bytes = path.as_ref().as_os_str().as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
            return Err(Error::PathTooLong);
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
            *d = *s as libc::c_char;
        }
        // SAFETY: plain socket(2); the result is wrapped immediately.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: raw is a fresh, owned fd.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        loop {
            // SAFETY: addr is a valid sockaddr_un for the given length.
            let r = unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    &addr as *const _ as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                )
            };
            if r == 0 {
                break;
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => {
                    dl.remaining()?;
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => return Err(e.into()),
            }
        }
        let stream = UnixStream::from(owned);
        stream.set_nonblocking(false)?;
        Ok(Client {
            stream,
            next_id: 1,
            timeout,
        })
    }

    pub fn from_stream(stream: UnixStream, timeout: Duration) -> Client {
        Client {
            stream,
            next_id: 1,
            timeout,
        }
    }

    /// Send a request and wait for its reply (kind reply or error).
    pub fn request(&mut self, op: &str, payload: Value) -> Result<Received> {
        self.request_with_fd(op, payload, None)
    }

    pub fn request_with_fd(
        &mut self,
        op: &str,
        payload: Value,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Received> {
        let dl = Deadline::after(self.timeout);
        let id = self.next_id;
        self.next_id += 1;
        let msg = Message::new(Kind::Request, id, op, payload);
        send_message(&self.stream, msg, MAX_REQUEST_LEN, fd, dl)?;
        let got = recv_message(&self.stream, MAX_REPLY_LEN, dl)?;
        match got.message.kind {
            Kind::Reply | Kind::Error => {}
            k => return Err(Error::UnexpectedKind(k)),
        }
        if got.message.id != id {
            return Err(Error::IdMismatch {
                expected: id,
                got: got.message.id,
            });
        }
        Ok(got)
    }

    /// Wait for the next event frame (subscription connections).
    pub fn recv_event(&mut self) -> Result<Received> {
        let got = recv_message(&self.stream, MAX_REPLY_LEN, Deadline::after(self.timeout))?;
        match got.message.kind {
            Kind::Event => Ok(got),
            k => Err(Error::UnexpectedKind(k)),
        }
    }
}
