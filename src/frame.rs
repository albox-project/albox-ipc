use crate::{decode, encode, fd, Error, Message, Result};
use std::io::Read;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Cap for frames a server receives (requests), enforced from the prefix alone.
pub const MAX_REQUEST_LEN: usize = 4 * 1024;
/// Cap for frames a client receives (replies/events).
pub const MAX_REPLY_LEN: usize = 64 * 1024;

/// One monotonic deadline for a whole operation; partial progress never resets it.
#[derive(Debug, Clone, Copy)]
pub struct Deadline(Instant);

impl Deadline {
    pub fn after(d: Duration) -> Self {
        Deadline(Instant::now() + d)
    }
    pub(crate) fn remaining(&self) -> Result<Duration> {
        let now = Instant::now();
        if now >= self.0 {
            Err(Error::Timeout)
        } else {
            Ok(self.0 - now)
        }
    }
}

/// A decoded frame plus the fd that travelled with it, if any.
#[derive(Debug)]
pub struct Received {
    pub message: Message,
    pub fd: Option<OwnedFd>,
}

/// Write one frame; `fd` (if any) is attached to the first byte.
pub fn write_frame(
    sock: &UnixStream,
    body: &[u8],
    max: usize,
    fd: Option<BorrowedFd<'_>>,
    dl: Deadline,
) -> Result<()> {
    if body.is_empty() {
        return Err(Error::ZeroLength);
    }
    if body.len() > max {
        return Err(Error::Oversize {
            len: body.len(),
            max,
        });
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(body);
    let mut off = 0;
    while off < buf.len() {
        sock.set_write_timeout(Some(dl.remaining()?))?;
        let n = fd::send(sock, &buf[off..], if off == 0 { fd } else { None })?;
        if n == 0 {
            return Err(Error::Truncated);
        }
        off += n;
    }
    Ok(())
}

fn read_exact(sock: &UnixStream, buf: &mut [u8], dl: Deadline) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        sock.set_read_timeout(Some(dl.remaining()?))?;
        match (&*sock).read(&mut buf[off..]) {
            Ok(0) => return Err(Error::Truncated),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Read one frame body. The length cap is checked from the prefix alone,
/// before any body allocation. The first byte is read with recvmsg so
/// SCM_RIGHTS data at the frame boundary is not lost.
pub fn read_frame(
    sock: &UnixStream,
    max: usize,
    dl: Deadline,
) -> Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut prefix = [0u8; 4];
    sock.set_read_timeout(Some(dl.remaining()?))?;
    let (n, mut fds) = fd::recv_first(sock, &mut prefix[..1])?;
    if n == 0 {
        return Err(Error::Closed);
    }
    if fds.len() > 1 {
        return Err(Error::BadFdCount(fds.len()));
    }
    let fd = fds.pop();
    read_exact(sock, &mut prefix[1..], dl)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 {
        return Err(Error::ZeroLength);
    }
    if len > max {
        return Err(Error::Oversize { len, max });
    }
    let mut body = vec![0u8; len];
    read_exact(sock, &mut body, dl)?;
    Ok((body, fd))
}

/// Encode and send; the envelope's `fd` marker is set from `fd`.
pub fn send_message(
    sock: &UnixStream,
    mut msg: Message,
    max: usize,
    fd: Option<BorrowedFd<'_>>,
    dl: Deadline,
) -> Result<()> {
    msg.fd = fd.is_some();
    write_frame(sock, &encode(&msg)?, max, fd, dl)
}

/// Receive and decode; the `fd` marker must match the attached fd exactly.
pub fn recv_message(sock: &UnixStream, max: usize, dl: Deadline) -> Result<Received> {
    let (body, fd) = read_frame(sock, max, dl)?;
    let message = decode(&body)?;
    if message.fd != fd.is_some() {
        return Err(Error::FdMismatch {
            marked: message.fd,
            attached: fd.is_some(),
        });
    }
    Ok(Received { message, fd })
}
