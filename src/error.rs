use std::fmt;
use std::io;

pub type Result<T> = std::result::Result<T, Error>;

/// Every failure a peer can cause is a value here; hostile input never panics.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The operation deadline passed (covers partial progress).
    Timeout,
    /// Peer closed cleanly at a frame boundary.
    Closed,
    /// Peer closed in the middle of a prefix or body.
    Truncated,
    ZeroLength,
    Oversize {
        len: usize,
        max: usize,
    },
    Malformed(String),
    UnsupportedMajor(u64),
    /// Reply id differs from the request id.
    IdMismatch {
        expected: u64,
        got: u64,
    },
    /// Reply kind is not reply/error (or not event when watching).
    UnexpectedKind(crate::Kind),
    /// Ancillary data carried a number of fds other than 0 or 1.
    BadFdCount(usize),
    /// Ancillary data did not fit the receive buffer (MSG_CTRUNC).
    ControlTruncated,
    /// `fd` marker in the envelope disagrees with the fd actually attached.
    FdMismatch {
        marked: bool,
        attached: bool,
    },
    /// A remote broker error.
    Remote {
        code: String,
        message: String,
    },
    /// Broker socket SO_PEERCRED uid did not match the expected uid.
    UnexpectedPeerUid {
        expected: u32,
        got: u32,
    },
    /// Socket path does not fit sockaddr_un.
    PathTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Timeout => write!(f, "deadline exceeded"),
            Error::Closed => write!(f, "connection closed"),
            Error::Truncated => write!(f, "peer closed mid-frame"),
            Error::ZeroLength => write!(f, "zero-length frame"),
            Error::Oversize { len, max } => write!(f, "frame of {len} bytes exceeds cap {max}"),
            Error::Malformed(m) => write!(f, "malformed message: {m}"),
            Error::UnsupportedMajor(v) => write!(f, "unsupported major version {v}"),
            Error::IdMismatch { expected, got } => {
                write!(f, "reply id {got} does not match request id {expected}")
            }
            Error::UnexpectedKind(k) => write!(f, "unexpected message kind {k:?}"),
            Error::BadFdCount(n) => write!(f, "expected 0 or 1 fds, got {n}"),
            Error::ControlTruncated => write!(f, "ancillary data truncated"),
            Error::FdMismatch { marked, attached } => {
                write!(f, "fd marker {marked} but fd attached {attached}")
            }
            Error::Remote { code, message } => write!(f, "remote error {code}: {message}"),
            Error::UnexpectedPeerUid { expected, got } => {
                write!(f, "unexpected peer uid {got}, expected {expected}")
            }
            Error::PathTooLong => write!(f, "socket path too long"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
            _ => Error::Io(e),
        }
    }
}
