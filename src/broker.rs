pub use crate::policy::PolicyStats;
use crate::policy::{load_policy, Policy, RequestDeny};
use crate::{
    peer_credentials, recv_message, send_message, Deadline, Error, Kind, Message, PeerCred, Result,
    MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const BROKER_ID: &str = "com.albox.system.ipc-broker";
pub const ROOT_ID: &str = "root";
pub const DISPATCHER_ID: &str = "com.albox.system.dispatcher";
pub const BROKER_UID_FILE: &str = "/etc/albox-ipc-broker/broker-uid";
const MAX_BROKER_UID_BYTES: usize = 32;
const APP_VERIFY_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_WATCHES_PER_PEER: usize = 64;

/// Read and validate the broker UID from `path`.
///
/// Opens `path` with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, checks via `fstat`
/// that it is a regular file owned by `expected_owner` with no setuid, setgid,
/// sticky, group-write, or world-write bits (`mode & 0o7022 == 0`), reads at
/// most [`MAX_BROKER_UID_BYTES`] bytes, strips at most one trailing `\n`, and
/// parses strictly ASCII decimal digits as `u32`.
pub fn read_broker_uid(path: impl AsRef<Path>, expected_owner: u32) -> io::Result<u32> {
    let path = path.as_ref();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let md = file.metadata()?;
    if !md.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsafe broker uid file {}: must be a regular file",
                path.display()
            ),
        ));
    }
    if md.uid() != expected_owner {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsafe broker uid file {}: owner uid {} != expected {expected_owner}",
                path.display(),
                md.uid()
            ),
        ));
    }
    if md.mode() & 0o7022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsafe broker uid file {}: mode {:o} is unsafe",
                path.display(),
                md.mode() & 0o7777
            ),
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_BROKER_UID_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_BROKER_UID_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid broker uid file {}: exceeds {MAX_BROKER_UID_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let raw = buf.strip_suffix(b"\n").unwrap_or(&buf);
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid broker uid file {}: expected ASCII decimal uid",
                path.display()
            ),
        ));
    }
    std::str::from_utf8(raw)
        .expect("ASCII digits are valid UTF-8")
        .parse::<u32>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid broker uid file {}: {e}", path.display()),
            )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerOp {
    Hello,
    WatchPeer,
}

impl BrokerOp {
    pub const ALL: &'static [Self] = &[Self::Hello, Self::WatchPeer];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::WatchPeer => "watch_peer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.as_str() == s)
    }
}

#[derive(Clone)]
pub struct BrokerConfig {
    pub socket: PathBuf,
    pub identity_dir: PathBuf,
    pub interface_dir: Option<PathBuf>,
    pub acl_dir: Option<PathBuf>,
    pub root_uid: u32,
    pub trusted_owner: u32,
    pub hello_timeout: Duration,
    pub frame_timeout: Duration,
    pub write_timeout: Duration,
    pub max_connections: usize,
    pub max_unbound: usize,
    pub max_pending_per_caller: usize,
    pub max_target_outq_bytes: usize,
}
impl BrokerConfig {
    pub fn new(socket: impl Into<PathBuf>, identity_dir: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            identity_dir: identity_dir.into(),
            interface_dir: None,
            acl_dir: None,
            root_uid: 0,
            trusted_owner: 0,
            hello_timeout: Duration::from_secs(2),
            frame_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(1),
            max_connections: 64,
            max_unbound: 16,
            max_pending_per_caller: 64,
            max_target_outq_bytes: 4096,
        }
    }
}
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub id: String,
    pub exe: PathBuf,
    pub uid: u32,
}
#[derive(Clone)]
enum Waiter {
    Peer { caller: Arc<Peer>, caller_id: u64 },
    Broker(mpsc::Sender<Message>),
}
#[derive(Clone)]
struct Pending {
    waiter: Waiter,
    target: Arc<Peer>,
    allow_reply_fd: bool,
}
struct Peer {
    stream: UnixStream,
    cred: PeerCred,
    id: Mutex<Option<String>>,
    instance_id: AtomicU64,
    write: Mutex<()>,
    alive: AtomicBool,
    drop_count: AtomicU64,
    drop_suppressed: AtomicBool,
}
struct State {
    peers: Mutex<Vec<Arc<Peer>>>,
    ids: Mutex<HashMap<String, Arc<Peer>>>,
    watchers: Mutex<HashMap<String, Vec<Arc<Peer>>>>,
    pending: Mutex<HashMap<u64, Pending>>,
    next: AtomicU64,
    next_instance: AtomicU64,
    stop: AtomicBool,
    drop_notes: Mutex<VecDeque<String>>,
    policy: Option<Policy>,
}
pub struct Broker {
    state: Arc<State>,
    accept: Option<JoinHandle<()>>,
    socket: PathBuf,
}

pub fn load_identities(dir: &Path, owner: u32) -> HashMap<String, Identity> {
    let mut out = HashMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let result = (|| -> Result<Identity> {
            let md = fs::symlink_metadata(&path)?;
            if !md.file_type().is_file() || md.uid() != owner || md.mode() & 0o022 != 0 {
                return Err(Error::Malformed("unsafe identity file".into()));
            }
            let identity: Identity = toml::from_str(&fs::read_to_string(&path)?)
                .map_err(|e| Error::Malformed(e.to_string()))?;
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if stem != identity.id
                || !identity.id.starts_with("com.albox.system.")
                || !identity.id[17..]
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || identity.id.len() <= 17
            {
                return Err(Error::Malformed("invalid identity id".into()));
            }
            Ok(identity)
        })();
        match result {
            Ok(id) => {
                out.insert(id.id.clone(), id);
            }
            Err(e) => eprintln!("albox-ipc-broker: skip {}: {e}", path.display()),
        }
    }
    out
}

pub fn verify_daemon(entry: &Identity, cred: PeerCred, proc: &impl ProcView) -> bool {
    cred.pid > 0 && cred.uid == entry.uid && proc.starttime(cred.pid).is_some()
}
pub trait ProcView {
    fn exe(&self, pid: i32) -> Option<PathBuf>;
    fn starttime(&self, pid: i32) -> Option<u64>;
}

pub fn app_answer_matches(claim: &str, before: u64, after: Option<u64>, answer: &Message) -> bool {
    answer.kind == Kind::Reply
        && answer.payload.get("app_id").and_then(Value::as_str) == Some(claim)
        && answer.payload.get("start_time").and_then(Value::as_u64) == Some(before)
        && after == Some(before)
}

pub(crate) fn valid_app_id(id: &str) -> bool {
    let Some(name) = id.strip_prefix("com.albox.app.") else {
        return false;
    };
    !name.is_empty()
        && id.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn verify_app(claim: &str, cred: PeerCred, state: &State, proc: &impl ProcView) -> bool {
    let deadline = Deadline::after(APP_VERIFY_TIMEOUT);
    if !valid_app_id(claim) || cred.pid <= 0 {
        return false;
    }
    let Some(before) = proc.starttime(cred.pid) else {
        return false;
    };
    let Some(dispatcher) = state.ids.lock().unwrap().get(DISPATCHER_ID).cloned() else {
        return false;
    };
    let bid = state.next.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel();
    state.pending.lock().unwrap().insert(
        bid,
        Pending {
            waiter: Waiter::Broker(tx),
            target: dispatcher.clone(),
            allow_reply_fd: false,
        },
    );
    let mut request = Message::new(Kind::Request, bid, "identify_pid", json!({"pid":cred.pid}))
        .with_to(DISPATCHER_ID);
    request.from = Some(BROKER_ID.to_owned());
    let sent = {
        let _guard = dispatcher.write.lock().unwrap();
        send_message(&dispatcher.stream, request, MAX_REQUEST_LEN, None, deadline)
    };
    if sent.is_err() {
        let _ = dispatcher.stream.shutdown(std::net::Shutdown::Both);
    }
    let answer = if sent.is_ok() {
        deadline
            .remaining()
            .ok()
            .and_then(|remaining| rx.recv_timeout(remaining).ok())
    } else {
        None
    };
    state.pending.lock().unwrap().remove(&bid);
    answer
        .is_some_and(|answer| app_answer_matches(claim, before, proc.starttime(cred.pid), &answer))
}
struct LinuxProc;
impl ProcView for LinuxProc {
    fn exe(&self, pid: i32) -> Option<PathBuf> {
        fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    fn starttime(&self, pid: i32) -> Option<u64> {
        let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let r = s.rsplit_once(')')?.1;
        r.split_whitespace().nth(19)?.parse().ok()
    }
}

pub fn prepare_socket_path(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => match UnixStream::connect(path) {
            Ok(_) => return Err(Error::Malformed("AlreadyRunning".into())),
            Err(_) => fs::remove_file(path)?,
        },
        Ok(_) => return Err(Error::Malformed("socket path is not a socket".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
impl Broker {
    pub fn start(cfg: BrokerConfig) -> Result<Self> {
        let policy = match (&cfg.interface_dir, &cfg.acl_dir) {
            (None, None) => None,
            (Some(_), None) | (None, Some(_)) => {
                return Err(Error::Malformed(
                    "interface_dir and acl_dir must both be set or both omitted".into(),
                ));
            }
            (Some(iface_dir), Some(acl_dir)) => {
                let (policy, warnings) = load_policy(iface_dir, acl_dir, cfg.trusted_owner)?;
                for w in warnings {
                    eprintln!("{w}");
                }
                Some(policy)
            }
        };
        let listener = UnixListener::bind(&cfg.socket)?;
        let _ = fs::set_permissions(&cfg.socket, fs::Permissions::from_mode(0o666));
        let state = Arc::new(State {
            peers: Mutex::new(Vec::new()),
            ids: Mutex::new(HashMap::new()),
            watchers: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            next_instance: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            drop_notes: Mutex::new(VecDeque::with_capacity(64)),
            policy,
        });
        let ids = load_identities(&cfg.identity_dir, cfg.trusted_owner);
        let s = state.clone();
        let socket = cfg.socket.clone();
        let accept = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !s.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mut peers = s.peers.lock().unwrap();
                        peers.retain(|p| p.alive.load(Ordering::SeqCst));
                        let live = peers.len();
                        let unbound = peers
                            .iter()
                            .filter(|p| p.id.lock().unwrap().is_none())
                            .count();
                        if live >= cfg.max_connections || unbound >= cfg.max_unbound {
                            drop(stream);
                            continue;
                        }
                        let Ok(cred) = peer_credentials(&stream) else {
                            continue;
                        };
                        let peer = Arc::new(Peer {
                            stream,
                            cred,
                            id: Mutex::new(None),
                            instance_id: AtomicU64::new(0),
                            write: Mutex::new(()),
                            alive: AtomicBool::new(true),
                            drop_count: AtomicU64::new(0),
                            drop_suppressed: AtomicBool::new(false),
                        });
                        peers.push(peer.clone());
                        drop(peers);
                        let st = s.clone();
                        let identities = ids.clone();
                        let c = cfg.clone();
                        thread::spawn(move || connection(peer, st, identities, c));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            state,
            accept: Some(accept),
            socket,
        })
    }
    pub fn shutdown(mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        for p in self.state.peers.lock().unwrap().iter() {
            let _ = p.stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
    pub fn pending_len(&self) -> usize {
        self.state.pending.lock().unwrap().len()
    }
    pub fn policy_stats(&self) -> Option<PolicyStats> {
        self.state.policy.as_ref().map(Policy::stats)
    }
    #[doc(hidden)]
    pub fn drop_notes(&self) -> Vec<String> {
        self.state
            .drop_notes
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect()
    }
    #[doc(hidden)]
    pub fn watcher_count(&self) -> usize {
        self.state
            .watchers
            .lock()
            .unwrap()
            .values()
            .map(Vec::len)
            .sum()
    }
}
use std::os::unix::fs::PermissionsExt;
fn readable(stream: &UnixStream, stop: &AtomicBool) -> bool {
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r > 0 {
            return pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
        }
        if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}
fn send(peer: &Peer, msg: Message, max: usize, timeout: Duration) -> Result<()> {
    let _g = peer.write.lock().unwrap();
    send_message(&peer.stream, msg, max, None, Deadline::after(timeout))
}
fn socket_outq_bytes(stream: &UnixStream) -> io::Result<usize> {
    let mut bytes: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &mut bytes) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(bytes.max(0) as usize)
    }
}
enum SendOutcome {
    Sent,
    FdLimit,
    Failed,
}
fn send_with_fd_limit(
    peer: &Peer,
    msg: Message,
    max: usize,
    fd: OwnedFd,
    timeout: Duration,
    max_outq: usize,
) -> SendOutcome {
    let _g = peer.write.lock().unwrap();
    match socket_outq_bytes(&peer.stream) {
        Ok(n) if n < max_outq => {}
        _ => {
            drop(fd);
            return SendOutcome::FdLimit;
        }
    }
    let res = send_message(
        &peer.stream,
        msg,
        max,
        Some(fd.as_fd()),
        Deadline::after(timeout),
    );
    drop(fd);
    if res.is_ok() {
        SendOutcome::Sent
    } else {
        SendOutcome::Failed
    }
}
fn emit_peer_state(
    watchers: Vec<Arc<Peer>>,
    target_id: &str,
    present: bool,
    instance_id: u64,
    write_timeout: Duration,
) {
    for w in watchers {
        let to = w.id.lock().unwrap().clone();
        let mut ev = Message::new(
            Kind::Event,
            0,
            "peer_state",
            json!({ "id": target_id, "present": present, "instance_id": instance_id }),
        );
        ev.from = Some(BROKER_ID.to_owned());
        ev.to = to;
        if send(&w, ev, MAX_REPLY_LEN, write_timeout).is_err() {
            let _ = w.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}
fn error(id: u64, op: &str, code: &str, msg: &str) -> Message {
    let mut message = Message::new(Kind::Error, id, op, json!({"code":code,"message":msg}));
    message.from = Some(BROKER_ID.to_owned());
    message
}
fn emit_drop_note(state: &State, peer: &Peer, line: String) {
    let id = peer
        .id
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "unbound".to_owned());
    {
        let mut notes = state.drop_notes.lock().unwrap();
        if notes.len() == 64 {
            notes.pop_front();
        }
        notes.push_back(line.clone());
    }
    match peer.drop_count.fetch_add(1, Ordering::Relaxed) {
        n if n < 8 => eprintln!("{line}"),
        8 if !peer.drop_suppressed.swap(true, Ordering::Relaxed) => {
            eprintln!("albox-ipc-broker: suppressing further drop notes for {id}");
        }
        _ => {}
    }
}
fn drop_note(state: &State, peer: &Peer, reason: &str, msg_id: u64) {
    let id = peer
        .id
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "unbound".to_owned());
    let line = format!("albox-ipc-broker: drop {reason} from={id} id={msg_id}");
    emit_drop_note(state, peer, line);
}
fn drop_policy_note(state: &State, peer: &Peer, reason: &str, msg_id: u64, to: &str, op: &str) {
    let id = peer
        .id
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "unbound".to_owned());
    let safe_to = if to == ROOT_ID
        || albox_ipc_codegen::schema::is_valid_service_id(to)
        || valid_app_id(to)
    {
        to
    } else {
        "-"
    };
    let safe_op = if albox_ipc_codegen::schema::is_valid_op_or_code(op, Some(64)) {
        op
    } else {
        "-"
    };
    let line =
        format!("albox-ipc-broker: drop {reason} from={id} to={safe_to} op={safe_op} id={msg_id}");
    emit_drop_note(state, peer, line);
}
fn connection(
    peer: Arc<Peer>,
    state: Arc<State>,
    identities: HashMap<String, Identity>,
    cfg: BrokerConfig,
) {
    let first = recv_message(
        &peer.stream,
        MAX_REQUEST_LEN,
        Deadline::after(cfg.hello_timeout),
    );
    let Ok(first) = first else {
        close_peer(&peer, &state);
        return;
    };
    let m = first.message;
    let Some(op) = BrokerOp::parse(&m.op) else {
        close_peer(&peer, &state);
        return;
    };
    if op != BrokerOp::Hello
        || first.fd.is_some()
        || m.kind != Kind::Request
        || m.to.as_deref() != Some(BROKER_ID)
    {
        close_peer(&peer, &state);
        return;
    }
    let Some(id) = m
        .payload
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        close_peer(&peer, &state);
        return;
    };
    let valid = if id == ROOT_ID {
        peer.cred.uid == cfg.root_uid
    } else if id.starts_with("com.albox.app.") {
        verify_app(&id, peer.cred, &state, &LinuxProc)
    } else {
        identities
            .get(&id)
            .is_some_and(|e| verify_daemon(e, peer.cred, &LinuxProc))
    };
    if !valid {
        let _ = send(
            &peer,
            error(
                m.id,
                op.as_str(),
                "identity_refused",
                "identity could not be verified",
            ),
            MAX_REPLY_LEN,
            cfg.write_timeout,
        );
        close_peer(&peer, &state);
        return;
    }
    let (duplicate, instance_id, bind_watchers) = {
        let mut table = state.ids.lock().unwrap();
        let watchers = state.watchers.lock().unwrap();
        if table.contains_key(&id) {
            (true, 0, Vec::new())
        } else {
            let inst = state.next_instance.fetch_add(1, Ordering::SeqCst);
            peer.instance_id.store(inst, Ordering::SeqCst);
            table.insert(id.clone(), peer.clone());
            *peer.id.lock().unwrap() = Some(id.clone());
            let snap = watchers.get(&id).cloned().unwrap_or_default();
            (false, inst, snap)
        }
    };
    if duplicate {
        let _ = send(
            &peer,
            error(m.id, op.as_str(), "id_in_use", "identity already connected"),
            MAX_REPLY_LEN,
            cfg.write_timeout,
        );
        close_peer(&peer, &state);
        return;
    }
    let mut hello = Message::new(Kind::Reply, m.id, op.as_str(), json!({"id":id}));
    hello.from = Some(BROKER_ID.into());
    if send(&peer, hello, MAX_REPLY_LEN, cfg.write_timeout).is_err() {
        close_peer(&peer, &state);
        return;
    }
    if !bind_watchers.is_empty() {
        emit_peer_state(bind_watchers, &id, true, instance_id, cfg.write_timeout);
    }
    loop {
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
        if !readable(&peer.stream, &state.stop) {
            if state.stop.load(Ordering::SeqCst) {
                break;
            } else {
                continue;
            }
        }
        let got = recv_message(
            &peer.stream,
            MAX_REPLY_LEN,
            Deadline::after(cfg.frame_timeout),
        );
        let Ok(got) = got else { break };
        let Some(myid) = peer.id.lock().unwrap().clone() else {
            break;
        };
        let fd = got.fd;
        let m = got.message;
        match m.kind {
            Kind::Request => {
                if let Some(fd) = fd {
                    drop(fd);
                    drop_note(&state, &peer, "request_fd", m.id);
                    let _ = send(
                        &peer,
                        error(
                            m.id,
                            &m.op,
                            "fd_not_allowed",
                            "file descriptors are not allowed on requests",
                        ),
                        MAX_REPLY_LEN,
                        cfg.write_timeout,
                    );
                    continue;
                }
                if m.fd || m.from.is_some() || m.to.is_none() {
                    let _ = send(
                        &peer,
                        error(
                            m.id,
                            &m.op,
                            "bad_envelope",
                            "request requires to and forbids from",
                        ),
                        MAX_REPLY_LEN,
                        cfg.write_timeout,
                    );
                    continue;
                }
                let bytes = crate::encode(&m).map(|v| v.len()).unwrap_or(usize::MAX);
                if bytes > MAX_REQUEST_LEN {
                    let _ = send(
                        &peer,
                        error(m.id, &m.op, "too_large", "request exceeds 4096 bytes"),
                        MAX_REPLY_LEN,
                        cfg.write_timeout,
                    );
                    continue;
                }
                let to = m.to.clone().unwrap();
                if to == BROKER_ID {
                    if BrokerOp::parse(&m.op) != Some(BrokerOp::WatchPeer) {
                        let _ = send(
                            &peer,
                            error(m.id, &m.op, "unknown_op", "unknown broker operation"),
                            MAX_REPLY_LEN,
                            cfg.write_timeout,
                        );
                        continue;
                    }
                    if myid != ROOT_ID && !albox_ipc_codegen::schema::is_valid_service_id(&myid) {
                        drop_policy_note(&state, &peer, "request_denied", m.id, &to, &m.op);
                        let _ = send(
                            &peer,
                            error(m.id, &m.op, "permission_denied", "caller not allowed"),
                            MAX_REPLY_LEN,
                            cfg.write_timeout,
                        );
                        continue;
                    }
                    let Some(target_id) = m.payload.get("id").and_then(Value::as_str).filter(|s| {
                        *s == ROOT_ID
                            || albox_ipc_codegen::schema::is_valid_service_id(s)
                            || valid_app_id(s)
                    }) else {
                        let _ = send(
                            &peer,
                            error(m.id, &m.op, "bad_envelope", "invalid peer id"),
                            MAX_REPLY_LEN,
                            cfg.write_timeout,
                        );
                        continue;
                    };
                    let res = {
                        let ids = state.ids.lock().unwrap();
                        let mut watchers = state.watchers.lock().unwrap();
                        let already = watchers
                            .get(target_id)
                            .is_some_and(|v| v.iter().any(|w| Arc::ptr_eq(w, &peer)));
                        if !already {
                            let count = watchers
                                .values()
                                .filter(|v| v.iter().any(|w| Arc::ptr_eq(w, &peer)))
                                .count();
                            if count >= MAX_WATCHES_PER_PEER {
                                None
                            } else {
                                watchers
                                    .entry(target_id.to_owned())
                                    .or_default()
                                    .push(peer.clone());
                                let info = match ids.get(target_id) {
                                    Some(p) => (true, p.instance_id.load(Ordering::SeqCst)),
                                    None => (false, 0),
                                };
                                Some(info)
                            }
                        } else {
                            let info = match ids.get(target_id) {
                                Some(p) => (true, p.instance_id.load(Ordering::SeqCst)),
                                None => (false, 0),
                            };
                            Some(info)
                        }
                    };
                    match res {
                        None => {
                            let _ = send(
                                &peer,
                                error(m.id, &m.op, "too_many_pending", "watch limit reached"),
                                MAX_REPLY_LEN,
                                cfg.write_timeout,
                            );
                        }
                        Some((present, instance_id)) => {
                            let mut reply = Message::new(
                                Kind::Reply,
                                m.id,
                                &m.op,
                                json!({ "present": present, "instance_id": instance_id }),
                            );
                            reply.from = Some(BROKER_ID.to_owned());
                            let _ = send(&peer, reply, MAX_REPLY_LEN, cfg.write_timeout);
                        }
                    }
                    continue;
                }
                if let Some(policy) = &state.policy {
                    match policy.check_request(&myid, &to, &m.op) {
                        Ok(()) => {}
                        Err(RequestDeny::UnknownOp) => {
                            drop_policy_note(&state, &peer, "unknown_op", m.id, &to, &m.op);
                            let _ = send(
                                &peer,
                                error(m.id, &m.op, "unknown_op", "unknown operation"),
                                MAX_REPLY_LEN,
                                cfg.write_timeout,
                            );
                            continue;
                        }
                        Err(RequestDeny::PermissionDenied) => {
                            drop_policy_note(&state, &peer, "request_denied", m.id, &to, &m.op);
                            let _ = send(
                                &peer,
                                error(m.id, &m.op, "permission_denied", "caller not allowed"),
                                MAX_REPLY_LEN,
                                cfg.write_timeout,
                            );
                            continue;
                        }
                    }
                }
                let target = state.ids.lock().unwrap().get(&to).cloned();
                let Some(target) = target else {
                    let _ = send(
                        &peer,
                        error(m.id, &m.op, "target_unavailable", "target is not connected"),
                        MAX_REPLY_LEN,
                        cfg.write_timeout,
                    );
                    continue;
                };
                let bid;
                {
                    let mut pending = state.pending.lock().unwrap();
                    if pending
                        .values()
                        .filter(|p| matches!(&p.waiter, Waiter::Peer { caller, .. } if Arc::ptr_eq(caller, &peer)))
                        .count()
                        >= cfg.max_pending_per_caller
                    {
                        drop(pending);
                        let _ = send(
                            &peer,
                            error(
                                m.id,
                                &m.op,
                                "too_many_pending",
                                "pending request limit reached",
                            ),
                            MAX_REPLY_LEN,
                            cfg.write_timeout,
                        );
                        continue;
                    }
                    bid = state.next.fetch_add(1, Ordering::SeqCst);
                    let allow_reply_fd = state
                        .policy
                        .as_ref()
                        .is_some_and(|p| p.reply_fd_allowed(&to, &m.op));
                    pending.insert(
                        bid,
                        Pending {
                            waiter: Waiter::Peer {
                                caller: peer.clone(),
                                caller_id: m.id,
                            },
                            target: target.clone(),
                            allow_reply_fd,
                        },
                    );
                }
                let mut out = m;
                out.id = bid;
                out.from = Some(myid);
                if send(&target, out, MAX_REPLY_LEN, cfg.write_timeout).is_err() {
                    let _ = target.stream.shutdown(std::net::Shutdown::Both);
                }
            }
            Kind::Reply | Kind::Error => {
                if m.from.is_some() {
                    drop(fd);
                    drop_note(&state, &peer, "reply_with_from", m.id);
                    continue;
                }
                let p = {
                    let mut pending = state.pending.lock().unwrap();
                    if pending
                        .get(&m.id)
                        .is_some_and(|p| Arc::ptr_eq(&p.target, &peer))
                    {
                        pending.remove(&m.id)
                    } else {
                        None
                    }
                };
                let Some(p) = p else {
                    if fd.is_some() {
                        drop(fd);
                        drop_note(&state, &peer, "non_request_fd", m.id);
                    } else {
                        drop_note(&state, &peer, "reply_unmatched", m.id);
                    }
                    continue;
                };
                if let Some(fd) = fd {
                    if m.kind == Kind::Error {
                        drop(fd);
                        drop_note(&state, &peer, "non_request_fd", m.id);
                        match p.waiter {
                            Waiter::Peer { caller, caller_id } => {
                                if send(
                                    &caller,
                                    error(
                                        caller_id,
                                        &m.op,
                                        "fd_not_allowed",
                                        "error reply cannot carry an fd",
                                    ),
                                    MAX_REPLY_LEN,
                                    cfg.write_timeout,
                                )
                                .is_err()
                                {
                                    let _ = caller.stream.shutdown(std::net::Shutdown::Both);
                                }
                            }
                            Waiter::Broker(tx) => {
                                let _ = tx.send(error(
                                    m.id,
                                    &m.op,
                                    "fd_not_allowed",
                                    "error reply cannot carry an fd",
                                ));
                            }
                        }
                        continue;
                    }
                    match p.waiter {
                        Waiter::Broker(tx) => {
                            drop(fd);
                            drop_note(&state, &peer, "non_request_fd", m.id);
                            let _ = tx.send(error(
                                m.id,
                                &m.op,
                                "fd_not_allowed",
                                "reply fd not allowed",
                            ));
                        }
                        Waiter::Peer { caller, caller_id } => {
                            if !p.allow_reply_fd {
                                drop(fd);
                                drop_note(&state, &peer, "non_request_fd", m.id);
                                if send(
                                    &caller,
                                    error(
                                        caller_id,
                                        &m.op,
                                        "fd_not_allowed",
                                        "reply fd not allowed",
                                    ),
                                    MAX_REPLY_LEN,
                                    cfg.write_timeout,
                                )
                                .is_err()
                                {
                                    let _ = caller.stream.shutdown(std::net::Shutdown::Both);
                                }
                            } else {
                                let mut out = m;
                                out.id = caller_id;
                                out.from = Some(myid);
                                let op_name = out.op.clone();
                                match send_with_fd_limit(
                                    &caller,
                                    out,
                                    MAX_REPLY_LEN,
                                    fd,
                                    cfg.write_timeout,
                                    cfg.max_target_outq_bytes,
                                ) {
                                    SendOutcome::Sent => {}
                                    SendOutcome::FdLimit => {
                                        drop_note(&state, &peer, "fd_limit", caller_id);
                                        if send(
                                            &caller,
                                            error(
                                                caller_id,
                                                &op_name,
                                                "fd_limit",
                                                "target queued fd limit exceeded",
                                            ),
                                            MAX_REPLY_LEN,
                                            cfg.write_timeout,
                                        )
                                        .is_err()
                                        {
                                            let _ =
                                                caller.stream.shutdown(std::net::Shutdown::Both);
                                        }
                                    }
                                    SendOutcome::Failed => {
                                        let _ = caller.stream.shutdown(std::net::Shutdown::Both);
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                match p.waiter {
                    Waiter::Peer { caller, caller_id } => {
                        let mut out = m;
                        out.id = caller_id;
                        out.from = Some(myid);
                        if send(&caller, out, MAX_REPLY_LEN, cfg.write_timeout).is_err() {
                            let _ = caller.stream.shutdown(std::net::Shutdown::Both);
                        }
                    }
                    Waiter::Broker(tx) => {
                        let _ = tx.send(m);
                    }
                }
            }
            Kind::Event => {
                if let Some(fd) = fd {
                    drop(fd);
                    drop_note(&state, &peer, "non_request_fd", m.id);
                    continue;
                }
                if m.from.is_some() {
                    drop_note(&state, &peer, "event_with_from", m.id);
                    continue;
                }
                if m.to.is_none() {
                    drop_note(&state, &peer, "event_without_to", m.id);
                    continue;
                }
                let to = m.to.as_ref().unwrap();
                if let Some(policy) = &state.policy {
                    if !policy.event_allowed(&myid, &m.op, to) {
                        drop_policy_note(&state, &peer, "event_denied", m.id, to, &m.op);
                        continue;
                    }
                }
                if let Some(t) = state.ids.lock().unwrap().get(to).cloned() {
                    let mut out = m;
                    out.from = Some(myid);
                    if send(&t, out, MAX_REPLY_LEN, cfg.write_timeout).is_err() {
                        let _ = t.stream.shutdown(std::net::Shutdown::Both);
                    }
                } else {
                    drop_note(&state, &peer, "event_target_gone", m.id);
                }
            }
        }
    }
    close_peer(&peer, &state)
}
fn close_peer(peer: &Arc<Peer>, state: &Arc<State>) {
    if !peer.alive.swap(false, Ordering::SeqCst) {
        return;
    }
    let id = peer.id.lock().unwrap().take();
    let instance_id = peer.instance_id.load(Ordering::SeqCst);
    let (removed_id, notify_watchers) = {
        let mut ids = state.ids.lock().unwrap();
        let mut watchers = state.watchers.lock().unwrap();
        let removed_id = id.filter(|id| {
            if ids.get(id).is_some_and(|p| Arc::ptr_eq(p, peer)) {
                ids.remove(id);
                true
            } else {
                false
            }
        });
        for v in watchers.values_mut() {
            v.retain(|w| !Arc::ptr_eq(w, peer));
        }
        watchers.retain(|_, v| !v.is_empty());
        let snap = removed_id
            .as_ref()
            .and_then(|id| watchers.get(id).cloned())
            .unwrap_or_default();
        (removed_id, snap)
    };
    if let Some(id) = removed_id {
        if !notify_watchers.is_empty() {
            emit_peer_state(
                notify_watchers,
                &id,
                false,
                instance_id,
                Duration::from_secs(1),
            );
        }
    }
    let mut pending = state.pending.lock().unwrap();
    let mut notify = Vec::new();
    pending.retain(|_, p| {
        if matches!(&p.waiter, Waiter::Peer { caller, .. } if Arc::ptr_eq(caller, peer)) {
            false
        } else if Arc::ptr_eq(&p.target, peer) {
            if let Waiter::Peer { caller, caller_id } = &p.waiter {
                notify.push((caller.clone(), *caller_id));
            }
            false
        } else {
            true
        }
    });
    drop(pending);
    for (c, id) in notify {
        let _ = send(
            &c,
            error(id, "request", "target_unavailable", "target disconnected"),
            MAX_REPLY_LEN,
            Duration::from_secs(1),
        );
    }
    let _ = peer.stream.shutdown(std::net::Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    struct FixedProc(u64);

    impl ProcView for FixedProc {
        fn exe(&self, _: i32) -> Option<PathBuf> {
            None
        }

        fn starttime(&self, _: i32) -> Option<u64> {
            Some(self.0)
        }
    }

    fn state_with_dispatcher() -> (Arc<State>, Arc<Peer>, UnixStream) {
        let (broker_stream, far_end) = UnixStream::pair().unwrap();
        let peer = Arc::new(Peer {
            stream: broker_stream,
            cred: PeerCred {
                uid: unsafe { libc::getuid() },
                gid: unsafe { libc::getgid() },
                pid: std::process::id() as i32,
            },
            id: Mutex::new(Some(DISPATCHER_ID.to_owned())),
            instance_id: AtomicU64::new(0),
            write: Mutex::new(()),
            alive: AtomicBool::new(true),
            drop_count: AtomicU64::new(0),
            drop_suppressed: AtomicBool::new(false),
        });
        let mut ids = HashMap::new();
        ids.insert(DISPATCHER_ID.to_owned(), peer.clone());
        let state = Arc::new(State {
            peers: Mutex::new(vec![peer.clone()]),
            ids: Mutex::new(ids),
            watchers: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            next_instance: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            drop_notes: Mutex::new(VecDeque::new()),
            policy: None,
        });
        (state, peer, far_end)
    }

    fn test_cred() -> PeerCred {
        PeerCred {
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            pid: std::process::id() as i32,
        }
    }

    #[test]
    fn app_verify_one_deadline_lock_wait() {
        let (state, dispatcher, _far_end) = state_with_dispatcher();
        let (locked_tx, locked_rx) = mpsc::channel();
        let lock_holder = {
            let dispatcher = dispatcher.clone();
            thread::spawn(move || {
                let _guard = dispatcher.write.lock().unwrap();
                locked_tx.send(()).unwrap();
                thread::sleep(Duration::from_millis(700));
            })
        };
        locked_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(50));

        let started = Instant::now();
        assert!(!verify_app(
            "com.albox.app.demo",
            test_cred(),
            &state,
            &FixedProc(7),
        ));
        let elapsed = started.elapsed();
        assert!((Duration::from_millis(900)..=Duration::from_millis(1450)).contains(&elapsed));
        assert!(state.pending.lock().unwrap().is_empty());
        lock_holder.join().unwrap();
        println!("BROKER_APP_DEADLINE PASS");
    }

    #[test]
    fn app_verify_one_deadline_saturated() {
        let (state, dispatcher, _far_end) = state_with_dispatcher();
        dispatcher.stream.set_nonblocking(true).unwrap();
        let chunk = [0u8; 32];
        loop {
            match (&dispatcher.stream).write(&chunk) {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("failed while filling dispatcher socket: {error}"),
            }
        }
        assert!(matches!(
            (&dispatcher.stream).write(&chunk),
            Err(ref error) if error.kind() == ErrorKind::WouldBlock
        ));
        dispatcher.stream.set_nonblocking(false).unwrap();

        let started = Instant::now();
        assert!(!verify_app(
            "com.albox.app.demo",
            test_cred(),
            &state,
            &FixedProc(7),
        ));
        let elapsed = started.elapsed();
        assert!((Duration::from_millis(900)..=Duration::from_millis(1450)).contains(&elapsed));
        assert!(state.pending.lock().unwrap().is_empty());
        assert!((&dispatcher.stream).write(&chunk).is_err());
        println!("BROKER_APP_DEADLINE PASS");
    }
}
