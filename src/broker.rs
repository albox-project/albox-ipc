use crate::policy::{load_policy, Policy, RequestDeny};
pub use crate::policy::PolicyStats;
use crate::{
    peer_credentials, recv_message, send_message, Deadline, Error, Kind, Message, PeerCred, Result,
    MAX_REPLY_LEN, MAX_REQUEST_LEN,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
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
            format!("unsafe broker uid file {}: must be a regular file", path.display()),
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
}

impl BrokerOp {
    pub const ALL: &'static [Self] = &[Self::Hello];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "hello",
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
}
struct Peer {
    stream: UnixStream,
    cred: PeerCred,
    id: Mutex<Option<String>>,
    write: Mutex<()>,
    alive: AtomicBool,
    drop_count: AtomicU64,
    drop_suppressed: AtomicBool,
}
struct State {
    peers: Mutex<Vec<Arc<Peer>>>,
    ids: Mutex<HashMap<String, Arc<Peer>>>,
    pending: Mutex<HashMap<u64, Pending>>,
    next: AtomicU64,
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
    if cred.pid <= 0 || cred.uid != entry.uid {
        return false;
    }
    let Some(before) = proc.starttime(cred.pid) else {
        return false;
    };
    let exe_matches = proc.exe(cred.pid).as_deref() == Some(entry.exe.as_path());
    let after = proc.starttime(cred.pid);
    exe_matches && after == Some(before)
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
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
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
fn drop_policy_note(
    state: &State,
    peer: &Peer,
    reason: &str,
    msg_id: u64,
    to: &str,
    op: &str,
) {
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
    let line = format!("albox-ipc-broker: drop {reason} from={id} to={safe_to} op={safe_op} id={msg_id}");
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
    if first.fd.is_some() || m.kind != Kind::Request || m.to.as_deref() != Some(BROKER_ID) {
        close_peer(&peer, &state);
        return;
    }
    match op {
        BrokerOp::Hello => {}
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
    let duplicate = {
        let mut table = state.ids.lock().unwrap();
        if table.contains_key(&id) {
            true
        } else {
            table.insert(id.clone(), peer.clone());
            *peer.id.lock().unwrap() = Some(id.clone());
            false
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
        if let Some(fd) = got.fd {
            drop(fd);
            if got.message.kind != Kind::Request {
                drop_note(&state, &peer, "non_request_fd", got.message.id);
            }
            if got.message.kind == Kind::Request {
                let _ = send(
                    &peer,
                    error(
                        got.message.id,
                        &got.message.op,
                        "fd_not_allowed",
                        "file descriptors are not supported",
                    ),
                    MAX_REPLY_LEN,
                    cfg.write_timeout,
                );
            }
            continue;
        }
        let Some(myid) = peer.id.lock().unwrap().clone() else {
            break;
        };
        let m = got.message;
        match m.kind {
            Kind::Request => {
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
                    let _ = send(
                        &peer,
                        error(m.id, &m.op, "unknown_op", "unknown broker operation"),
                        MAX_REPLY_LEN,
                        cfg.write_timeout,
                    );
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
                    pending.insert(
                        bid,
                        Pending {
                            waiter: Waiter::Peer {
                                caller: peer.clone(),
                                caller_id: m.id,
                            },
                            target: target.clone(),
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
                if p.is_none() {
                    drop_note(&state, &peer, "reply_unmatched", m.id);
                }
                if let Some(p) = p {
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
            }
            Kind::Event => {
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
    if let Some(id) = id {
        let mut ids = state.ids.lock().unwrap();
        if ids.get(&id).is_some_and(|p| Arc::ptr_eq(p, peer)) {
            ids.remove(&id);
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
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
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
