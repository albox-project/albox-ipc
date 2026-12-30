# albox-ipc wire protocol v1

Linux `AF_UNIX`/`SOCK_STREAM`. A frame is a 4-byte little-endian byte count
(of the JSON body, excluding the prefix) followed by that many bytes of UTF-8 JSON.

## Limits
| Direction | Cap | Enforced |
| --- | --- | --- |
| Frames a server receives (requests) | 4096 bytes | from the prefix alone, before allocating the body |
| Frames a client receives (replies, events) | 65536 bytes | from the prefix alone |
| Any frame | length 0 is invalid | |

Senders refuse to emit an over-cap frame. One monotonic deadline covers each whole
operation (connect, every partial read/write, the first recvmsg); partial progress
never resets it.

## Envelope
```json
{"version":{"major":1,"minor":0},"id":7,"kind":"request","op":"status","payload":{"verbose":true},"fd":false}
```
`kind` is `request`, `reply`, `error` or `event`. `version`, `id`, `kind`, `op`,
`payload` are required; `fd` defaults to false. Error payloads by convention are
`{"code":"...","message":"..."}`. Events use id 0.

**Compatibility.** A different `major` is rejected (`UnsupportedMajor`) before any
other validation. Unknown extra fields (newer minor) are accepted and preserved.
Missing required fields are errors.

**Request ids.** A reply/error must carry the request's `id`; otherwise
`IdMismatch`. A reply of kind request/event is `UnexpectedKind`.

## File descriptors
At most one fd per frame, sent with SCM_RIGHTS attached to the frame's first byte;
the receiver reads that byte with `recvmsg`. The envelope `fd` marker must equal
whether an fd arrived (`FdMismatch` otherwise). Received fds are CLOEXEC. 0 or 1 fds
only: more is `BadFdCount`, a control buffer overflow (more than 12) is
`ControlTruncated`; all received fds are closed on error.

## Peer identity
`Connection::peer()` / `peer_credentials()` return uid/gid/pid from SO_PEERCRED,
captured by the kernel at connect. Nothing in the JSON is identity. All Albox apps
share one uid, so per-app policy is each service's job.

## Subscriptions
Events carry `{"epoch":E,"seq":N,"data":...}` (`Event`). `seq` is monotonic from 1
within an epoch; a publisher restart picks a new epoch. `EventLog` is bounded; a
subscriber whose cursor was overwritten, or whose epoch differs, gets a `Gap`
(current epoch/seq) and must fetch a fresh snapshot, then resume from it. A
subscriber detects a skipped event with `Cursor::apply`. No exactly-once guarantee.

## alboxctl
```
alboxctl --socket PATH [--timeout MS] [--watch] OP [JSON_PAYLOAD]
alboxctl --bus PATH --broker-uid UID --to ID [--as ID] [--timeout MS] [--watch] OP [JSON_PAYLOAD]
```
Direct socket mode prints reply JSON on stdout (exit 0); an error reply prints on
stderr (exit 1); connection/protocol/usage errors exit 2. Bus mode uses `root` as
the hello identity unless `--as` is given. It prints a successful reply JSON on
stdout (exit 0), remote errors such as `target_unavailable` on stderr (exit 1), and
connection/hello/protocol/usage errors on stderr (exit 2). In bus mode `--timeout`
is both the connect/hello retry budget and request deadline (default 5000 ms).
`--watch` prints events until the peer closes or the timeout expires. Direct
`--socket` behavior and exit codes are unchanged.

## v1.1: broker

The optional envelope fields `to` and `from` enable identity-addressed messages;
when absent they are omitted on the wire, preserving v1.0 serialization. The
broker socket is `/run/albox/ipc-broker.sock`. `BusClient::connect` and
`ReconnectingBus::ensure_connected` check the listener's `SO_PEERCRED` uid
against `expected_uid` before sending `hello`; on mismatch they drop the
connection immediately without sending bytes or retrying and return
`UnexpectedPeerUid`. On Linux, client-side `SO_PEERCRED` reflects
the listener's effective UID at `listen()`. A new peer must first send a
`hello` request to `com.albox.system.ipc-broker` with payload `{"id":"..."}`.
The broker verifies `root` using SO_PEERCRED or a daemon using its trusted identity
file (`cred.pid > 0 && cred.uid == entry.uid` and `/proc/<pid>/stat` `starttime`
liveness check; no `/proc/<pid>/exe` readlink, requiring unique UIDs across
`identity.d` and the broker uid). App ids have the form
`com.albox.app.<name>` (non-empty lowercase ASCII letters, digits or hyphens; at
most 64 bytes total). The broker asks `com.albox.system.dispatcher` with an
`identify_pid` request containing the peer pid, from
`com.albox.system.ipc-broker`; one 1-second deadline covers the write and reply
wait. The reply's `app_id` and `start_time` must match the claimed id and the
process starttime read before the query, and starttime is re-read after the reply.
Every failure refuses the hello as `identity_refused`. The dispatcher must reject
`identify_pid` requests from anyone other than the broker. This check is inert
until C5 (T848) binds the dispatcher to the bus with `com.albox.app.<name>` ids;
until then, app hellos are refused because no dispatcher is bound. On success the
broker replies with the bound id.

Requests are addressed with `to`; the broker stamps `from`, replaces request ids,
and maps replies back to the caller's id. An unavailable target fails immediately.
The broker has no broadcast or persistence, and supports opt-in `reply_fd`
forwarding for policy-allowed replies plus `watch_peer` / `peer_state` for
`root` and `com.albox.system.*`.
It permits 64 connections, 16 simultaneous unbound peers, and 64 pending requests
per caller. Requests remain limited to 4 KiB and received replies/events to 64 KiB.
Only a matched `Kind::Reply` for a request whose interface sets `reply_fd = true`
(when policy is enabled) may carry 1 `SCM_RIGHTS` fd. Without policy, all fds are
refused (`fd_not_allowed`). `hello`, `Kind::Request`, `Kind::Event`, `Kind::Error`,
unmatched replies, and `Waiter::Broker` replies drop any attached fd. The broker
owns the `OwnedFd` on the sender's connection-thread stack and closes its copy on
success and every error; it never stores an fd in `State::pending` or any shared
queue. Before `sendmsg` with an fd, the broker checks `TIOCOUTQ` (`SIOCOUTQ` alias)
under the target's write lock; on error or `>= max_target_outq_bytes` (default
`4096`), it drops the fd, records a `fd_limit` drop note, and replies `fd_limit` to
the caller without closing the caller socket. Post-byte-0 `sendmsg` failures
(`ETOOMANYREFS`, `ENOBUFS`, timeout, I/O) shut down only the target socket.

`watch_peer` is restricted to `root` and `com.albox.system.*` (apps receive
`permission_denied`) and capped at 64 distinct watched ids per peer
(`too_many_pending`; re-watching an already-watched id is idempotent). It returns
`{ present, instance_id }` (`instance_id` is monotonic `>= 1` per `hello` bind, or
`0` when absent). On bind/disconnect the broker emits bare `peer_state` events
`{ id, present, instance_id }` with `from == "com.albox.system.ipc-broker"`;
delivery order across threads is not guaranteed, so consumers must verify `from`,
track `(highest_instance_id, present)` per watched `id`, and reset on reconnect.
Watcher registrations are cleaned up on disconnect. Identity files must be regular, owned by the
configured trusted owner and not group/other writable. Without the flags
`--interface-dir DIR --acl-dir DIR`, this is an identity gate, not authorization;
the broker does not decide which bound service may call another. With both flags
set, the broker loads the `schema = 1` interface and ACL files before binding the
socket (failing closed on unsafe, missing, duplicate, or invalid files) and
enforces coarse request caller ACLs and event recipient ACLs with zero payload
parsing.
The unauthenticated pre-hello connection flood is bounded by the connection limits.

Broker errors are `identity_refused`, `id_in_use`, `bad_envelope`,
`target_unavailable`, `fd_not_allowed`, `fd_limit`, `too_large`, `too_many_pending`,
`unknown_op`, and `permission_denied`. Pre-hello peers are limited to 16 (64 total); each caller may hold
64 pending requests. A local client can still consume those unbound slots briefly,
so a hello flood can delay new peers by a timeout window; application isolation is
handled separately (T826). An app hello holds its unbound slot for up to one second
while verification runs; 16 concurrent app hellos can delay other hellos, the same
exposure as C1's two-second pre-hello deadline.

**Trust.** Daemon and app starttime is read at verification time, not at accept.
A peer that exits after hello whose pid is reused by the claimed process before
verification could pass; this needs a pid wrap within about one second and is a
residual risk shared with C1. A daemon hello checks `cred.pid > 0 && cred.uid == entry.uid` and `/proc/<pid>/stat`
`starttime` at bind time only (no `/proc/<pid>/exe` readlink; unique UIDs are
required across `identity.d` and the broker uid). Without the flags, the broker supplies identity routing, not
per-service authorization; with `--interface-dir DIR --acl-dir DIR`, it adds
coarse caller/event ACLs, while per-key ACLs and live launcher authorization
stay in the services.

A broker closes connections on EOF and during process exit. It accepts idle peers;
a frame that has started must complete within the two-second frame deadline.


The bus client preserves received `OwnedFd`s in `inbound: VecDeque<Received>`
for queued `Request`/`Event` frames only; stale `Reply`/`Error` frames are
discarded immediately with any attached fd dropped. `request_with_fd`,
`recv_received`, and `reply_with_fd` expose fd handling on both `BusClient` and
`ReconnectingBus`; callers receiving fd replies must use `recv_received()` /
`request_with_fd()` because `recv()` and `request()` drop unexpected fds and
return `Err(Error::FdMismatch { .. })` while keeping the stream open.
It treats a full inbound queue or terminal stream/protocol error as
closed: it clears queued messages and any buffered partial frame, closes the
stream, and returns `Closed` on subsequent calls. Any `recv` timeout (idle or
mid-frame) and `Error::Remote` (such as `target_unavailable`) leave the stream
open; partial frame bytes and any attached fd are preserved for the next read,
so one frame may span several `recv` calls (each with its own deadline). EOF,
I/O errors, malformed frames, and inbound queue saturation close the stream.

`ReconnectingBus` wraps a single-connection `BusClient` for callers that need
non-blocking reconnect with bounded exponential backoff (`ReconnectPolicy`).
Each `ensure_connected()` call makes at most one connect+hello attempt (with
the same fail-closed `UnexpectedPeerUid`, `peer_credentials`, and `PathTooLong`
handling as `BusClient::connect`). While a backoff window is active it returns
`Ok(ConnectState::Backoff(remaining))` without touching the socket; callers
can inspect the remaining window via `retry_after()`. `recv()` returns
`(generation, Message)` and `reply()`/`reply_error()` require the matching
`generation`, returning `Err(Error::Closed)` for stale requests so a reply from
before a broker restart cannot be misrouted after request ids reset to 1.
Broker restart drops in-flight requests and subscriptions; on
`ConnectState::Reconnected` callers must clear stale state and re-subscribe.
Deliberately dropped frames are recorded in a bounded 64-entry
broker ring; stderr reports at most eight drops per connection followed by one
suppression notice. Non-policy drop lines include only the bound id and message
id; policy denial drop lines (`unknown_op`, `request_denied`, `event_denied`)
also include `to` and `op` when valid ASCII (otherwise `-`).
