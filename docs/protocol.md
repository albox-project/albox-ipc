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
```
Prints the reply message JSON on stdout (exit 0). An `error` reply prints on stderr,
exit 1. Connection/protocol/usage errors: message on stderr, exit 2. `--watch` then
prints events until the peer closes or `--timeout` passes with none. It uses only the
caller's own identity, never starts a daemon.

## v1.1: broker

The optional envelope fields `to` and `from` enable identity-addressed messages;
when absent they are omitted on the wire, preserving v1.0 serialization. The
broker socket is `/run/albox/ipc-broker.sock`. A new peer must first send a
`hello` request to `com.albox.system.ipc-broker` with payload `{"id":"..."}`.
The broker verifies `root` using SO_PEERCRED or a daemon using its trusted identity
file and `/proc` executable identity. App identities are refused until app
verification is implemented. On success it replies with the bound id.

Requests are addressed with `to`; the broker stamps `from`, replaces request ids,
and maps replies back to the caller's id. An unavailable target fails immediately.
The broker has no broadcast, subscriptions, persistence, policy or fd passing.
It permits 64 connections, 16 simultaneous unbound peers, and 64 pending requests
per caller. Requests remain limited to 4 KiB and received replies/events to 64 KiB.
Frames with descriptors are refused. Identity files must be regular, owned by the
configured trusted owner and not group/other writable. This is an identity gate,
not authorization; the broker does not decide which bound service may call another.
The unauthenticated pre-hello connection flood is bounded by the connection limits.

Broker errors are `identity_refused`, `id_in_use`, `bad_envelope`,
`target_unavailable`, `fd_not_allowed`, `too_large`, `too_many_pending`, and
`unknown_op`. Pre-hello peers are limited to 16 (64 total); each caller may hold
64 pending requests. A local client can still consume those unbound slots briefly,
so a hello flood can delay new peers by a timeout window; application isolation is
handled separately (T826).

**Trust.** A daemon hello checks its uid, executable path, and process starttime
at bind time only. A same-uid process can pass a connected descriptor to a child
that subsequently execs, so executable verification is not stronger than the uid
boundary. The broker supplies identity routing, not per-service authorization.

A broker closes connections on EOF and during process exit. It accepts idle peers;
a frame that has started must complete within the two-second frame deadline.


The bus client treats a full inbound queue or terminal stream/protocol error as
closed: it clears queued messages, closes the stream, and returns `Closed` on
subsequent calls. Deliberately dropped frames are recorded in a bounded 64-entry
broker ring; stderr reports at most eight drops per connection followed by one
suppression notice, and drop lines include only the bound id and message id.
