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
