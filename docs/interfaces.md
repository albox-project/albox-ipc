# Albox IPC interface and ACL file formats

> Status: `albox-ipc-broker` loads and enforces these files when started with `--interface-dir DIR --acl-dir DIR` (default off; image integration is still planned). See `docs/protocol.md` for current broker behaviour.

This document specifies the `schema = 1` TOML declaration files for Albox IPC bus services:

- **Interface files** (`*.interface.toml`) describe the **shape** of a service's `Kind::Request` operations, replies, errors, and `Kind::Event` payloads. They carry no access policy and no `callers` key.
- **ACL files** (`*.acl.toml`) declare which bound identities may send each request and receive each event.

Bus terminology is used throughout: `Kind::Request`, `Kind::Reply`, `Kind::Error`, `Kind::Event`, `[requests.<op>]`, `[events.<op>]`, and per-service enums (`BrokerOp`, `RegistryOp`, `RegistryEvent`, `DispatcherOp`, `DispatcherEvent`).

## Scope and file locations

- **Source paths** in each owning service repository:
  - Service interface declarations live at `<api-crate>/files/albox-ipc/<service-id>.interface.toml` (single canonical copy bundled by `cargo package` and read by `build.rs` via `CARGO_MANIFEST_DIR`).
  - The broker's own interface file stays at `files/albox-ipc/com.albox.system.ipc-broker.interface.toml`.
  - Runtime ACL files stay at repo-root `files/albox-ipc/<service-id>.acl.toml` (for every bus service except `com.albox.system.ipc-broker`; not baked into published API crates).
- **Target rootfs install paths** (when image integration lands):
  - `/usr/share/albox-ipc/interfaces/<service-id>.toml`
  - `/etc/albox-ipc-broker/acl.d/<service-id>.toml`
  - Ownership and mode: `root:root`, files `0644`, parent directories `0755`.
- These files are separate from `/etc/albox-ipc-broker/identity.d/*.toml` (`{ id, exe, uid }`, parsed with `deny_unknown_fields`; `exe` is build-time metadata not read by `verify_daemon`) and `/etc/albox-preference/*.toml`.

### In-scope v1 bus services

- `com.albox.system.ipc-broker` — interface file only, no ACL file ([`files/albox-ipc/com.albox.system.ipc-broker.interface.toml`](../files/albox-ipc/com.albox.system.ipc-broker.interface.toml)); declares `hello`, `watch_peer`, and `peer_state`.
- `com.albox.system.registry` — interface and ACL files.
- `com.albox.system.dispatcher` — interface and ACL files.

### Out of scope for v1

- Direct Unix-socket services (compositor control socket, `albox-spawn`).
- Client-only components (`albox-launcher`, `albox-install`, `alboxregctl`, `alboxctl`).

## Interface file schema (`schema = 1`)

Interface files are TOML 1.0 documents parsed with `#[serde(deny_unknown_fields)]`. They describe wire shape only and contain no `callers` key.

### Top-level keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `schema` | `u32` | yes | Must be `1`. |
| `service` | `string` | yes | Bus service id; must match the filename stem before `.interface.toml` (or `.toml` when installed). |
| `version` | `u32` | yes | Contract version (`>= 1`) for review and humans; not negotiated on the wire. |
| `summary` | `string` | no | Short human-readable description of the service. |
| `[requests]` | table | yes | Non-empty map of `<op>` to request descriptor. |
| `[events]` | table | no | Map of `<op>` to event descriptor (default empty). |

### `[requests.<op>]`

`<op>` must be ASCII matching `[a-z][a-z0-9_]*` with no consecutive underscores `__`, 1–64 bytes. Unknown fields are rejected.

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `summary` | `string` | no | Short description of the request. |
| `auth_note` | `string` | no | Documents dynamic service-side checks only; never enforces policy. |
| `strict_request` | `bool` | no | Default `false`. Set `true` when the service rejects unknown request payload fields; `false` when it ignores them. Affects compatibility rules below. |
| `reply_fd` | `bool` | no | Default `false`. Set `true` when a matched `Kind::Reply` may carry one `SCM_RIGHTS` fd (when broker policy is enabled). Generated `<Service>Client` methods call `BusClient::request(...)` and therefore return `FdMismatch` on `reply_fd = true` ops; callers must use `request_with_fd` / `reply_with_fd` directly. |
| `errors` | `string[]` | no | Default `[]`. Service-specific error codes, each matching `[a-z][a-z0-9_]*` with no consecutive underscores `__`. Broker-level errors (`identity_refused`, `id_in_use`, `bad_envelope`, `target_unavailable`, `fd_not_allowed`, `fd_limit`, `too_large`, `too_many_pending`, `unknown_op`, `permission_denied`) are defined once in `docs/protocol.md`. |
| `payload` | table | no | Map of field name to field descriptor (default empty). |
| `reply` | table | no | Map of field name to field descriptor (default empty). |

### `[events.<op>]`

`<op>` must be ASCII matching `[a-z][a-z0-9_]*` with no consecutive underscores `__`, 1–64 bytes. Unknown fields are rejected.

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `summary` | `string` | no | Short description of the event. |
| `subscribed_via` | `string` | yes | Must name a key in `[requests]` on the same service. |
| `wrapped` | `bool` | no | Default `true`. When `true`, the wire payload is the `albox_ipc::Event { epoch, seq, data }` envelope (`epoch: uint`, `seq: uint`, `data: <field descriptor>`). When `false`, the payload is bare (for example `{ epoch: uint, seq: uint }` on `app_state_gap`). |
| `payload` | table | yes | Always describes the **full wire payload** of the `Kind::Event` message (not only `data`). |

### Field descriptors

Used inside `payload`, `reply`, nested `fields`, and `variants`.

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `type` | `string` | yes | One of `"string"`, `"int"`, `"uint"`, `"bool"`, `"object"`, `"array"`, `"any"`. |
| `required` | `bool` | no | Default `true`. |
| `items` | string or table | when `type = "array"` | Scalar type string (excludes `"array"`) or `{ type = "object", fields = { ... } }` (unknown keys rejected). Rejected for other types. |
| `fields` | table | no | Map of nested field descriptors. Only valid when `type = "object"`; cannot be combined with `discriminator`/`variants`. |
| `discriminator` | `string` | no | Tag field name. Only valid when `type = "object"` together with non-empty `variants`. Variant field names may not equal `discriminator`. |
| `variants` | table | no | Non-empty map of string tag value to field table. Only valid when `type = "object"` and `discriminator` is set. |
| `summary` | `string` | no | Short description of the field. |

Additional codegen/schema constraints:
- `requests.*.payload` forbids structured `object` (`fields`, `discriminator`, or `variants`) and array-of-object `items`; bare `object`, `any`, and array of scalar remain allowed. Structured objects and array-of-object items belong in `reply` and `events.*.payload`.
- Field, discriminator, and variant keys must match ASCII `[a-z][a-z0-9_]*` with no consecutive underscores `__`. Non-rawable Rust keywords (`self`, `super`, `crate`) fail codegen; rawable keywords (such as `type`) escape as `r#`. Case-conversion collisions and request op `"new"` fail codegen.
- `Option<any>` (`Option<serde_json::Value>`) caveat: explicit JSON `null` deserializes as `None` and is dropped on re-serialize with `skip_serializing_if`.

### Receiver rule

The broker has no broadcast or subscription registry: services maintain subscriber lists and emit point-to-point `Kind::Event` messages. Without `--interface-dir`/`--acl-dir`, the broker relays `Kind::Event` from any bound peer without checking `op` or sender authorization; when the flags are enabled, the broker checks that `from` declares the event and `acl[from].events[op].to` matches `to`. Clients **MUST** verify that `message.from` equals the declaring service.

## ACL file schema (`schema = 1`)

ACL files live in `files/albox-ipc/<service-id>.acl.toml` and install to `/etc/albox-ipc-broker/acl.d/<service-id>.toml` (`root:root`, mode `0644`, parent directory `0755`). `com.albox.system.ipc-broker` ships **no** ACL file because `hello` is pre-hello identity verification.

ACL files are TOML 1.0 documents parsed with `#[serde(deny_unknown_fields)]`.

### Top-level keys

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `schema` | `u32` | yes | Must be `1`. |
| `service` | `string` | yes | Bus service id; must match the filename stem before `.acl.toml` (or `.toml` when installed). |
| `[requests]` | table | no | Maps `<op>` (`[a-z][a-z0-9_]*`, no `__`, 1–64 bytes) to a non-empty, deduplicated array of caller patterns (default empty). |
| `[events]` | table | no | Maps `<op>` (`[a-z][a-z0-9_]*`, no `__`, 1–64 bytes) to `{ to = [...] }`, a non-empty, deduplicated array of recipient patterns (default empty). The sender `from` is implicitly the file's `service`. |

Default-deny is the fixed broker enforcement behaviour when `--interface-dir` and `--acl-dir` are set: there is **no `default` key** in TOML. Omitting a declared request or event from `.acl.toml` is valid and denies it at runtime.

### Pattern grammar

Patterns are checked with plain ASCII rules (no regular expressions, and **no `"unbound"` token**):

- `"any"` — any bound identity.
- `"root"` — peer with `SO_PEERCRED` uid `root_uid` bound as `"root"`.
- `"com.albox.system.*"` — any bound daemon identity.
- `"com.albox.app.*"` — any bound app identity.
- Concrete id: `"com.albox.system.<name>"` or `"com.albox.app.<name>"` (max 64 bytes, `<name>` non-empty `[a-z0-9-]`).

### Dangling operation grants

An `<op>` present in `.acl.toml` but absent from the corresponding `.interface.toml` is a dangling grant. The broker loader warns and ignores it at runtime, while the image build fails during rootfs cross-reference checking.

### Layer responsibilities

| Concern | Single source of truth |
| --- | --- |
| Broker identity verification | `/etc/albox-ipc-broker/identity.d/*.toml` and `verify_app` |
| Interface shape contract | `/usr/share/albox-ipc/interfaces/*.toml` |
| Broker request/event ACL | `/etc/albox-ipc-broker/acl.d/*.toml` |
| Registry per-key ACL | `/etc/albox-preference/*.toml` |
| Dispatcher live-launcher check | `launcher_authorized` |

Using `com.albox.app.*` keeps image-configured launcher app ids single-source; reserved app-id rejection belongs in installer/catalog validation.

## Examples

### Interface example (`com.albox.system.example.interface.toml`)

```toml
schema = 1
service = "com.albox.system.example"
version = 1
summary = "Generic example service illustrating interface schema features"

[requests.list_items]
summary = "Return items visible to the caller"
strict_request = true
errors = ["not_found"]

[requests.list_items.payload]
filter = { type = "string", required = false }

[requests.list_items.reply]
items = { type = "array", items = { type = "object", fields = { id = { type = "string" }, count = { type = "uint" } } } }

[requests.subscribe]
summary = "Subscribe to example events"

[events.item_changed]
summary = "Wrapped event with discriminated variants"
subscribed_via = "subscribe"
wrapped = true

[events.item_changed.payload]
epoch = { type = "uint" }
seq = { type = "uint" }
data = { type = "object", discriminator = "kind", variants = { updated = { id = { type = "string" } }, cleared = {} } }

[events.item_gap]
summary = "Bare event emitted when subscriber falls behind"
subscribed_via = "subscribe"
wrapped = false

[events.item_gap.payload]
epoch = { type = "uint" }
seq = { type = "uint" }
```

### ACL example (`com.albox.system.example.acl.toml`)

```toml
schema = 1
service = "com.albox.system.example"

[requests]
list_items = ["root", "com.albox.system.*", "com.albox.app.*"]
subscribe = ["com.albox.system.watcher"]

[events.item_changed]
to = ["com.albox.system.watcher"]

[events.item_gap]
to = ["com.albox.system.watcher"]
```

## Versioning and compatibility

Three independent versions apply:

1. **`schema`** (`1`): TOML declaration syntax version; bump only on incompatible syntax changes.
2. **Wire protocol `version`** (`albox_ipc::VERSION`, `{ major: 1, minor: 1 }`): envelope framing, `to`/`from`, and `hello`.
3. **Interface `version`** (per service, integer `>= 1`): human/review contract version for that service's requests and events; not negotiated on the wire.

- **Additive (same `version`):** adding a new request, a new event, a new reply or event payload field, a new error code, or a new optional request payload field **only when `strict_request = false`**.
- **Breaking (bump `version`):** removing or renaming a request or event, removing or renaming a reply or event payload field, changing a field's `type`, adding a `required = true` request payload field, **adding any request payload field (even `required = false`) when `strict_request = true`**, changing `wrapped`, or **adding or removing** an event `variant` (clients reject unknown discriminator tag values).
- **ACL edits** do not bump interface `version` because access policy lives in a separate file.
- **Transitions:** breaking changes land as a coordinated image update with `version` bumped. When a backwards-compatible transition across releases is needed instead, add a new op name (leaving the old op untouched and `version` unchanged) and remove the old op in a later breaking `version` bump.

## Consumers

- Service crates validate and generate Rust bindings using `albox-ipc-codegen` (`pub mod schema` and `build.rs`).
- `albox-ipc-broker` accepts `--interface-dir DIR --acl-dir DIR` (both or neither, strict `O_NOFOLLOW`/owner/mode checks, fail closed on missing, unsafe, or unparseable files, bad patterns, or unknown service ids; warn-and-ignore on unknown op names).
- Planned image integration installs both directory trees and checks cross-references with Python `tomllib` at rootfs build time.
