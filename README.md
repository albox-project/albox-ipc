# albox-ipc

Shared IPC crate for Albox services (compositor, dispatcher, registry, audio,
notifier) plus the `alboxctl` CLI. Synchronous, no async runtime, no D-Bus.
Wire contract: [docs/protocol.md](docs/protocol.md). License: Unlicense.

    cargo test --workspace --locked -- --nocapture
    cargo run --bin alboxctl -- --help
