# albox-ipc

Shared IPC crate for Albox services (compositor, dispatcher, registry, audio,
notifier) plus the `alboxctl` CLI. Synchronous, no async runtime, no D-Bus.
Wire contract: [docs/protocol.md](docs/protocol.md). License: Unlicense.

    cargo test --workspace --locked -- --nocapture
    cargo run --bin alboxctl -- --help

## Board check

Cross-build for aarch64 musl (host only), then run the static test
executables on the board. `ALBOXCTL_BIN` points the alboxctl tests at the
target binary instead of the compile-time host path.

    cargo zigbuild --locked --release --target aarch64-unknown-linux-musl --bins
    cargo zigbuild --locked --target aarch64-unknown-linux-musl --tests
    # on the board, per test exe:
    ALBOXCTL_BIN=/tmp/albox-ipc-board/alboxctl ./<exe> --nocapture --test-threads=1

## IPC broker

`albox-ipc-broker --socket PATH --identity-dir DIR` provides a small identity-
addressed hub. Clients use `BusClient` for the hello handshake and routed request,
reply, and event messages. See the v1.1 broker section in the protocol document.
