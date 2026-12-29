# albox-ipc-codegen

Schema validator and `build.rs` Rust code generator for Albox IPC `schema = 1`
interface declarations (`*.interface.toml`) and ACL files (`*.acl.toml`).

## Usage

In a service API crate's `build.rs`:

```rust
use std::path::Path;

fn main() {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("files/albox-ipc/com.albox.system.example.interface.toml");
    albox_ipc_codegen::generate(&spec).expect("codegen failed");
}
```

Include the generated file from `src/lib.rs`:

```rust
include!(concat!(env!("OUT_DIR"), "/com_albox_system_example.rs"));
```

For schema validation without code generation (for example in contract tests),
use `albox_ipc_codegen::schema::{parse_interface, parse_acl}`.
