use std::path::Path;

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture_spec =
        manifest_dir.join("files/albox-ipc/com.albox.system.fixture.interface.toml");
    let broker_spec =
        manifest_dir.join("../../files/albox-ipc/com.albox.system.ipc-broker.interface.toml");

    albox_ipc_codegen::generate(&fixture_spec).expect("generate fixture interface");
    albox_ipc_codegen::generate(&broker_spec).expect("generate broker interface");
}
