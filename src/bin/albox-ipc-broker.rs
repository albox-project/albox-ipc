use albox_ipc::broker::{prepare_socket_path, Broker, BrokerConfig};
use std::path::PathBuf;
fn main() {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut dir = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket = args.next().map(PathBuf::from),
            "--identity-dir" => dir = args.next().map(PathBuf::from),
            _ => {
                eprintln!("usage: albox-ipc-broker --socket PATH --identity-dir DIR");
                std::process::exit(2)
            }
        }
    }
    let (Some(socket), Some(dir)) = (socket, dir) else {
        eprintln!("usage: albox-ipc-broker --socket PATH --identity-dir DIR");
        std::process::exit(2)
    };
    if let Err(e) = prepare_socket_path(&socket) {
        eprintln!("albox-ipc-broker: already running or invalid socket path: {e}");
        std::process::exit(1)
    }
    let cfg = BrokerConfig::new(&socket, &dir);
    match Broker::start(cfg) {
        Ok(_) => {
            let n = albox_ipc::broker::load_identities(&dir, 0).len();
            println!(
                "albox-ipc-broker: ready {} identities={n}",
                socket.display()
            );
            loop {
                std::thread::park();
            }
        }
        Err(e) => {
            eprintln!("albox-ipc-broker: {e}");
            std::process::exit(1)
        }
    }
}
