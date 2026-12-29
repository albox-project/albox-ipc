use albox_ipc::broker::{prepare_socket_path, Broker, BrokerConfig};
use std::path::PathBuf;
fn main() {
    const USAGE: &str =
        "usage: albox-ipc-broker --socket PATH --identity-dir DIR [--interface-dir DIR --acl-dir DIR]";
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut dir = None;
    let mut interface_dir = None;
    let mut acl_dir = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => match args.next() {
                Some(v) => socket = Some(PathBuf::from(v)),
                None => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            },
            "--identity-dir" => match args.next() {
                Some(v) => dir = Some(PathBuf::from(v)),
                None => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            },
            "--interface-dir" => match args.next() {
                Some(v) => interface_dir = Some(PathBuf::from(v)),
                None => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            },
            "--acl-dir" => match args.next() {
                Some(v) => acl_dir = Some(PathBuf::from(v)),
                None => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            },
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(2)
            }
        }
    }
    let (Some(socket), Some(dir)) = (socket, dir) else {
        eprintln!("{USAGE}");
        std::process::exit(2)
    };
    if interface_dir.is_some() != acl_dir.is_some() {
        eprintln!("{USAGE}");
        std::process::exit(2)
    }
    if let Err(e) = prepare_socket_path(&socket) {
        eprintln!("albox-ipc-broker: already running or invalid socket path: {e}");
        std::process::exit(1)
    }
    let mut cfg = BrokerConfig::new(&socket, &dir);
    cfg.interface_dir = interface_dir;
    cfg.acl_dir = acl_dir;
    match Broker::start(cfg) {
        Ok(broker) => {
            let n = albox_ipc::broker::load_identities(&dir, 0).len();
            if let Some(stats) = broker.policy_stats() {
                println!(
                    "albox-ipc-broker: ready {} identities={n} interfaces={} acl_files={} denied_ops={}",
                    socket.display(),
                    stats.interfaces,
                    stats.acl_files,
                    stats.denied_ops
                );
            } else {
                println!(
                    "albox-ipc-broker: ready {} identities={n}",
                    socket.display()
                );
            }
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
