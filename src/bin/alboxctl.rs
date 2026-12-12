//! alboxctl: send one request to a named socket and print the reply.
//! Runs with the caller's own identity only; there is no privilege override.
use albox_ipc::{Client, Kind};
use serde_json::Value;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: alboxctl --socket PATH [--timeout MS] [--watch] OP [JSON_PAYLOAD]

Send request OP (payload defaults to null) to the Unix socket PATH and print
the reply message as JSON on stdout. An error reply goes to stderr, exit 1.
  --socket PATH   socket to connect to (required)
  --timeout MS    per-operation deadline in milliseconds (default 5000)
  --watch         after the reply, print event messages until the peer closes
                  or no event arrives within the timeout
  --help          show this help";

fn run() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1);
    let (mut socket, mut timeout, mut watch) = (None, 5000u64, false);
    let mut pos: Vec<String> = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--socket" => socket = Some(args.next().ok_or("--socket needs a value")?),
            "--timeout" => {
                timeout = args
                    .next()
                    .ok_or("--timeout needs a value")?
                    .parse()
                    .map_err(|_| "bad --timeout")?
            }
            "--watch" => watch = true,
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => pos.push(a),
        }
    }
    let socket = socket.ok_or("missing --socket")?;
    if pos.is_empty() || pos.len() > 2 {
        return Err("expected OP [JSON_PAYLOAD]".into());
    }
    let payload: Value = match pos.get(1) {
        Some(p) => serde_json::from_str(p).map_err(|e| format!("bad payload JSON: {e}"))?,
        None => Value::Null,
    };
    let timeout = Duration::from_millis(timeout);
    let mut client =
        Client::connect(&socket, timeout).map_err(|e| format!("connect {socket}: {e}"))?;
    let reply = client
        .request(&pos[0], payload)
        .map_err(|e| e.to_string())?;
    // Any fd attached to the reply is dropped (closed): the CLI has no use for it.
    let text = serde_json::to_string(&reply.message).map_err(|e| e.to_string())?;
    if reply.message.kind == Kind::Error {
        eprintln!("{text}");
        return Ok(ExitCode::from(1));
    }
    println!("{text}");
    if watch {
        loop {
            match client.recv_event() {
                Ok(ev) => println!(
                    "{}",
                    serde_json::to_string(&ev.message).map_err(|e| e.to_string())?
                ),
                Err(albox_ipc::Error::Closed | albox_ipc::Error::Timeout) => break,
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("alboxctl: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
