//! alboxctl: send one request to a named socket or the Albox message bus.
//! Bus identity defaults to root; --as selects the identity used for hello.
use albox_ipc::{BusClient, Client, Error, Kind};
use serde_json::Value;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: alboxctl (--socket PATH | --bus PATH --broker-uid UID --to ID [--as ID]) [--timeout MS] [--watch] OP [JSON_PAYLOAD]

Send request OP (payload defaults to null) and print the reply message as JSON.
  --socket PATH   direct Unix socket mode
  --bus PATH      connect to the Albox message bus
  --broker-uid UID expected broker SO_PEERCRED uid (required with --bus)
  --to ID         target identity (required with --bus)
  --as ID         bus hello identity (default root; bus mode only)
  --timeout MS    operation deadline (default 5000)
                  in bus mode, both connect/hello retry budget and request deadline
  --watch         after the reply, print event messages until closed or timeout
  --help          show this help";

fn run() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1);
    let (mut socket, mut bus, mut broker_uid, mut to, mut as_id, mut timeout, mut watch) =
        (None, None, None::<u32>, None, None, 5000u64, false);
    let mut pos: Vec<String> = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--socket" => socket = Some(args.next().ok_or("--socket needs a value")?),
            "--bus" => bus = Some(args.next().ok_or("--bus needs a value")?),
            "--broker-uid" => {
                broker_uid = Some(
                    args.next()
                        .ok_or("--broker-uid needs a value")?
                        .parse()
                        .map_err(|_| "bad --broker-uid")?,
                )
            }
            "--to" => to = Some(args.next().ok_or("--to needs a value")?),
            "--as" => as_id = Some(args.next().ok_or("--as needs a value")?),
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
    let bus_mode = match (socket, bus) {
        (Some(_), Some(_)) => return Err("--socket and --bus are mutually exclusive".into()),
        (Some(path), None) => {
            if to.is_some() || as_id.is_some() || broker_uid.is_some() {
                return Err("--to, --as and --broker-uid require --bus".into());
            }
            Some((false, path))
        }
        (None, Some(path)) => Some((true, path)),
        (None, None) => return Err("exactly one of --socket or --bus is required".into()),
    };
    let (is_bus, path) = bus_mode.unwrap();
    if is_bus && to.is_none() {
        return Err("--bus requires --to".into());
    }
    let broker_uid = if is_bus {
        Some(broker_uid.ok_or("--bus requires --broker-uid")?)
    } else {
        None
    };
    if pos.is_empty() || pos.len() > 2 {
        return Err("expected OP [JSON_PAYLOAD]".into());
    }
    let payload: Value = match pos.get(1) {
        Some(p) => serde_json::from_str(p).map_err(|e| format!("bad payload JSON: {e}"))?,
        None => Value::Null,
    };
    let timeout = Duration::from_millis(timeout);
    if is_bus {
        let mut client = BusClient::connect(
            &path,
            as_id.unwrap_or_else(|| "root".into()),
            timeout,
            broker_uid.unwrap(),
        )
        .map_err(|e| format!("connect bus {path}: {e}"))?;
        let reply = match client.request(to.as_deref().unwrap(), &pos[0], payload, timeout) {
            Ok(reply) => reply,
            Err(Error::Remote { code, message }) => {
                eprintln!("remote error {code}: {message}");
                return Ok(ExitCode::from(1));
            }
            Err(e) => return Err(e.to_string()),
        };
        println!(
            "{}",
            serde_json::to_string(&reply).map_err(|e| e.to_string())?
        );
        if watch {
            loop {
                match client.recv(timeout) {
                    Ok(m) => println!("{}", serde_json::to_string(&m).map_err(|e| e.to_string())?),
                    Err(Error::Closed | Error::Timeout) => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
    } else {
        let mut client =
            Client::connect(&path, timeout).map_err(|e| format!("connect {path}: {e}"))?;
        let reply = client
            .request(&pos[0], payload)
            .map_err(|e| e.to_string())?;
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
                    Err(Error::Closed | Error::Timeout) => break,
                    Err(e) => return Err(e.to_string()),
                }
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
