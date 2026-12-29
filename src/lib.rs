//! Albox IPC: 4-byte little-endian length prefix + versioned JSON over Unix
//! stream sockets, with kernel peer identity (SO_PEERCRED) and one optional
//! fd per frame (SCM_RIGHTS). Synchronous; no async runtime. See docs/protocol.md.

pub mod broker;
mod bus;
mod client;
pub mod debuglog;
mod error;
mod fd;
mod frame;
mod message;
mod peer;
mod policy;
mod server;
mod subscription;

pub use bus::{BusClient, ConnectState, ReconnectPolicy, ReconnectingBus};
pub use client::Client;
pub use error::{Error, Result};
pub use frame::{
    read_frame, recv_message, send_message, write_frame, Deadline, Received, MAX_REPLY_LEN,
    MAX_REQUEST_LEN,
};
pub use message::{decode, encode, Kind, Message, Version, VERSION};
pub use peer::{peer_credentials, PeerCred};
pub use server::{Connection, Server};
pub use subscription::{Cursor, Event, EventLog, Gap};
