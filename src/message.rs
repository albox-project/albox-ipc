use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

pub const VERSION: Version = Version { major: 1, minor: 1 };

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Request,
    Reply,
    Error,
    Event,
}

/// The v1 envelope. `extra` preserves unknown (minor-version) fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub version: Version,
    pub id: u64,
    pub kind: Kind,
    pub op: String,
    pub payload: Value,
    /// True when exactly one fd travels with this frame.
    #[serde(default)]
    pub fd: bool,
    /// Broker destination identity (v1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Broker-stamped sender identity (v1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Message {
    pub fn new(kind: Kind, id: u64, op: impl Into<String>, payload: Value) -> Self {
        Message {
            version: VERSION,
            id,
            kind,
            op: op.into(),
            payload,
            fd: false,
            to: None,
            from: None,
            extra: Map::new(),
        }
    }
    pub fn with_to(mut self, to: impl Into<String>) -> Self {
        self.to = Some(to.into());
        self
    }
}

pub fn encode(msg: &Message) -> Result<Vec<u8>> {
    serde_json::to_vec(msg).map_err(|e| Error::Malformed(e.to_string()))
}

/// Strict decode: unsupported major is reported before field validation.
pub fn decode(bytes: &[u8]) -> Result<Message> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| Error::Malformed(e.to_string()))?;
    let major = value
        .get("version")
        .and_then(|v| v.get("major"))
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Malformed("missing version.major".into()))?;
    if major != u64::from(VERSION.major) {
        return Err(Error::UnsupportedMajor(major));
    }
    serde_json::from_value(value).map_err(|e| Error::Malformed(e.to_string()))
}
