//! Shared `schema = 1` TOML types and validators for Albox IPC interface and ACL files.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Validation or TOML parse error returned by `schema` helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError(pub String);

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchemaError {}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceFile {
    pub schema: u32,
    pub service: String,
    pub version: u32,
    pub summary: Option<String>,
    #[serde(default)]
    pub requests: BTreeMap<String, RequestSpec>,
    #[serde(default)]
    pub events: BTreeMap<String, EventSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    pub summary: Option<String>,
    pub auth_note: Option<String>,
    #[serde(default)]
    pub strict_request: bool,
    #[serde(default)]
    pub reply_fd: bool,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub payload: BTreeMap<String, FieldSpec>,
    #[serde(default)]
    pub reply: BTreeMap<String, FieldSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventSpec {
    pub summary: Option<String>,
    pub subscribed_via: String,
    #[serde(default = "default_true")]
    pub wrapped: bool,
    pub payload: BTreeMap<String, FieldSpec>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSpec {
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default = "default_true")]
    pub required: bool,
    pub items: Option<ArrayItems>,
    pub fields: Option<BTreeMap<String, FieldSpec>>,
    pub discriminator: Option<String>,
    pub variants: Option<BTreeMap<String, BTreeMap<String, FieldSpec>>>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ArrayItems {
    Scalar(String),
    Object(ArrayObjectItems),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArrayObjectItems {
    #[serde(rename = "type")]
    pub ty: String,
    pub fields: BTreeMap<String, FieldSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclFile {
    pub schema: u32,
    pub service: String,
    #[serde(default)]
    pub requests: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub events: BTreeMap<String, EventAcl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventAcl {
    pub to: Vec<String>,
}

/// Checks ASCII `[a-z][a-z0-9_]*` with no consecutive underscores `__`.
pub fn is_valid_op_or_code(s: &str, max_len: Option<usize>) -> bool {
    if s.is_empty() {
        return false;
    }
    if let Some(max) = max_len {
        if s.len() > max {
            return false;
        }
    }
    if s.contains("__") {
        return false;
    }
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

fn is_valid_concrete_id(s: &str, prefix: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    let Some(name) = s.strip_prefix(prefix) else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub fn is_valid_service_id(s: &str) -> bool {
    is_valid_concrete_id(s, "com.albox.system.")
}

pub fn is_valid_pattern(s: &str) -> bool {
    matches!(s, "any" | "root" | "com.albox.system.*" | "com.albox.app.*")
        || is_valid_concrete_id(s, "com.albox.system.")
        || is_valid_concrete_id(s, "com.albox.app.")
}

pub fn is_valid_scalar_type(s: &str) -> bool {
    matches!(
        s,
        "string" | "int" | "uint" | "bool" | "object" | "array" | "any"
    )
}

pub fn is_valid_array_scalar_type(s: &str) -> bool {
    matches!(s, "string" | "int" | "uint" | "bool" | "object" | "any")
}

/// Extracts the service id stem from `<service>.interface.toml` or `<service>.toml`.
pub fn service_stem_from_path(path: &Path) -> Result<String, SchemaError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SchemaError(format!("invalid UTF-8 filename: {}", path.display())))?;
    let stem = file_name
        .strip_suffix(".interface.toml")
        .or_else(|| file_name.strip_suffix(".toml"))
        .ok_or_else(|| {
            SchemaError(format!(
                "expected filename ending in .interface.toml or .toml: {file_name}"
            ))
        })?;
    if !is_valid_service_id(stem) {
        return Err(SchemaError(format!(
            "filename stem {stem:?} is not a valid service id"
        )));
    }
    Ok(stem.to_owned())
}

fn validate_field(name: &str, spec: &FieldSpec, is_request_payload: bool) -> Result<(), SchemaError> {
    if !is_valid_scalar_type(&spec.ty) {
        return Err(SchemaError(format!(
            "field {name}: invalid type {:?}",
            spec.ty
        )));
    }
    match spec.ty.as_str() {
        "array" => {
            let items = spec
                .items
                .as_ref()
                .ok_or_else(|| SchemaError(format!("field {name}: array requires items")))?;
            match items {
                ArrayItems::Scalar(s) => {
                    if !is_valid_array_scalar_type(s) {
                        return Err(SchemaError(format!(
                            "field {name}: invalid array item scalar type {s:?}"
                        )));
                    }
                }
                ArrayItems::Object(obj) => {
                    if is_request_payload {
                        return Err(SchemaError(format!(
                            "field {name}: array of structured objects is not allowed in request payload"
                        )));
                    }
                    if obj.ty != "object" {
                        return Err(SchemaError(format!(
                            "field {name}: array object items must have type = \"object\""
                        )));
                    }
                    for (k, v) in &obj.fields {
                        validate_field(&format!("{name}[].{k}"), v, false)?;
                    }
                }
            }
            if spec.fields.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: array cannot have fields"
                )));
            }
            if spec.discriminator.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: array cannot have discriminator"
                )));
            }
            if spec.variants.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: array cannot have variants"
                )));
            }
        }
        "object" => {
            if spec.items.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: object cannot have items"
                )));
            }
            if is_request_payload
                && (spec.fields.is_some()
                    || spec.discriminator.is_some()
                    || spec.variants.is_some())
            {
                return Err(SchemaError(format!(
                    "field {name}: structured object is not allowed in request payload"
                )));
            }
            if spec.fields.is_some()
                && (spec.discriminator.is_some() || spec.variants.is_some())
            {
                return Err(SchemaError(format!(
                    "field {name}: object cannot combine fields with discriminator/variants"
                )));
            }
            if let Some(fields) = &spec.fields {
                for (k, v) in fields {
                    validate_field(&format!("{name}.{k}"), v, false)?;
                }
            }
            match (&spec.discriminator, &spec.variants) {
                (Some(_), None) => {
                    return Err(SchemaError(format!(
                        "field {name}: discriminator requires variants"
                    )));
                }
                (None, Some(_)) => {
                    return Err(SchemaError(format!(
                        "field {name}: variants requires discriminator"
                    )));
                }
                (Some(disc), Some(variants)) => {
                    if disc.is_empty() {
                        return Err(SchemaError(format!(
                            "field {name}: discriminator must be non-empty"
                        )));
                    }
                    if variants.is_empty() {
                        return Err(SchemaError(format!(
                            "field {name}: variants must be non-empty"
                        )));
                    }
                    for (tag, vfields) in variants {
                        for (k, v) in vfields {
                            if k == disc {
                                return Err(SchemaError(format!(
                                    "field {name}<{tag}>.{k}: variant field cannot match discriminator {disc:?}"
                                )));
                            }
                            validate_field(&format!("{name}<{tag}>.{k}"), v, false)?;
                        }
                    }
                }
                (None, None) => {}
            }
        }
        _ => {
            if spec.items.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: non-array cannot have items"
                )));
            }
            if spec.fields.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: non-object cannot have fields"
                )));
            }
            if spec.discriminator.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: non-object cannot have discriminator"
                )));
            }
            if spec.variants.is_some() {
                return Err(SchemaError(format!(
                    "field {name}: non-object cannot have variants"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_interface(iface: &InterfaceFile) -> Result<(), SchemaError> {
    if iface.schema != 1 {
        return Err(SchemaError(format!(
            "interface schema must be 1, got {}",
            iface.schema
        )));
    }
    if iface.version < 1 {
        return Err(SchemaError("interface version must be >= 1".into()));
    }
    if !is_valid_service_id(&iface.service) {
        return Err(SchemaError(format!(
            "invalid service id {:?}",
            iface.service
        )));
    }
    if iface.requests.is_empty() {
        return Err(SchemaError(
            "interface must declare at least one request".into(),
        ));
    }
    for (op, req) in &iface.requests {
        if !is_valid_op_or_code(op, Some(64)) {
            return Err(SchemaError(format!("invalid request op {op:?}")));
        }
        for err in &req.errors {
            if !is_valid_op_or_code(err, None) {
                return Err(SchemaError(format!(
                    "invalid error code {err:?} in request {op}"
                )));
            }
        }
        for (k, v) in &req.payload {
            validate_field(&format!("requests.{op}.payload.{k}"), v, true)?;
        }
        for (k, v) in &req.reply {
            validate_field(&format!("requests.{op}.reply.{k}"), v, false)?;
        }
    }
    for (op, ev) in &iface.events {
        if !is_valid_op_or_code(op, Some(64)) {
            return Err(SchemaError(format!("invalid event op {op:?}")));
        }
        if !iface.requests.contains_key(&ev.subscribed_via) {
            return Err(SchemaError(format!(
                "event {op}: subscribed_via {:?} missing from requests",
                ev.subscribed_via
            )));
        }
        for (k, v) in &ev.payload {
            validate_field(&format!("events.{op}.payload.{k}"), v, false)?;
        }
        if ev.wrapped {
            let keys: BTreeSet<&str> = ev.payload.keys().map(String::as_str).collect();
            let expected: BTreeSet<&str> = ["epoch", "seq", "data"].into_iter().collect();
            if keys != expected {
                return Err(SchemaError(format!(
                    "wrapped event {op} payload must have exact keys epoch, seq, data"
                )));
            }
            if ev.payload["epoch"].ty != "uint" {
                return Err(SchemaError(format!("event {op}: epoch must be uint")));
            }
            if ev.payload["seq"].ty != "uint" {
                return Err(SchemaError(format!("event {op}: seq must be uint")));
            }
        }
    }
    Ok(())
}

fn validate_pattern_list(ctx: &str, patterns: &[String]) -> Result<(), SchemaError> {
    if patterns.is_empty() {
        return Err(SchemaError(format!("{ctx}: pattern list must be non-empty")));
    }
    let mut seen = BTreeSet::new();
    for p in patterns {
        if !is_valid_pattern(p) {
            return Err(SchemaError(format!("{ctx}: invalid pattern {p:?}")));
        }
        if !seen.insert(p.as_str()) {
            return Err(SchemaError(format!("{ctx}: duplicate pattern {p:?}")));
        }
    }
    Ok(())
}

pub fn validate_acl(acl: &AclFile) -> Result<(), SchemaError> {
    if acl.schema != 1 {
        return Err(SchemaError(format!(
            "acl schema must be 1, got {}",
            acl.schema
        )));
    }
    if !is_valid_service_id(&acl.service) {
        return Err(SchemaError(format!(
            "invalid service id {:?}",
            acl.service
        )));
    }
    for (op, callers) in &acl.requests {
        if !is_valid_op_or_code(op, Some(64)) {
            return Err(SchemaError(format!("invalid acl request op {op:?}")));
        }
        validate_pattern_list(&format!("acl.requests.{op}"), callers)?;
    }
    for (op, ev) in &acl.events {
        if !is_valid_op_or_code(op, Some(64)) {
            return Err(SchemaError(format!("invalid acl event op {op:?}")));
        }
        validate_pattern_list(&format!("acl.events.{op}.to"), &ev.to)?;
    }
    Ok(())
}

pub fn parse_interface(
    toml_src: &str,
    expected_service: Option<&str>,
) -> Result<InterfaceFile, SchemaError> {
    let iface: InterfaceFile =
        toml::from_str(toml_src).map_err(|e| SchemaError(format!("parse interface: {e}")))?;
    validate_interface(&iface)?;
    if let Some(exp) = expected_service {
        if iface.service != exp {
            return Err(SchemaError(format!(
                "interface service {:?} does not match expected {exp:?}",
                iface.service
            )));
        }
    }
    Ok(iface)
}

pub fn parse_acl(toml_src: &str, expected_service: Option<&str>) -> Result<AclFile, SchemaError> {
    let acl: AclFile =
        toml::from_str(toml_src).map_err(|e| SchemaError(format!("parse acl: {e}")))?;
    validate_acl(&acl)?;
    if let Some(exp) = expected_service {
        if acl.service != exp {
            return Err(SchemaError(format!(
                "acl service {:?} does not match expected {exp:?}",
                acl.service
            )));
        }
    }
    Ok(acl)
}
