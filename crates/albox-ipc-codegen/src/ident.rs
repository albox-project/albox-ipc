use crate::CodegenError;
use std::collections::BTreeMap;

const NON_RAWABLE_KEYWORDS: &[&str] = &["self", "Self", "super", "crate"];

const RAWABLE_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "static", "struct", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "become", "box", "do", "final", "macro", "override", "priv",
    "try", "typeof", "unsized", "virtual", "yield",
];

fn is_valid_key(name: &str) -> bool {
    if name.is_empty() || name.contains("__") {
        return false;
    }
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Validates a field/op/event/discriminator/variant key and maps it to a Rust
/// identifier. Returns `(ident, needs_serde_rename)`.
pub(crate) fn rust_field_ident(name: &str, ctx: &str) -> Result<(String, bool), CodegenError> {
    if !is_valid_key(name) {
        return Err(CodegenError::Ident(format!(
            "{ctx}: invalid key {name:?} (must match [a-z][a-z0-9_]* with no '__')"
        )));
    }
    if NON_RAWABLE_KEYWORDS.contains(&name) {
        return Err(CodegenError::Ident(format!(
            "{ctx}: non-rawable Rust keyword {name:?} is forbidden"
        )));
    }
    if RAWABLE_KEYWORDS.contains(&name) {
        return Ok((format!("r#{name}"), true));
    }
    Ok((name.to_owned(), false))
}

/// Converts an ASCII `snake_case` key to `PascalCase`.
pub(crate) fn to_pascal(name: &str, ctx: &str) -> Result<String, CodegenError> {
    if !is_valid_key(name) {
        return Err(CodegenError::Ident(format!(
            "{ctx}: invalid key {name:?} (must match [a-z][a-z0-9_]* with no '__')"
        )));
    }
    if NON_RAWABLE_KEYWORDS.contains(&name) {
        return Err(CodegenError::Ident(format!(
            "{ctx}: non-rawable Rust keyword {name:?} is forbidden"
        )));
    }
    let mut out = String::new();
    for seg in name.split('_') {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() || out == "Self" {
        return Err(CodegenError::Ident(format!(
            "{ctx}: key {name:?} does not map to a valid PascalCase identifier ({out:?})"
        )));
    }
    Ok(out)
}

/// Converts a service id such as `com.albox.system.ipc-broker` to `IpcBroker`.
pub(crate) fn service_prefix(service_id: &str) -> Result<String, CodegenError> {
    let short = service_id.rsplit('.').next().unwrap_or(service_id);
    let mut out = String::new();
    for seg in short.split(['_', '-']) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() || out == "Self" {
        return Err(CodegenError::Ident(format!(
            "service {service_id:?} does not map to a valid PascalCase prefix"
        )));
    }
    Ok(out)
}

pub(crate) fn to_upper_snake(name: &str) -> String {
    name.to_ascii_uppercase()
}

/// Tracks emitted top-level type names and rejects collisions.
#[derive(Default)]
pub(crate) struct TypeRegistry {
    seen: BTreeMap<String, String>,
}

impl TypeRegistry {
    pub(crate) fn register(&mut self, name: &str, ctx: &str) -> Result<(), CodegenError> {
        if let Some(prev) = self.seen.insert(name.to_owned(), ctx.to_owned()) {
            return Err(CodegenError::Collision(format!(
                "duplicate top-level type {name:?}: {prev} vs {ctx}"
            )));
        }
        Ok(())
    }
}
