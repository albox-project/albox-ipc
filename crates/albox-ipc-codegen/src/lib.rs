//! Schema validator and `build.rs` Rust code generator for Albox IPC interface files.

mod gen;
mod ident;
pub mod schema;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Error returned when validating an interface file or generating Rust code.
#[derive(Debug)]
pub enum CodegenError {
    Io(std::io::Error),
    MissingOutDir,
    Schema(schema::SchemaError),
    Ident(String),
    Collision(String),
}

impl fmt::Display for CodegenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::MissingOutDir => write!(f, "OUT_DIR environment variable is not set"),
            Self::Schema(err) => write!(f, "schema error: {err}"),
            Self::Ident(msg) => write!(f, "identifier error: {msg}"),
            Self::Collision(msg) => write!(f, "identifier collision: {msg}"),
        }
    }
}

impl std::error::Error for CodegenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Schema(err) => Some(err),
            Self::MissingOutDir | Self::Ident(_) | Self::Collision(_) => None,
        }
    }
}

impl From<std::io::Error> for CodegenError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<schema::SchemaError> for CodegenError {
    fn from(err: schema::SchemaError) -> Self {
        Self::Schema(err)
    }
}

/// Returns the generated Rust filename stem + `.rs` for a bus service id.
pub fn output_filename(service: &str) -> String {
    format!("{}.rs", service.replace(['.', '-'], "_"))
}

/// Validates `iface` and emits Rust source code as a string.
pub fn generate_rust(iface: &schema::InterfaceFile) -> Result<String, CodegenError> {
    schema::validate_interface(iface)?;
    gen::emit_interface(iface)
}

/// Reads `spec_path`, validates it against the filename stem, writes the
/// generated Rust module to `$OUT_DIR/<stem>.rs`, and emits
/// `cargo:rerun-if-changed=<spec_path>`.
pub fn generate(spec_path: &Path) -> Result<PathBuf, CodegenError> {
    let stem = schema::service_stem_from_path(spec_path)?;
    let src = fs::read_to_string(spec_path)?;
    let iface = schema::parse_interface(&src, Some(&stem))?;
    let rust = generate_rust(&iface)?;
    let out_dir = std::env::var_os("OUT_DIR").ok_or(CodegenError::MissingOutDir)?;
    let out_path = PathBuf::from(out_dir).join(output_filename(&iface.service));
    fs::write(&out_path, rust)?;
    println!("cargo:rerun-if-changed={}", spec_path.display());
    Ok(out_path)
}
