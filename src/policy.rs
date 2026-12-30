//! Policy loading and runtime enforcement for `--interface-dir` and `--acl-dir`.

use crate::broker::{valid_app_id, BROKER_ID};
use crate::{Error, Result};
use albox_ipc_codegen::schema::{self, AclFile, InterfaceFile};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStats {
    pub interfaces: usize,
    pub acl_files: usize,
    pub denied_ops: usize,
}

pub enum RequestDeny {
    UnknownOp,
    PermissionDenied,
}

struct ServicePolicy {
    iface: InterfaceFile,
    acl: Option<AclFile>,
}

pub struct Policy {
    services: HashMap<String, ServicePolicy>,
    stats: PolicyStats,
}

impl Policy {
    pub fn stats(&self) -> PolicyStats {
        self.stats
    }

    pub fn check_request(
        &self,
        from: &str,
        to: &str,
        op: &str,
    ) -> std::result::Result<(), RequestDeny> {
        let Some(svc) = self.services.get(to) else {
            return Err(RequestDeny::PermissionDenied);
        };
        if !svc.iface.requests.contains_key(op) {
            return Err(RequestDeny::UnknownOp);
        }
        let allowed = svc
            .acl
            .as_ref()
            .and_then(|a| a.requests.get(op))
            .is_some_and(|patterns| patterns.iter().any(|p| pattern_matches(p, from)));
        if allowed {
            Ok(())
        } else {
            Err(RequestDeny::PermissionDenied)
        }
    }

    pub fn event_allowed(&self, from: &str, op: &str, to: &str) -> bool {
        let Some(svc) = self.services.get(from) else {
            return false;
        };
        svc.iface.events.contains_key(op)
            && svc
                .acl
                .as_ref()
                .and_then(|a| a.events.get(op))
                .is_some_and(|ev| ev.to.iter().any(|p| pattern_matches(p, to)))
    }

    pub fn reply_fd_allowed(&self, to: &str, op: &str) -> bool {
        self.services
            .get(to)
            .and_then(|s| s.iface.requests.get(op))
            .is_some_and(|r| r.reply_fd)
    }
}

fn pattern_matches(pattern: &str, id: &str) -> bool {
    match pattern {
        "any" => true,
        "com.albox.system.*" => schema::is_valid_service_id(id),
        "com.albox.app.*" => valid_app_id(id),
        exact => exact == id,
    }
}

fn check_safe_dir(dir: &Path, owner: u32, label: &str) -> Result<()> {
    let parent = match dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        Some(_) => Path::new("."),
        None => Path::new("/"),
    };
    for (kind, path) in [("parent of ", parent), ("", dir)] {
        let md = fs::symlink_metadata(path).map_err(|e| {
            Error::Malformed(format!("unsafe {kind}{label} {}: {e}", path.display()))
        })?;
        if md.file_type().is_symlink() {
            return Err(Error::Malformed(format!(
                "unsafe {kind}{label} {}: must not be a symlink",
                path.display()
            )));
        }
        if !md.file_type().is_dir() {
            return Err(Error::Malformed(format!(
                "unsafe {kind}{label} {}: must be a directory",
                path.display()
            )));
        }
        if md.uid() != owner {
            return Err(Error::Malformed(format!(
                "unsafe {kind}{label} {}: owner uid {} != expected {owner}",
                path.display(),
                md.uid()
            )));
        }
        if md.mode() & 0o022 != 0 {
            return Err(Error::Malformed(format!(
                "unsafe {kind}{label} {}: mode {:o} is group/world-writable",
                path.display(),
                md.mode() & 0o7777
            )));
        }
    }
    Ok(())
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| Error::Malformed(format!("cannot read directory {}: {e}", dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| Error::Malformed(format!("error reading {}: {e}", dir.display())))?;
        let path = entry.path();
        let md = fs::symlink_metadata(&path)
            .map_err(|e| Error::Malformed(format!("cannot stat {}: {e}", path.display())))?;
        if md.file_type().is_symlink() {
            return Err(Error::Malformed(format!(
                "unsafe policy file {}: must not be a symlink",
                path.display()
            )));
        }
        if !md.file_type().is_file() {
            return Err(Error::Malformed(format!(
                "unsafe policy file {}: must be a regular file",
                path.display()
            )));
        }
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            return Err(Error::Malformed(format!(
                "unexpected non-.toml policy file {}",
                path.display()
            )));
        }
        files.push(path);
    }
    files.sort();
    Ok(files)
}

fn read_safe_toml(path: &Path, owner: u32) -> Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            Error::Malformed(format!("cannot open policy file {}: {e}", path.display()))
        })?;
    let md = file.metadata().map_err(|e| {
        Error::Malformed(format!("cannot stat policy file {}: {e}", path.display()))
    })?;
    if !md.file_type().is_file() {
        return Err(Error::Malformed(format!(
            "unsafe policy file {}: must be a regular file",
            path.display()
        )));
    }
    if md.uid() != owner {
        return Err(Error::Malformed(format!(
            "unsafe policy file {}: owner uid {} != expected {owner}",
            path.display(),
            md.uid()
        )));
    }
    if md.mode() & 0o7022 != 0 {
        return Err(Error::Malformed(format!(
            "unsafe policy file {}: mode {:o} is unsafe (setuid/setgid/sticky or writable)",
            path.display(),
            md.mode() & 0o7777
        )));
    }
    let mut src = String::new();
    file.read_to_string(&mut src).map_err(|e| {
        Error::Malformed(format!(
            "cannot read policy file {} as UTF-8: {e}",
            path.display()
        ))
    })?;
    Ok(src)
}

fn acl_stem_from_path(path: &Path) -> Result<String> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Malformed(format!("invalid UTF-8 filename: {}", path.display())))?;
    let stem = file_name
        .strip_suffix(".acl.toml")
        .or_else(|| file_name.strip_suffix(".toml"))
        .ok_or_else(|| {
            Error::Malformed(format!(
                "expected ACL filename ending in .acl.toml or .toml: {}",
                path.display()
            ))
        })?;
    if !schema::is_valid_service_id(stem) {
        return Err(Error::Malformed(format!(
            "ACL file {}: filename stem {stem:?} is not a valid service id",
            path.display()
        )));
    }
    Ok(stem.to_owned())
}

pub fn load_policy(
    interface_dir: &Path,
    acl_dir: &Path,
    owner: u32,
) -> Result<(Policy, Vec<String>)> {
    check_safe_dir(interface_dir, owner, "interface dir")?;
    check_safe_dir(acl_dir, owner, "acl dir")?;

    let mut services: HashMap<String, ServicePolicy> = HashMap::new();
    for path in sorted_dir_files(interface_dir)? {
        let stem = schema::service_stem_from_path(&path)
            .map_err(|e| Error::Malformed(format!("interface {}: {e}", path.display())))?;
        let src = read_safe_toml(&path, owner)?;
        let iface = schema::parse_interface(&src, Some(&stem))
            .map_err(|e| Error::Malformed(format!("interface {}: {e}", path.display())))?;
        if services.contains_key(&iface.service) {
            return Err(Error::Malformed(format!(
                "duplicate interface for {} at {}",
                iface.service,
                path.display()
            )));
        }
        services.insert(iface.service.clone(), ServicePolicy { iface, acl: None });
    }

    let mut warnings = Vec::new();
    let mut acl_files = 0usize;
    for path in sorted_dir_files(acl_dir)? {
        let stem = acl_stem_from_path(&path)?;
        let src = read_safe_toml(&path, owner)?;
        let acl = schema::parse_acl(&src, Some(&stem))
            .map_err(|e| Error::Malformed(format!("acl {}: {e}", path.display())))?;
        if acl.service == BROKER_ID {
            return Err(Error::Malformed(format!(
                "acl {}: {BROKER_ID} must not have an ACL file",
                path.display()
            )));
        }
        let Some(svc) = services.get_mut(&acl.service) else {
            return Err(Error::Malformed(format!(
                "acl {}: no loaded interface for {}",
                path.display(),
                acl.service
            )));
        };
        if svc.acl.is_some() {
            return Err(Error::Malformed(format!(
                "duplicate acl for {} at {}",
                acl.service,
                path.display()
            )));
        }
        for op in acl.requests.keys() {
            if !svc.iface.requests.contains_key(op) {
                warnings.push(format!(
                    "albox-ipc-broker: warn {}: unknown request op {op} (ignored)",
                    path.display()
                ));
            }
        }
        for op in acl.events.keys() {
            if !svc.iface.events.contains_key(op) {
                warnings.push(format!(
                    "albox-ipc-broker: warn {}: unknown event op {op} (ignored)",
                    path.display()
                ));
            }
        }
        svc.acl = Some(acl);
        acl_files += 1;
    }

    let denied_ops = services
        .iter()
        .filter(|(id, _)| id.as_str() != BROKER_ID)
        .map(|(_, svc)| {
            let req_denied = svc
                .iface
                .requests
                .keys()
                .filter(|op| {
                    svc.acl
                        .as_ref()
                        .is_none_or(|a| !a.requests.contains_key(*op))
                })
                .count();
            let ev_denied = svc
                .iface
                .events
                .keys()
                .filter(|op| svc.acl.as_ref().is_none_or(|a| !a.events.contains_key(*op)))
                .count();
            req_denied + ev_denied
        })
        .sum();

    let stats = PolicyStats {
        interfaces: services.len(),
        acl_files,
        denied_ops,
    };
    Ok((Policy { services, stats }, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_temp_root(tag: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("albox-ipc-policy-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        base
    }

    fn write_mode(path: &Path, body: &str, mode: u32) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn load_policy_warns_dangling_ops_and_counts_denied() {
        let root = make_temp_root("dangling");
        let ifaces = root.join("interfaces");
        let acls = root.join("acl.d");
        fs::create_dir(&ifaces).unwrap();
        fs::set_permissions(&ifaces, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&acls).unwrap();
        fs::set_permissions(&acls, fs::Permissions::from_mode(0o755)).unwrap();

        let broker_toml =
            include_str!("../files/albox-ipc/com.albox.system.ipc-broker.interface.toml");
        write_mode(
            &ifaces.join("com.albox.system.ipc-broker.toml"),
            broker_toml,
            0o644,
        );
        write_mode(
            &ifaces.join("com.albox.system.demo.toml"),
            r#"
schema = 1
service = "com.albox.system.demo"
version = 1

[requests.ping]
[requests.secret]

[events.tick]
subscribed_via = "ping"
wrapped = false
payload = {}
[events.hidden]
subscribed_via = "ping"
wrapped = false
payload = {}
"#,
            0o644,
        );
        let acl_path = acls.join("com.albox.system.demo.toml");
        write_mode(
            &acl_path,
            r#"
schema = 1
service = "com.albox.system.demo"

[requests]
ping = ["root"]
ghost_req = ["root"]

[events.tick]
to = ["root"]

[events.ghost_ev]
to = ["root"]
"#,
            0o644,
        );

        let owner = unsafe { libc::getuid() };
        let (policy, warnings) = load_policy(&ifaces, &acls, owner).unwrap();
        assert_eq!(
            policy.stats(),
            PolicyStats {
                interfaces: 2,
                acl_files: 1,
                denied_ops: 2, // secret + hidden; broker's hello is excluded
            }
        );
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w
            == &format!(
                "albox-ipc-broker: warn {}: unknown request op ghost_req (ignored)",
                acl_path.display()
            )));
        assert!(warnings.iter().any(|w| w
            == &format!(
                "albox-ipc-broker: warn {}: unknown event op ghost_ev (ignored)",
                acl_path.display()
            )));
        assert!(matches!(
            policy.check_request("root", "com.albox.system.demo", "ghost_req"),
            Err(RequestDeny::UnknownOp)
        ));
        assert!(!policy.event_allowed("com.albox.system.demo", "ghost_ev", "root"));
        assert!(policy
            .check_request("root", "com.albox.system.demo", "ping")
            .is_ok());
        assert!(matches!(
            policy.check_request("root", "com.albox.system.demo", "secret"),
            Err(RequestDeny::PermissionDenied)
        ));
        assert!(policy.event_allowed("com.albox.system.demo", "tick", "root"));
        assert!(!policy.event_allowed("com.albox.system.demo", "hidden", "root"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pattern_matching_and_refusals() {
        // Pattern allow and refuse cases
        assert!(pattern_matches("any", "root"));
        assert!(pattern_matches("any", "com.albox.system.caller"));
        assert!(pattern_matches("any", "com.albox.app.demo"));

        assert!(pattern_matches(
            "com.albox.system.*",
            "com.albox.system.caller"
        ));
        assert!(!pattern_matches("com.albox.system.*", "root"));
        assert!(!pattern_matches("com.albox.system.*", "com.albox.app.demo"));

        assert!(pattern_matches("com.albox.app.*", "com.albox.app.demo"));
        assert!(!pattern_matches("com.albox.app.*", "root"));
        assert!(!pattern_matches(
            "com.albox.app.*",
            "com.albox.system.caller"
        ));

        let root = make_temp_root("refusals");
        let owner = unsafe { libc::getuid() };
        let good = root.join("com.albox.system.demo.toml");
        write_mode(&good, "schema = 1\n", 0o644);

        // read_safe_toml rejects wrong file owner
        let err = read_safe_toml(&good, owner.wrapping_add(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("owner uid"), "{err}");

        // read_safe_toml rejects setuid/setgid/sticky mode
        let suid = root.join("suid.toml");
        write_mode(&suid, "schema = 1\n", 0o4644);
        let err = read_safe_toml(&suid, owner).unwrap_err().to_string();
        assert!(err.contains("unsafe"), "{err}");

        // sorted_dir_files rejects non-regular entry (subdirectory)
        let sub = root.join("subdir");
        fs::create_dir(&sub).unwrap();
        let err = sorted_dir_files(&root).unwrap_err().to_string();
        assert!(err.contains("must be a regular file"), "{err}");

        // acl_stem_from_path rejects invalid service-id stem
        let err = acl_stem_from_path(Path::new("/tmp/not-a-service.acl.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid service id"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }
}
