//! `DOC-05` SCIP cache / Node runtime / `SHA-256` toolchain checks and
//! `DOC-06` `0600` `snapshot.key` (`32B`) + `0700` `~/.cortex/run` permission checks.

#![forbid(unsafe_code)]

use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::toolchain::{load_toolchain_lockfile, verify_installed_toolchains_dir};
use cortex_core::{SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

fn scan_readonly_dir_bytes(dir: &Path, depth: usize) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            sum = sum.saturating_add(meta.len());
        } else if meta.file_type().is_dir() {
            sum = sum.saturating_add(scan_readonly_dir_bytes(&p, depth + 1));
        }
    }
    sum
}

const MIN_SUPPORTED_NODE_MAJOR: u32 = 18;

fn parse_node_major_version(version_str: &str) -> Option<u32> {
    version_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
}

pub(crate) fn run_storage_and_toolchain_checks_doc05_doc06(
    opts: &DoctorOptions,
    euid: u32,
    checks: &mut Vec<DoctorCheckResult>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) {
    let mut record = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            *first_failure = Some((code, msg));
        }
    };

    // --- DOC-05: SCIP cache, Node >= 18 LTS, & toolchain SHA-256 ---
    let mut doc05_ok = true;
    let mut doc05_parts = Vec::new();
    let mut doc05_rem = None;
    let scip_cache_dir = opts.cortex_home.join("scip-cache");
    match fs::symlink_metadata(&scip_cache_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc05_parts.push(format!(
                "scip_cache=0B(target={}GiB,high={}GiB)",
                SCIP_CACHE_TARGET_BYTES / (1024 * 1024 * 1024),
                SCIP_CACHE_HIGH_WATERMARK_BYTES / (1024 * 1024 * 1024)
            ));
        }
        Err(e) => {
            doc05_ok = false;
            let msg = format!("DOC-05 failed lstat `{}`: {e}", scip_cache_dir.display());
            doc05_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(cmeta) => {
            let mode = cmeta.permissions().mode() & 0o777;
            if cmeta.file_type().is_symlink()
                || !cmeta.file_type().is_dir()
                || cmeta.uid() != euid
                || (mode & 0o022) != 0
            {
                doc05_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-05 `{}` has unsafe mode ({mode:04o})",
                    scip_cache_dir.display()
                );
                doc05_parts.push(msg.clone());
                doc05_rem = Some(format!("chmod 0700 `{}`", scip_cache_dir.display()));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                let bytes = scan_readonly_dir_bytes(&scip_cache_dir, 0);
                doc05_parts.push(format!(
                    "scip_cache_bytes={bytes}(high_watermark={SCIP_CACHE_HIGH_WATERMARK_BYTES})"
                ));
            }
        }
    }
    if let Ok(nout) = Command::new("node").arg("--version").output() {
        if nout.status.success() {
            let nv = String::from_utf8_lossy(&nout.stdout).trim().to_string();
            if let Some(maj) = parse_node_major_version(&nv) {
                if maj < MIN_SUPPORTED_NODE_MAJOR {
                    doc05_ok = false;
                    let msg = format!(
                        "DOC-05 failed: node {nv} < v{MIN_SUPPORTED_NODE_MAJOR} LTS minimum"
                    );
                    doc05_parts.push(msg.clone());
                    doc05_rem = Some("Upgrade Node.js to >= 18 LTS".to_string());
                    record(CanonicalExitCode::ShallowRepoOrUsage, msg);
                } else {
                    doc05_parts.push(format!("node={nv}"));
                }
            }
        } else {
            doc05_parts.push("node=not_configured".to_string());
        }
    } else {
        doc05_parts.push("node=not_in_path".to_string());
    }

    let lockfile_path = opts.workspace.join("toolchains.lock.json");
    if fs::symlink_metadata(&lockfile_path).is_ok() {
        match load_toolchain_lockfile(&lockfile_path) {
            Ok(lock) => doc05_parts.push(format!("lockfile_tools={}", lock.tools.len())),
            Err(err) => {
                doc05_ok = false;
                let msg = format!("DOC-05 lockfile error: {err}");
                doc05_parts.push(msg.clone());
                doc05_rem = Some("Fix `toolchains.lock.json` JSON syntax".to_string());
                record(err.exit_code(), msg);
            }
        }
    }
    match verify_installed_toolchains_dir(&opts.cortex_home.join("toolchains")) {
        Ok(n) => doc05_parts.push(format!("verified_toolchains={n}")),
        Err(err) => {
            doc05_ok = false;
            let msg = format!("DOC-05 toolchain integrity failure: {err}");
            doc05_parts.push(msg.clone());
            doc05_rem =
                Some("Re-install pinned toolchains via `cortex toolchain install <tool>`".to_string());
            record(err.exit_code(), msg);
        }
    }
    checks.push(DoctorCheckResult {
        id: "DOC-05".to_string(),
        title: "SCIP 8-10 GiB Cache, Node Runtime & Toolchain SHA-256".to_string(),
        status: if doc05_ok { "ok" } else { "failed" }.to_string(),
        detail: doc05_parts.join("; "),
        remediation: doc05_rem,
    });

    // --- DOC-06: `0600` `snapshot.key` (32B) & `0700` `~/.cortex/run` ---
    let mut doc06_ok = true;
    let mut doc06_parts = Vec::new();
    let mut doc06_rem = None;
    if let Ok(hmeta) = fs::symlink_metadata(&opts.cortex_home)
        && (hmeta.file_type().is_symlink() || !hmeta.file_type().is_dir() || hmeta.uid() != euid)
    {
        doc06_ok = false;
        let msg = format!(
            "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a real directory owned by UID {euid}",
            opts.cortex_home.display()
        );
        doc06_parts.push(msg.clone());
        doc06_rem = Some(format!(
            "Ensure `{}` is a private 0700 directory",
            opts.cortex_home.display()
        ));
        record(CanonicalExitCode::PolicyTamperDetected, msg);
    }
    let snap_key_path = opts.cortex_home.join("snapshot.key");
    match fs::symlink_metadata(&snap_key_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("snapshot_key=absent_lazy_init".to_string());
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", snap_key_path.display());
            doc06_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(kmeta) => {
            let mode = kmeta.permissions().mode() & 0o777;
            if kmeta.file_type().is_symlink()
                || !kmeta.file_type().is_file()
                || kmeta.uid() != euid
                || (mode & 0o077) != 0
                || kmeta.len() != 32
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 32-byte 0600 regular file owned by UID {euid} (mode={mode:04o}, len={})",
                    snap_key_path.display(),
                    kmeta.len()
                );
                doc06_parts.push(msg.clone());
                doc06_rem = Some(format!("chmod 0600 `{}`", snap_key_path.display()));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("snapshot_key=0600_32B_verified(mode={mode:04o})"));
            }
        }
    }
    let run_dir = opts.cortex_home.join("run");
    match fs::symlink_metadata(&run_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            doc06_parts.push("run_dir=absent_lazy_init".to_string());
        }
        Err(e) => {
            doc06_ok = false;
            let msg = format!("DOC-06 lstat `{}` failed: {e}", run_dir.display());
            doc06_parts.push(msg.clone());
            record(CanonicalExitCode::PolicyTamperDetected, msg);
        }
        Ok(rmeta) => {
            let mode = rmeta.permissions().mode() & 0o777;
            if rmeta.file_type().is_symlink()
                || !rmeta.file_type().is_dir()
                || rmeta.uid() != euid
                || (mode & 0o077) != 0
            {
                doc06_ok = false;
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: DOC-06 `{}` must be a 0700 directory owned by UID {euid} (mode={mode:04o})",
                    run_dir.display()
                );
                doc06_parts.push(msg.clone());
                doc06_rem = Some(format!("chmod 0700 `{}`", run_dir.display()));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            } else {
                doc06_parts.push(format!("run_dir=0700_verified(mode={mode:04o})"));
            }
        }
    }
    checks.push(DoctorCheckResult {
        id: "DOC-06".to_string(),
        title: "0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory".to_string(),
        status: if doc06_ok { "ok" } else { "failed" }.to_string(),
        detail: doc06_parts.join("; "),
        remediation: doc06_rem,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m15_doc05_enforces_nodejs_18_lts_minimum() {
        assert_eq!(MIN_SUPPORTED_NODE_MAJOR, 18);
        for old in ["v14.21.3", "v16.20.2", "v17.9.1"] {
            let maj = parse_node_major_version(old).expect("parse old node version");
            assert!(
                maj < MIN_SUPPORTED_NODE_MAJOR,
                "Node {old} must fail DOC-05 (< 18 LTS)"
            );
        }
        for supported in ["v18.0.0", "v20.11.1", "v22.12.0", "v26.13.1"] {
            let maj = parse_node_major_version(supported).expect("parse supported node version");
            assert!(
                maj >= MIN_SUPPORTED_NODE_MAJOR,
                "Node {supported} must pass DOC-05 (>= 18 LTS)"
            );
        }
        assert_eq!(parse_node_major_version("invalid"), None);
    }
}
