//! Symlink-chain guards, bounded `O_NOFOLLOW` readers, and workspace policy digest snapshotting
//! for `policy.lock.json` (`ADR-0003`, `ADR-0011`).

#![forbid(unsafe_code)]

use crate::critic::MAX_PACK_FILE_BYTES;
use crate::fs_safe::{
    open_read_nofollow, verify_no_symlink_chain_full as verify_no_symlink_chain,
};
use crate::maintainers::MAX_MAINTAINERS_TOML_BYTES;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

const MAX_POLICY_RULES_WALK_DEPTH: usize = 8;

pub(super) struct WorkspacePolicyDigests {
    pub(super) constitution_blake3: Option<String>,
    pub(super) rules_blake3: BTreeMap<String, String>,
    pub(super) maintainers_blake3: Option<String>,
    pub(super) packs_blake3: BTreeMap<String, String>,
}

/// Walk every component from root through `workspace_root` down to `target`, rejecting any symlink
/// component or `..` traversal within the workspace-relative tail (`L5`).
pub fn verify_workspace_target_no_symlink_chain(
    workspace_root: &Path,
    target: &Path,
) -> Result<(), String> {
    verify_no_symlink_chain(workspace_root)?;
    if let Ok(rel) = target.strip_prefix(workspace_root) {
        let mut cursor = workspace_root.to_path_buf();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    cursor.push(seg);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(format!(
                                "POLICY_TAMPER_DETECTED: refusing symlinked workspace path `{}`",
                                cursor.display()
                            ));
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(format!(
                                "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                                cursor.display()
                            ));
                        }
                        _ => {}
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: refusing unsafe path component in `{}`",
                        target.display()
                    ));
                }
            }
        }
        Ok(())
    } else {
        verify_no_symlink_chain(target)
    }
}

pub(super) fn read_regular_bytes_nofollow_with_uid(
    path: &Path,
    max_bytes: usize,
    expected_uid: Option<u32>,
) -> io::Result<Vec<u8>> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("symlink rejected (`O_NOFOLLOW`): {}", path.display()),
        ));
    }
    let mut f = open_read_nofollow(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} invalid or exceeds {max_bytes} bytes limit", path.display()),
        ));
    }
    if let Some(uid) = expected_uid
        && meta.uid() != uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: {} UID mismatch (expected {}, got {})",
                path.display(),
                uid,
                meta.uid()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f).take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file read exceeded limit"));
    }
    Ok(buf)
}

fn read_regular_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_regular_bytes_nofollow_with_uid(path, max_bytes, None)
}

pub(super) fn read_regular_utf8_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    String::from_utf8(read_regular_bytes_nofollow(path, max_bytes)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub(super) fn read_regular_utf8_nofollow_for_uid(
    path: &Path,
    max_bytes: usize,
    expected_uid: u32,
) -> io::Result<String> {
    String::from_utf8(read_regular_bytes_nofollow_with_uid(
        path,
        max_bytes,
        Some(expected_uid),
    )?)
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn collect_rule_digests_recursive(
    root_dir: &Path,
    cur_dir: &Path,
    depth: usize,
    rules_blake3: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur_dir).map_err(|e| e.to_string())?;
    let mut paths = Vec::new();
    for entry_res in entries {
        paths.push(entry_res.map_err(|e| e.to_string())?.path());
    }
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("POLICY_TAMPER_DETECTED: symlink rule `{}`", path.display()));
        }
        if meta.is_dir() {
            if depth >= MAX_POLICY_RULES_WALK_DEPTH {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: `.cortex/rules` recursion depth exceeds {MAX_POLICY_RULES_WALK_DEPTH} at `{}`",
                    path.display()
                ));
            }
            collect_rule_digests_recursive(root_dir, &path, depth + 1, rules_blake3)?;
        } else if meta.file_type().is_file()
            && path.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
            })
        {
            let bytes = read_regular_bytes_nofollow(&path, crate::ast_synthesis::MAX_POLICY_RULE_YAML_BYTES)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
            let rel = path.strip_prefix(root_dir).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            rules_blake3.insert(rel, blake3::hash(&bytes).to_hex().to_string());
        }
    }
    Ok(())
}

pub(super) fn snapshot_workspace_policy_digests(
    workspace_root: &Path,
) -> Result<WorkspacePolicyDigests, String> {
    verify_no_symlink_chain(workspace_root)?;
    let mut constitution_blake3 = None;
    let mut maintainers_blake3 = None;
    let genesis_dir = workspace_root.join("_genesis");
    verify_workspace_target_no_symlink_chain(workspace_root, &genesis_dir)?;
    if let Ok(gmeta) = fs::symlink_metadata(&genesis_dir) {
        if gmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `_genesis` is a symlink".to_string());
        }
        let constitution_path = genesis_dir.join("constitution.yaml");
        verify_workspace_target_no_symlink_chain(workspace_root, &constitution_path)?;
        match read_regular_bytes_nofollow(&constitution_path, crate::exocortex::MAX_CONSTITUTION_BYTES) {
            Ok(bytes) => constitution_blake3 = Some(blake3::hash(&bytes).to_hex().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
        }
        let maintainers_path = genesis_dir.join("maintainers.toml");
        verify_workspace_target_no_symlink_chain(workspace_root, &maintainers_path)?;
        match read_regular_bytes_nofollow(&maintainers_path, MAX_MAINTAINERS_TOML_BYTES) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is not valid UTF-8: {e}")
                })?;
                let _ = crate::maintainers::MaintainersRegistry::from_toml_str(text).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: invalid `_genesis/maintainers.toml`: {e}")
                })?;
                maintainers_blake3 = Some(blake3::hash(&bytes).to_hex().to_string());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
        }
    }

    let mut rules_blake3 = BTreeMap::new();
    let cortex_dir = workspace_root.join(".cortex");
    verify_workspace_target_no_symlink_chain(workspace_root, &cortex_dir)?;
    if let Ok(cmeta) = fs::symlink_metadata(&cortex_dir) {
        if cmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `.cortex` is a symlink".to_string());
        }
        let rules_dir = cortex_dir.join("rules");
        verify_workspace_target_no_symlink_chain(workspace_root, &rules_dir)?;
        if let Ok(rmeta) = fs::symlink_metadata(&rules_dir) {
            if rmeta.file_type().is_symlink() {
                return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` is a symlink".to_string());
            }
            if rmeta.is_dir() {
                collect_rule_digests_recursive(&rules_dir, &rules_dir, 0, &mut rules_blake3)?;
            }
        }
    }

    let mut packs_blake3 = BTreeMap::new();
    let packs_dir = workspace_root.join(".cortex-pack");
    verify_workspace_target_no_symlink_chain(workspace_root, &packs_dir)?;
    if let Ok(pmeta) = fs::symlink_metadata(&packs_dir) {
        if pmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `.cortex-pack` is a symlink".to_string());
        }
        if pmeta.is_dir() {
            let entries = fs::read_dir(&packs_dir)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed reading `.cortex-pack`: {e}"))?;
            let mut paths = Vec::new();
            for entry_res in entries {
                paths.push(entry_res.map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?.path());
            }
            paths.sort();
            for path in paths {
                let meta = fs::symlink_metadata(&path).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", path.display())
                })?;
                if meta.file_type().is_symlink() {
                    return Err(format!("POLICY_TAMPER_DETECTED: symlink pack `{}`", path.display()));
                }
                if meta.file_type().is_file()
                    && path.extension().and_then(|s| s.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("pack"))
                {
                    let bytes = read_regular_bytes_nofollow(&path, MAX_PACK_FILE_BYTES)
                        .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
                    let rel = path.strip_prefix(&packs_dir).unwrap_or(&path).to_string_lossy().replace('\\', "/");
                    packs_blake3.insert(rel, blake3::hash(&bytes).to_hex().to_string());
                }
            }
        }
    }

    Ok(WorkspacePolicyDigests {
        constitution_blake3,
        rules_blake3,
        maintainers_blake3,
        packs_blake3,
    })
}
