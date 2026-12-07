//! Per-pack provenance receipt discovery (`_cortex/packs/<pack_id>.receipt.json`) and N-1
//! `_cortex/pack-receipt.json` fallback readers with `O_NOFOLLOW` symlink defense (`ADR-0025` §2.1).

#![forbid(unsafe_code)]

use super::{
    MAX_PACK_RECEIPT_BYTES, PackInstallReceipt, RulePackError, is_valid_pack_id,
    verify_no_symlink_chain,
};
use crate::adr_registry::AdrRegistryError;
use crate::fs_safe::read_to_string_nofollow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

pub(super) fn map_pack_io_err(action: &str, path: &Path, err: io::Error) -> RulePackError {
    if err.kind() == io::ErrorKind::PermissionDenied
        || err.raw_os_error() == Some(libc::ELOOP)
        || err.to_string().contains("POLICY_TAMPER_DETECTED")
    {
        RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: {action} `{}` failed: {err}",
            path.display()
        ))
    } else {
        RulePackError::IoOrUsage(format!("{action} `{}` failed: {err}", path.display()))
    }
}

pub(super) fn map_pack_adr_err(err: AdrRegistryError) -> RulePackError {
    match err {
        AdrRegistryError::Tamper(m) => RulePackError::Tamper(m),
        other => RulePackError::IoOrUsage(other.to_string()),
    }
}

/// Compute the canonical per-pack receipt path `<workspace>/_cortex/packs/<pack_id>.receipt.json`.
pub fn pack_receipt_path(workspace_root: &Path, pack_id: &str) -> Result<PathBuf, RulePackError> {
    if !is_valid_pack_id(pack_id) {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: invalid `pack_id` `{pack_id}`"
        )));
    }
    Ok(workspace_root
        .join("_cortex")
        .join("packs")
        .join(format!("{pack_id}.receipt.json")))
}

/// Load the receipt for `pack_id` from `_cortex/packs/<pack_id>.receipt.json`, falling back to
/// `_cortex/pack-receipt.json` when its `pack_id` matches.
pub(super) fn load_target_receipt_nofollow(
    workspace_root: &Path,
    pack_id: &str,
) -> Result<(PackInstallReceipt, Option<PathBuf>), RulePackError> {
    if !is_valid_pack_id(pack_id) {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: invalid `pack_id` `{pack_id}`"
        )));
    }
    verify_no_symlink_chain(workspace_root).map_err(RulePackError::Tamper)?;
    let per_pack = pack_receipt_path(workspace_root, pack_id)?;
    verify_no_symlink_chain(&per_pack).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(&per_pack) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular receipt `{}`",
                    per_pack.display()
                )));
            }
            let raw = read_to_string_nofollow(&per_pack, MAX_PACK_RECEIPT_BYTES)
                .map_err(|e| map_pack_io_err("read receipt", &per_pack, e))?;
            let receipt: PackInstallReceipt = serde_json::from_str(&raw).map_err(|e| {
                RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: malformed receipt `{}`: {e}",
                    per_pack.display()
                ))
            })?;
            if receipt.pack_id != pack_id {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: receipt `{}` pack_id `{}` != requested `{pack_id}`",
                    per_pack.display(),
                    receipt.pack_id
                )));
            }
            return Ok((receipt, Some(per_pack)));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(map_pack_io_err("stat receipt", &per_pack, e)),
    }

    let legacy = workspace_root.join("_cortex").join("pack-receipt.json");
    verify_no_symlink_chain(&legacy).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(&legacy) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular legacy receipt `{}`",
                    legacy.display()
                )));
            }
            let raw = read_to_string_nofollow(&legacy, MAX_PACK_RECEIPT_BYTES)
                .map_err(|e| map_pack_io_err("read legacy receipt", &legacy, e))?;
            let receipt: PackInstallReceipt = serde_json::from_str(&raw).map_err(|e| {
                RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: malformed legacy receipt `{}`: {e}",
                    legacy.display()
                ))
            })?;
            if receipt.pack_id == pack_id {
                return Ok((receipt, None));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(map_pack_io_err("stat legacy receipt", &legacy, e)),
    }

    Err(RulePackError::IoOrUsage(format!(
        "rule pack `{pack_id}` is not installed"
    )))
}

/// List all installed pack receipts under `<workspace>/_cortex/packs/*.receipt.json` (plus any
/// unmigrated legacy `<workspace>/_cortex/pack-receipt.json` N-1 receipt), rejecting symlinks
/// fail-closed (`ADR-0025` §2.1).
pub fn list_installed_pack_receipts_nofollow(
    workspace_root: &Path,
) -> Result<Vec<PackInstallReceipt>, RulePackError> {
    verify_no_symlink_chain(workspace_root).map_err(RulePackError::Tamper)?;
    let cortex_dir = workspace_root.join("_cortex");
    verify_no_symlink_chain(&cortex_dir).map_err(RulePackError::Tamper)?;
    let mut receipts: Vec<PackInstallReceipt> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    let packs_dir = cortex_dir.join("packs");
    verify_no_symlink_chain(&packs_dir).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(&packs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a non-symlink directory",
                    packs_dir.display()
                )));
            }
            let mut paths = Vec::new();
            for entry_res in fs::read_dir(&packs_dir).map_err(|e| {
                RulePackError::IoOrUsage(format!("read_dir `{}`: {e}", packs_dir.display()))
            })? {
                let entry = entry_res.map_err(|e| RulePackError::IoOrUsage(e.to_string()))?;
                paths.push(entry.path());
            }
            paths.sort();
            for p in paths {
                let pmeta = fs::symlink_metadata(&p).map_err(|e| {
                    RulePackError::IoOrUsage(format!("stat `{}`: {e}", p.display()))
                })?;
                if pmeta.file_type().is_symlink() {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked receipt `{}`",
                        p.display()
                    )));
                }
                const RECEIPT_SUFFIX: &str = ".receipt.json";
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let is_receipt_ci = fname.len() > RECEIPT_SUFFIX.len()
                    && fname
                        .get(fname.len() - RECEIPT_SUFFIX.len()..)
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(RECEIPT_SUFFIX));
                if !is_receipt_ci {
                    continue;
                }
                let Some(stem) = fname.strip_suffix(RECEIPT_SUFFIX) else {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: non-canonical receipt filename `{}`",
                        p.display()
                    )));
                };
                if !pmeta.file_type().is_file() {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing non-regular receipt `{}`",
                        p.display()
                    )));
                }
                let raw = read_to_string_nofollow(&p, MAX_PACK_RECEIPT_BYTES)
                    .map_err(|e| map_pack_io_err("read pack receipt", &p, e))?;
                let parsed: PackInstallReceipt = serde_json::from_str(&raw).map_err(|e| {
                    RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: malformed pack receipt `{}`: {e}",
                        p.display()
                    ))
                })?;
                if !is_valid_pack_id(&parsed.pack_id) {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: invalid `pack_id` `{}` in receipt `{}`",
                        parsed.pack_id,
                        p.display()
                    )));
                }
                if stem != parsed.pack_id {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: receipt `{}` filename stem `{stem}` != `pack_id` `{}`",
                        p.display(),
                        parsed.pack_id
                    )));
                }
                if !seen_ids.insert(parsed.pack_id.to_ascii_lowercase()) {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: duplicate case-insensitive pack receipt for `pack_id` `{}` at `{}`",
                        parsed.pack_id,
                        p.display()
                    )));
                }
                receipts.push(parsed);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(RulePackError::IoOrUsage(format!(
                "failed inspecting `{}`: {e}",
                packs_dir.display()
            )));
        }
    }

    let legacy_path = cortex_dir.join("pack-receipt.json");
    verify_no_symlink_chain(&legacy_path).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(&legacy_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink/non-regular `{}`",
                    legacy_path.display()
                )));
            }
            let raw = read_to_string_nofollow(&legacy_path, MAX_PACK_RECEIPT_BYTES)
                .map_err(|e| map_pack_io_err("read legacy pack receipt", &legacy_path, e))?;
            let parsed: PackInstallReceipt = serde_json::from_str(&raw).map_err(|e| {
                RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: malformed legacy receipt `{}`: {e}",
                    legacy_path.display()
                ))
            })?;
            if !is_valid_pack_id(&parsed.pack_id) {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: invalid `pack_id` `{}` in legacy receipt `{}`",
                    parsed.pack_id,
                    legacy_path.display()
                )));
            }
            if seen_ids.insert(parsed.pack_id.to_ascii_lowercase()) {
                receipts.push(parsed);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(RulePackError::IoOrUsage(format!(
                "failed inspecting `{}`: {e}",
                legacy_path.display()
            )));
        }
    }

    receipts.sort_by(|a, b| a.pack_id.cmp(&b.pack_id));
    Ok(receipts)
}
