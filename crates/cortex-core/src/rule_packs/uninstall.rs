//! Hardened `RulePackManifest` uninstallation with untrusted-receipt path-traversal defense,
//! on-disk YAML rule-ID inspection, cross-pack ownership checks, BLAKE3 verification, and
//! `_cortex/adr.lock` + `_cortex/pack-receipt.json` reconciliation (`ADR-0025` §2.1, §2.3, §3.2).

#![forbid(unsafe_code)]

use super::receipts::{
    list_installed_pack_receipts_nofollow, load_target_receipt_nofollow, map_pack_adr_err,
    map_pack_io_err,
};
use super::{
    MAX_PACK_RECEIPT_BYTES, PACK_ADR_SOURCE_PREFIX, PackInstallReceipt, RulePackError,
    is_safe_leaf_filename, verify_no_symlink_chain,
};
use crate::adr_registry::{AdrLockfile, MAX_ADR_FILE_BYTES, is_valid_adr_uid};
use crate::ast_synthesis::{MAX_POLICY_RULE_YAML_BYTES, extract_yaml_rule_severities_from_str};
use crate::critic::MAX_PACK_FILE_BYTES;
use crate::fs_safe::{read_bytes_nofollow, read_to_string_nofollow, write_atomic_nofollow_mode};
use crate::ipc_auth::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackUninstallReport {
    pub pack_id: String,
    pub version: String,
    pub removed_rules: Vec<String>,
    pub removed_adrs: Vec<String>,
    pub removed_critic_packs: Vec<String>,
    pub skipped_shared_artifacts: Vec<String>,
    pub adr_lock_updated: bool,
    pub adr_lock_removed: bool,
    pub legacy_receipt_updated: bool,
    pub legacy_receipt_removed: bool,
}

/// Inspect the receipt for `pack_id` and parse actual on-disk `.cortex/rules/<rel_filename>` YAML
/// files (across multi-doc `---` and `rules: [...]` sequences) to return every rule ID owned by
/// the pack so callers can fail closed against `policy.lock.json` `rule_severities` without
/// trusting receipt `id_or_uid` claims alone (`ADR-0025` §2.1 & §2.4).
pub fn collect_pack_on_disk_rule_ids_nofollow(
    workspace_root: &Path,
    pack_id: &str,
) -> Result<Vec<String>, RulePackError> {
    let (receipt, _) = load_target_receipt_nofollow(workspace_root, pack_id)?;
    let rules_dir = workspace_root.join(".cortex").join("rules");
    verify_no_symlink_chain(&rules_dir).map_err(RulePackError::Tamper)?;

    let mut rule_ids: BTreeSet<String> = BTreeSet::new();
    for art in &receipt.installed_rules {
        if !is_safe_leaf_filename(&art.rel_filename, &["yml", "yaml"]) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: unsafe rule `rel_filename` `{}` in receipt for `{pack_id}`",
                art.rel_filename
            )));
        }
        if !art.id_or_uid.trim().is_empty() {
            rule_ids.insert(art.id_or_uid.trim().to_string());
        }
        let target = rules_dir.join(&art.rel_filename);
        verify_no_symlink_chain(&target).map_err(RulePackError::Tamper)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink/non-regular rule `{}`",
                        target.display()
                    )));
                }
                let raw = read_to_string_nofollow(&target, MAX_POLICY_RULE_YAML_BYTES)
                    .map_err(|e| map_pack_io_err("read installed rule YAML", &target, e))?;
                let extracted = extract_yaml_rule_severities_from_str(&raw, &art.rel_filename)
                    .map_err(|e| {
                        RulePackError::Tamper(format!(
                            "POLICY_TAMPER_DETECTED: cannot parse installed rule YAML `{}`: {e}",
                            target.display()
                        ))
                    })?;
                for (rid, _sev) in extracted {
                    rule_ids.insert(rid);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(map_pack_io_err("stat installed rule", &target, e)),
        }
    }
    Ok(rule_ids.into_iter().collect())
}

fn dir_has_any_markdown_nofollow(dir: &Path, depth: usize) -> Result<bool, RulePackError> {
    if depth > 8 {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: `_cortex/decisions` recursion depth exceeded at `{}`",
            dir.display()
        )));
    }
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(map_pack_io_err("stat decisions dir", dir, e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a real non-symlink directory",
                    dir.display()
                )));
            }
        }
    }
    for entry_res in fs::read_dir(dir)
        .map_err(|e| RulePackError::IoOrUsage(format!("read_dir `{}`: {e}", dir.display())))?
    {
        let entry = entry_res.map_err(|e| RulePackError::IoOrUsage(e.to_string()))?;
        let p = entry.path();
        let meta =
            fs::symlink_metadata(&p).map_err(|e| map_pack_io_err("stat decision entry", &p, e))?;
        if meta.file_type().is_symlink() {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: symlink `{}` inside `_cortex/decisions`",
                p.display()
            )));
        }
        if meta.is_dir() {
            if dir_has_any_markdown_nofollow(&p, depth + 1)? {
                return Ok(true);
            }
        } else if meta.file_type().is_file()
            && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_removable_file_nofollow(
    path: &Path,
    expected_blake3: &str,
    max_bytes: usize,
    force: bool,
    kind_label: &str,
) -> Result<bool, RulePackError> {
    verify_no_symlink_chain(path).map_err(RulePackError::Tamper)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(map_pack_io_err(&format!("stat {kind_label}"), path, e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink/non-regular {kind_label} `{}`",
                    path.display()
                )));
            }
            if !force {
                let bytes = read_bytes_nofollow(path, max_bytes)
                    .map_err(|e| map_pack_io_err(&format!("read {kind_label}"), path, e))?;
                let actual = blake3::hash(&bytes).to_hex().to_string();
                let expected = expected_blake3.trim().to_ascii_lowercase();
                if expected.len() != 64 || !constant_time_eq(actual.as_bytes(), expected.as_bytes())
                {
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: {kind_label} `{}` was modified since pack install (expected {expected}, got {actual}); pass --force to override",
                        path.display()
                    )));
                }
            }
            Ok(true)
        }
    }
}

fn remove_regular_file_nofollow(path: &Path, kind_label: &str) -> Result<(), RulePackError> {
    verify_no_symlink_chain(path).map_err(RulePackError::Tamper)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| map_pack_io_err(&format!("stat {kind_label} before remove"), path, e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing to remove non-regular {kind_label} `{}`",
            path.display()
        )));
    }
    fs::remove_file(path).map_err(|e| map_pack_io_err(&format!("remove {kind_label}"), path, e))
}

/// Safely uninstall a previously installed rule pack (`ADR-0025` §2.1, §2.3, §3.2):
/// - Validates EVERY receipt `rel_filename` as a single safe leaf filename inside its fixed root
///   (`.cortex/rules/`, `_cortex/decisions/`, `.cortex-pack/`) even under `force = true`.
/// - Enforces full ancestor symlink-chain checks and regular-file `symlink_metadata` even under `force = true`.
/// - Respects cross-pack ownership via peer receipts under `_cortex/packs/` and `_cortex/adr.lock`.
/// - Verifies `BLAKE3` digests on every owned artifact unless `force = true`.
/// - Prunes owned `_cortex/adr.lock` entries (deleting `_cortex/adr.lock` cleanly when empty and
///   `_cortex/decisions/` contains zero `.md` files).
/// - Removes `_cortex/packs/<pack_id>.receipt.json` and refreshes or removes `_cortex/pack-receipt.json`.
pub fn uninstall_rule_pack_nofollow(
    workspace_root: &Path,
    pack_id: &str,
    force: bool,
) -> Result<PackUninstallReport, RulePackError> {
    let (receipt, per_pack_path_opt) = load_target_receipt_nofollow(workspace_root, pack_id)?;
    let rules_dir = workspace_root.join(".cortex").join("rules");
    let adr_dir = workspace_root.join("_cortex").join("decisions");
    let packs_dir = workspace_root.join(".cortex-pack");
    let adr_lock_path = workspace_root.join("_cortex").join("adr.lock");
    let legacy_receipt_path = workspace_root.join("_cortex").join("pack-receipt.json");

    for dir in [
        &rules_dir,
        &adr_dir,
        &packs_dir,
        &adr_lock_path,
        &legacy_receipt_path,
    ] {
        verify_no_symlink_chain(dir).map_err(RulePackError::Tamper)?;
    }

    // Collect peer receipts under `_cortex/packs/` for cross-pack ownership defense.
    let peer_receipts: Vec<PackInstallReceipt> =
        list_installed_pack_receipts_nofollow(workspace_root)?
            .into_iter()
            .filter(|r| !r.pack_id.eq_ignore_ascii_case(pack_id))
            .collect();
    let mut peer_rules: HashSet<String> = HashSet::new();
    let mut peer_adrs: HashSet<String> = HashSet::new();
    let mut peer_adr_uids: HashSet<String> = HashSet::new();
    let mut peer_critic_packs: HashSet<String> = HashSet::new();
    for peer in &peer_receipts {
        for r in &peer.installed_rules {
            peer_rules.insert(r.rel_filename.to_ascii_lowercase());
        }
        for a in &peer.installed_adrs {
            peer_adrs.insert(a.rel_filename.to_ascii_lowercase());
            peer_adr_uids.insert(a.id_or_uid.to_ascii_lowercase());
        }
        for c in &peer.installed_critic_packs {
            peer_critic_packs.insert(c.rel_filename.to_ascii_lowercase());
        }
    }

    let mut existing_lock = AdrLockfile::load_nofollow(&adr_lock_path).map_err(map_pack_adr_err)?;
    let own_adr_prefix = format!("{PACK_ADR_SOURCE_PREFIX}{pack_id}@");

    // Pre-delete validation pass across ALL artifacts BEFORE mutating disk.
    let mut rules_to_remove: Vec<(String, PathBuf)> = Vec::new();
    let mut adrs_to_remove: Vec<(String, String, PathBuf)> = Vec::new();
    let mut owned_adr_uids_to_prune: HashSet<String> = HashSet::new();
    let mut owned_adr_files_to_prune: HashSet<String> = HashSet::new();
    let mut critic_packs_to_remove: Vec<(String, PathBuf)> = Vec::new();
    let mut skipped_shared: Vec<String> = Vec::new();

    for art in &receipt.installed_rules {
        if !is_safe_leaf_filename(&art.rel_filename, &["yml", "yaml"]) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: unsafe rule `rel_filename` `{}` in receipt for `{pack_id}`",
                art.rel_filename
            )));
        }
        let target = rules_dir.join(&art.rel_filename);
        if peer_rules.contains(&art.rel_filename.to_ascii_lowercase()) {
            verify_no_symlink_chain(&target).map_err(RulePackError::Tamper)?;
            skipped_shared.push(format!(".cortex/rules/{}", art.rel_filename));
            continue;
        }
        if validate_removable_file_nofollow(
            &target,
            &art.blake3_hex,
            MAX_POLICY_RULE_YAML_BYTES,
            force,
            "rule",
        )? {
            rules_to_remove.push((art.rel_filename.clone(), target));
        }
    }

    for art in &receipt.installed_adrs {
        if !is_safe_leaf_filename(&art.rel_filename, &["md"]) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: unsafe ADR `rel_filename` `{}` in receipt for `{pack_id}`",
                art.rel_filename
            )));
        }
        if !is_valid_adr_uid(&art.id_or_uid) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: unsafe ADR uid `{}` in receipt for `{pack_id}`",
                art.id_or_uid
            )));
        }
        let expected_filename = format!("{}.md", art.id_or_uid);
        if !art.rel_filename.eq_ignore_ascii_case(&expected_filename) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: ADR receipt uid `{}` disagrees with `rel_filename` `{}` (expected `{expected_filename}`) for `{pack_id}`",
                art.id_or_uid, art.rel_filename
            )));
        }
        let target = adr_dir.join(&art.rel_filename);
        let foreign_locked = existing_lock.as_ref().is_some_and(|lock| {
            lock.entries.iter().any(|(k, e)| {
                (k.eq_ignore_ascii_case(&art.id_or_uid)
                    || e.file_name.eq_ignore_ascii_case(&art.rel_filename))
                    && !e.source.starts_with(&own_adr_prefix)
            })
        });
        let claimed_by_peer = peer_adrs.contains(&art.rel_filename.to_ascii_lowercase())
            || peer_adr_uids.contains(&art.id_or_uid.to_ascii_lowercase());
        if foreign_locked || claimed_by_peer {
            verify_no_symlink_chain(&target).map_err(RulePackError::Tamper)?;
            skipped_shared.push(format!("_cortex/decisions/{}", art.rel_filename));
            continue;
        }
        owned_adr_uids_to_prune.insert(art.id_or_uid.to_ascii_lowercase());
        owned_adr_files_to_prune.insert(art.rel_filename.to_ascii_lowercase());
        if validate_removable_file_nofollow(
            &target,
            &art.blake3_hex,
            MAX_ADR_FILE_BYTES,
            force,
            "ADR",
        )? {
            adrs_to_remove.push((art.id_or_uid.clone(), art.rel_filename.clone(), target));
        }
    }

    for art in &receipt.installed_critic_packs {
        if !is_safe_leaf_filename(&art.rel_filename, &["pack"]) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: unsafe critic pack `rel_filename` `{}` in receipt for `{pack_id}`",
                art.rel_filename
            )));
        }
        let target = packs_dir.join(&art.rel_filename);
        if peer_critic_packs.contains(&art.rel_filename.to_ascii_lowercase()) {
            verify_no_symlink_chain(&target).map_err(RulePackError::Tamper)?;
            skipped_shared.push(format!(".cortex-pack/{}", art.rel_filename));
            continue;
        }
        if validate_removable_file_nofollow(
            &target,
            &art.blake3_hex,
            MAX_PACK_FILE_BYTES,
            force,
            "critic pack",
        )? {
            critic_packs_to_remove.push((art.rel_filename.clone(), target));
        }
    }

    // Commit removals.
    let mut removed_rules = Vec::with_capacity(rules_to_remove.len());
    for (fname, path) in rules_to_remove {
        remove_regular_file_nofollow(&path, "rule")?;
        removed_rules.push(fname);
    }

    let mut removed_adrs = Vec::with_capacity(adrs_to_remove.len());
    for (_uid, fname, path) in adrs_to_remove {
        remove_regular_file_nofollow(&path, "ADR")?;
        removed_adrs.push(fname);
    }

    let mut removed_critic_packs = Vec::with_capacity(critic_packs_to_remove.len());
    for (fname, path) in critic_packs_to_remove {
        remove_regular_file_nofollow(&path, "critic pack")?;
        removed_critic_packs.push(fname);
    }

    // Prune owned entries from `_cortex/adr.lock`, deleting it cleanly when empty + 0 `.md` files remain.
    let mut adr_lock_updated = false;
    let mut adr_lock_removed = false;
    if let Some(ref mut lock) = existing_lock {
        let before_len = lock.entries.len();
        lock.entries.retain(|uid, entry| {
            let owned_by_pack = entry.source.starts_with(&own_adr_prefix);
            let claimed_by_peer = peer_adrs.contains(&entry.file_name.to_ascii_lowercase())
                || peer_adr_uids.contains(&uid.to_ascii_lowercase());
            let matched_for_prune = owned_adr_uids_to_prune.contains(&uid.to_ascii_lowercase())
                || owned_adr_files_to_prune.contains(&entry.file_name.to_ascii_lowercase());
            let missing_on_disk = fs::symlink_metadata(adr_dir.join(&entry.file_name)).is_err();
            !(owned_by_pack && !claimed_by_peer && (matched_for_prune || missing_on_disk))
        });
        let changed = lock.entries.len() != before_len;
        if lock.entries.is_empty() && !dir_has_any_markdown_nofollow(&adr_dir, 0)? {
            remove_regular_file_nofollow(&adr_lock_path, "adr.lock")?;
            adr_lock_removed = true;
        } else if changed {
            let mut rendered = serde_json::to_string_pretty(lock)
                .map_err(|e| RulePackError::IoOrUsage(format!("serialize adr.lock: {e}")))?;
            rendered.push('\n');
            write_atomic_nofollow_mode(&adr_lock_path, rendered.as_bytes(), 0o644, 0o755)
                .map_err(|e| map_pack_io_err("write adr.lock", &adr_lock_path, e))?;
            adr_lock_updated = true;
        }
    }

    if let Some(per_pack) = per_pack_path_opt
        && fs::symlink_metadata(&per_pack).is_ok()
    {
        remove_regular_file_nofollow(&per_pack, "per-pack receipt")?;
    }

    // Refresh or remove legacy `_cortex/pack-receipt.json` if it mirrored the uninstalled pack.
    let mut legacy_receipt_updated = false;
    let mut legacy_receipt_removed = false;
    if let Ok(meta) = fs::symlink_metadata(&legacy_receipt_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: refusing non-regular `{}`",
                legacy_receipt_path.display()
            )));
        }
        let raw = read_to_string_nofollow(&legacy_receipt_path, MAX_PACK_RECEIPT_BYTES)
            .map_err(|e| map_pack_io_err("read legacy receipt", &legacy_receipt_path, e))?;
        let mirrored_matches = serde_json::from_str::<PackInstallReceipt>(&raw)
            .map(|r| r.pack_id.eq_ignore_ascii_case(pack_id))
            .unwrap_or(false);
        if mirrored_matches {
            let mut remaining = peer_receipts;
            remaining.sort_by(|a, b| {
                b.installed_at
                    .cmp(&a.installed_at)
                    .then_with(|| a.pack_id.cmp(&b.pack_id))
            });
            if let Some(latest) = remaining.first() {
                let mut rendered = serde_json::to_string_pretty(latest)
                    .map_err(|e| RulePackError::IoOrUsage(format!("serialize receipt: {e}")))?;
                rendered.push('\n');
                write_atomic_nofollow_mode(&legacy_receipt_path, rendered.as_bytes(), 0o644, 0o755)
                    .map_err(|e| {
                        map_pack_io_err("refresh legacy receipt", &legacy_receipt_path, e)
                    })?;
                legacy_receipt_updated = true;
            } else {
                remove_regular_file_nofollow(&legacy_receipt_path, "legacy receipt")?;
                legacy_receipt_removed = true;
            }
        }
    }

    Ok(PackUninstallReport {
        pack_id: receipt.pack_id,
        version: receipt.version,
        removed_rules,
        removed_adrs,
        removed_critic_packs,
        skipped_shared_artifacts: skipped_shared,
        adr_lock_updated,
        adr_lock_removed,
        legacy_receipt_updated,
        legacy_receipt_removed,
    })
}
