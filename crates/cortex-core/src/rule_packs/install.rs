//! Atomic multi-pack installation, pre-write overwrite & symlink guards, in-memory rollback,
//! `_cortex/adr.lock` reconciliation, and per-pack receipt management (`ADR-0025` §2.1–§2.3).

#![forbid(unsafe_code)]

use super::install_fs::{RollbackLedger, guard_destination_nofollow, list_dir_entries_nofollow};
use super::receipts::map_pack_adr_err;
use super::verify::verify_rule_pack_with_policy;
use super::{
    InstalledPackArtifact, MAX_PACK_RECEIPT_BYTES, PACK_ADR_SOURCE_PREFIX, PackInstallReceipt,
    RULE_PACK_SOURCE_BUILTIN, RULE_PACK_SOURCE_EXTERNAL, RulePackError, RulePackManifest,
    is_safe_leaf_filename, is_valid_pack_id, is_valid_rule_slug, verify_no_symlink_chain,
};
use crate::adr_registry::{
    AdrLockEntry, AdrLockfile, MAX_ADR_FILE_BYTES, MAX_ADR_LOCKFILE_BYTES, is_valid_adr_uid,
    normalize_external_adr_to_provisional,
};
use crate::ast_synthesis::MAX_POLICY_RULE_YAML_BYTES;
use crate::critic::{
    MAX_PACK_FILE_BYTES, compute_cortex_pack_canonical_json_and_digest, parse_pack_str,
};
use crate::maintainers::MaintainersRegistry;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Options controlling v1.1 multi-pack installation (`ADR-0025` §2).
#[derive(Debug, Clone)]
pub struct RulePackInstallOptions<'a> {
    pub dest_rules_dir: &'a Path,
    pub dest_adr_dir: &'a Path,
    pub dest_critic_packs_dir: Option<&'a Path>,
    pub receipts_dir: Option<&'a Path>,
    pub legacy_receipt_path: Option<&'a Path>,
    pub adr_lockfile_path: Option<&'a Path>,
    pub source_kind: &'a str,
    pub maintainers_opt: Option<&'a MaintainersRegistry>,
    pub require_signature: bool,
    pub allow_overwrite: bool,
    pub now_iso: &'a str,
}

/// Verify `pack` and atomically install rules, `PROVISIONAL` ADRs (synchronized into `_cortex/adr.lock`),
/// bundled `.cortex-pack` cartridges, per-pack receipt (`_cortex/packs/<id>.receipt.json`), and legacy
/// mirror (`_cortex/pack-receipt.json`), rolling back all writes on any mid-install error (`ADR-0025`).
pub fn install_rule_pack_v1_1_nofollow(
    pack: &RulePackManifest,
    opts: &RulePackInstallOptions<'_>,
) -> Result<PackInstallReceipt, RulePackError> {
    if !matches!(
        opts.source_kind,
        RULE_PACK_SOURCE_EXTERNAL | RULE_PACK_SOURCE_BUILTIN
    ) {
        return Err(RulePackError::IoOrUsage(format!(
            "invalid pack source_kind `{}`",
            opts.source_kind
        )));
    }
    for dir in [opts.dest_rules_dir, opts.dest_adr_dir] {
        verify_no_symlink_chain(dir).map_err(RulePackError::Tamper)?;
    }
    if let Some(legacy_p) = opts.legacy_receipt_path {
        verify_no_symlink_chain(legacy_p).map_err(RulePackError::Tamper)?;
    }
    if let Some(cp_dir) = opts.dest_critic_packs_dir {
        verify_no_symlink_chain(cp_dir).map_err(RulePackError::Tamper)?;
    }
    if let Some(r_dir) = opts.receipts_dir {
        verify_no_symlink_chain(r_dir).map_err(RulePackError::Tamper)?;
    }
    if let Some(lock_p) = opts.adr_lockfile_path {
        verify_no_symlink_chain(lock_p).map_err(RulePackError::Tamper)?;
    }

    if !is_valid_pack_id(&pack.pack_id) {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: unsafe pack_id `{}`",
            pack.pack_id
        )));
    }
    if let Some(bad) = pack.rules.iter().find(|r| !is_valid_rule_slug(&r.id)) {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: unsafe rule id `{}`",
            bad.id
        )));
    }
    if let Some(bad) = pack
        .adrs
        .iter()
        .find(|a| !is_valid_adr_uid(&a.uid) || !is_safe_leaf_filename(&a.filename, &["md"]))
    {
        return Err(RulePackError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: unsafe ADR `{}` / `{}`",
            bad.uid, bad.filename
        )));
    }
    if !pack.critic_packs.is_empty() && opts.dest_critic_packs_dir.is_none() {
        return Err(RulePackError::IoOrUsage(
            "pack bundles `.cortex-pack` critic cartridges, which cannot be materialized with custom directory overrides; install into canonical workspace directories instead"
                .to_string(),
        ));
    }

    // 1. Complete pre-write overwrite & `O_NOFOLLOW | O_NONBLOCK` guard across ALL destinations,
    //    collecting stale `.yaml`/case-variant siblings to remove atomically under `--force`.
    let existing_rule_entries = if pack.rules.is_empty() {
        Vec::new()
    } else {
        list_dir_entries_nofollow(opts.dest_rules_dir, "rules dir")?
    };
    let mut stale_rule_siblings: Vec<PathBuf> = Vec::new();
    let mut seen_stale_rules: HashSet<PathBuf> = HashSet::new();
    for rule in &pack.rules {
        let canonical_yml = format!("{}.yml", rule.id);
        let sibling_yaml = format!("{}.yaml", rule.id);
        for fname in [&canonical_yml, &sibling_yaml] {
            guard_destination_nofollow(
                &opts.dest_rules_dir.join(fname),
                "rule",
                opts.allow_overwrite,
            )?;
        }
        for (fname, path) in &existing_rule_entries {
            if fname.eq_ignore_ascii_case(&canonical_yml)
                || fname.eq_ignore_ascii_case(&sibling_yaml)
            {
                guard_destination_nofollow(path, "rule", opts.allow_overwrite)?;
                if opts.allow_overwrite
                    && *fname != canonical_yml
                    && seen_stale_rules.insert(path.clone())
                {
                    stale_rule_siblings.push(path.clone());
                }
            }
        }
    }

    let existing_adr_entries = if pack.adrs.is_empty() {
        Vec::new()
    } else {
        list_dir_entries_nofollow(opts.dest_adr_dir, "ADR dir")?
    };
    let mut stale_adr_siblings: Vec<PathBuf> = Vec::new();
    let mut seen_stale_adrs: HashSet<PathBuf> = HashSet::new();
    let existing_lock = match opts.adr_lockfile_path {
        Some(lp) if !pack.adrs.is_empty() => {
            AdrLockfile::load_nofollow(lp).map_err(map_pack_adr_err)?
        }
        _ => None,
    };
    let own_source_prefix = format!("{PACK_ADR_SOURCE_PREFIX}{}@", pack.pack_id);
    for adr in &pack.adrs {
        let adr_fname = format!("{}.md", adr.uid);
        let candidate = opts.dest_adr_dir.join(&adr_fname);
        guard_destination_nofollow(&candidate, "ADR", opts.allow_overwrite)?;
        for (fname, path) in &existing_adr_entries {
            if fname.eq_ignore_ascii_case(&adr_fname) {
                guard_destination_nofollow(path, "ADR", opts.allow_overwrite)?;
                if opts.allow_overwrite
                    && *fname != adr_fname
                    && seen_stale_adrs.insert(path.clone())
                {
                    stale_adr_siblings.push(path.clone());
                }
            }
        }
        if let Some(ref lock) = existing_lock {
            for (k, entry) in &lock.entries {
                let uid_collision = k.eq_ignore_ascii_case(&adr.uid);
                let file_collision = entry.file_name.eq_ignore_ascii_case(&adr_fname);
                if (uid_collision || file_collision) && !opts.allow_overwrite {
                    let owner_note = if entry.source.starts_with(&own_source_prefix) {
                        format!("owned by `{}`", entry.source)
                    } else {
                        format!("owned by another source `{}`", entry.source)
                    };
                    return Err(RulePackError::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: refusing to overwrite existing `_cortex/adr.lock` entry `{k}` ({owner_note}) without explicit --force authorization"
                    )));
                }
            }
        }
    }

    let mut stale_cp_siblings: Vec<PathBuf> = Vec::new();
    if let Some(cp_dir) = opts.dest_critic_packs_dir
        && !pack.critic_packs.is_empty()
    {
        let existing_cp_entries = list_dir_entries_nofollow(cp_dir, "critic packs dir")?;
        let mut seen_stale_cps: HashSet<PathBuf> = HashSet::new();
        for cp in &pack.critic_packs {
            let rel_fname = format!("{}.pack", cp.pack_id);
            if !is_safe_leaf_filename(&rel_fname, &["pack"]) {
                return Err(RulePackError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: unsafe critic pack id `{}`",
                    cp.pack_id
                )));
            }
            let candidate = cp_dir.join(&rel_fname);
            guard_destination_nofollow(&candidate, "critic pack", opts.allow_overwrite)?;
            for (fname, path) in &existing_cp_entries {
                if fname.eq_ignore_ascii_case(&rel_fname) {
                    guard_destination_nofollow(path, "critic pack", opts.allow_overwrite)?;
                    if opts.allow_overwrite
                        && *fname != rel_fname
                        && seen_stale_cps.insert(path.clone())
                    {
                        stale_cp_siblings.push(path.clone());
                    }
                }
            }
        }
    }

    let mut stale_receipt_siblings: Vec<PathBuf> = Vec::new();
    if let Some(r_dir) = opts.receipts_dir {
        let receipt_fname = format!("{}.receipt.json", pack.pack_id);
        let per_pack_candidate = r_dir.join(&receipt_fname);
        guard_destination_nofollow(
            &per_pack_candidate,
            "per-pack receipt",
            opts.allow_overwrite,
        )?;
        let existing_receipt_entries = list_dir_entries_nofollow(r_dir, "receipts dir")?;
        for (fname, path) in &existing_receipt_entries {
            if fname.eq_ignore_ascii_case(&receipt_fname) {
                guard_destination_nofollow(path, "per-pack receipt", opts.allow_overwrite)?;
                if opts.allow_overwrite && *fname != receipt_fname {
                    stale_receipt_siblings.push(path.clone());
                }
            }
        }
    }
    if let Some(legacy_p) = opts.legacy_receipt_path {
        guard_destination_nofollow(legacy_p, "legacy receipt", true)?;
    }

    // 2. Full manifest, fixture, signature, ADR lint & bundled critic pack verification.
    let report = verify_rule_pack_with_policy(
        pack,
        opts.maintainers_opt,
        opts.require_signature,
        opts.now_iso,
    );
    if !report.ok {
        return Err(RulePackError::VerificationFailed(Box::new(report)));
    }

    // 3. Prepare every payload in memory (including normalizing ADRs & re-verifying materialized `.pack` JSON).
    let mut prepared_rules: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        let content = if rule.yaml.ends_with('\n') {
            rule.yaml.clone()
        } else {
            format!("{}\n", rule.yaml)
        };
        prepared_rules.push((
            rule.id.clone(),
            format!("{}.yml", rule.id),
            content.into_bytes(),
        ));
    }

    let mut prepared_adrs: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(pack.adrs.len());
    for adr in &pack.adrs {
        let (rendered, parsed_uid) =
            normalize_external_adr_to_provisional(&adr.markdown, &adr.filename).map_err(|rep| {
                let mut fail_rep = report.clone();
                fail_rep.ok = false;
                fail_rep.errors.extend(
                    rep.findings
                        .iter()
                        .map(|f| format!("[{}] {}", f.code, f.message)),
                );
                RulePackError::VerificationFailed(Box::new(fail_rep))
            })?;
        if parsed_uid != adr.uid {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: ADR uid mismatch `{parsed_uid}` != `{}`",
                adr.uid
            )));
        }
        prepared_adrs.push((
            adr.uid.clone(),
            format!("{}.md", adr.uid),
            rendered.into_bytes(),
        ));
    }

    let mut prepared_critic_packs: Vec<(String, String, Vec<u8>)> =
        Vec::with_capacity(pack.critic_packs.len());
    for cp in &pack.critic_packs {
        let rel_fname = format!("{}.pack", cp.pack_id);
        let (rendered_json, digest) =
            compute_cortex_pack_canonical_json_and_digest(cp).map_err(|e| {
                RulePackError::IoOrUsage(format!(
                    "failed canonicalizing bundled critic pack `{}`: {e}",
                    cp.pack_id
                ))
            })?;
        let verified_cp = parse_pack_str(&rendered_json, &rel_fname, true).map_err(|e| {
            RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: materialized critic pack `{}` failed re-verification: {e}",
                cp.pack_id
            ))
        })?;
        if verified_cp.blake3.as_deref() != Some(digest.as_str()) {
            return Err(RulePackError::Tamper(format!(
                "POLICY_TAMPER_DETECTED: materialized critic pack `{}` digest mismatch",
                cp.pack_id
            )));
        }
        prepared_critic_packs.push((cp.pack_id.clone(), rel_fname, rendered_json.into_bytes()));
    }

    // 4. Commit all artifacts atomically with pre-overwrite snapshots + full rollback on any error.
    let mut ledger = RollbackLedger::default();
    let commit_res: Result<PackInstallReceipt, RulePackError> = (|| {
        for stale_rule in &stale_rule_siblings {
            ledger.snapshot_and_remove(stale_rule, MAX_POLICY_RULE_YAML_BYTES)?;
        }
        let mut installed_rules = Vec::with_capacity(prepared_rules.len());
        for (rule_id, rel_filename, bytes) in &prepared_rules {
            let out_path = opts.dest_rules_dir.join(rel_filename);
            ledger.snapshot_and_write(&out_path, bytes, MAX_POLICY_RULE_YAML_BYTES)?;
            installed_rules.push(InstalledPackArtifact {
                id_or_uid: rule_id.clone(),
                rel_filename: rel_filename.clone(),
                blake3_hex: blake3::hash(bytes).to_hex().to_string(),
                epistemic_status: "ACTIVE_ENFORCED".to_string(),
            });
        }

        for stale_adr in &stale_adr_siblings {
            ledger.snapshot_and_remove(stale_adr, MAX_ADR_FILE_BYTES)?;
        }
        let mut installed_adrs = Vec::with_capacity(prepared_adrs.len());
        for (uid, rel_filename, bytes) in &prepared_adrs {
            let out_path = opts.dest_adr_dir.join(rel_filename);
            ledger.snapshot_and_write(&out_path, bytes, MAX_ADR_FILE_BYTES)?;
            installed_adrs.push(InstalledPackArtifact {
                id_or_uid: uid.clone(),
                rel_filename: rel_filename.clone(),
                blake3_hex: blake3::hash(bytes).to_hex().to_string(),
                epistemic_status: "PROVISIONAL".to_string(),
            });
        }

        for stale_cp in &stale_cp_siblings {
            ledger.snapshot_and_remove(stale_cp, MAX_PACK_FILE_BYTES)?;
        }
        let mut installed_critic_packs = Vec::with_capacity(prepared_critic_packs.len());
        if let Some(cp_dir) = opts.dest_critic_packs_dir {
            for (cp_id, rel_filename, bytes) in &prepared_critic_packs {
                let out_path = cp_dir.join(rel_filename);
                ledger.snapshot_and_write(&out_path, bytes, MAX_PACK_FILE_BYTES)?;
                installed_critic_packs.push(InstalledPackArtifact {
                    id_or_uid: cp_id.clone(),
                    rel_filename: rel_filename.clone(),
                    blake3_hex: blake3::hash(bytes).to_hex().to_string(),
                    epistemic_status: "ACTIVE_CARTRIDGE".to_string(),
                });
            }
        }

        if let Some(lock_path) = opts.adr_lockfile_path
            && !prepared_adrs.is_empty()
        {
            let mut lock = existing_lock.clone().unwrap_or_default();
            let source_label = format!("{PACK_ADR_SOURCE_PREFIX}{}@{}", pack.pack_id, pack.version);
            for (uid, rel_filename, bytes) in &prepared_adrs {
                let stale_keys: Vec<String> = lock
                    .entries
                    .iter()
                    .filter(|(k, entry)| {
                        k.eq_ignore_ascii_case(uid)
                            || entry.file_name.eq_ignore_ascii_case(rel_filename)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in stale_keys {
                    lock.entries.remove(&k);
                }
                lock.entries.insert(
                    uid.clone(),
                    AdrLockEntry {
                        uid: uid.clone(),
                        file_name: rel_filename.clone(),
                        source: source_label.clone(),
                        source_commit: None,
                        upstream_rel_path: None,
                        blake3_hex: blake3::hash(bytes).to_hex().to_string(),
                        byte_len: bytes.len(),
                        epistemic_status: "PROVISIONAL".to_string(),
                        imported_at: opts.now_iso.to_string(),
                    },
                );
            }
            let mut lock_json = serde_json::to_string_pretty(&lock)
                .map_err(|e| RulePackError::IoOrUsage(format!("serialize adr.lock failed: {e}")))?;
            lock_json.push('\n');
            ledger.snapshot_and_write(lock_path, lock_json.as_bytes(), MAX_ADR_LOCKFILE_BYTES)?;
        }

        let top_epistemic_status = if !installed_adrs.is_empty() {
            "PROVISIONAL"
        } else if !installed_rules.is_empty() {
            "ACTIVE_ENFORCED"
        } else {
            "ACTIVE_CARTRIDGE"
        };

        let receipt = PackInstallReceipt {
            schema_version: pack.schema_version.clone(),
            pack_id: pack.pack_id.clone(),
            version: pack.version.clone(),
            source_kind: opts.source_kind.to_string(),
            canonical_digest: report.canonical_digest,
            signature_verified: report.signature_verified,
            verified_signer_id: report.verified_signer_id,
            epistemic_status: top_epistemic_status.to_string(),
            installed_at: opts.now_iso.to_string(),
            installed_rules,
            installed_adrs,
            installed_critic_packs,
        };
        let mut receipt_json = serde_json::to_string_pretty(&receipt)
            .map_err(|e| RulePackError::IoOrUsage(format!("serialize receipt failed: {e}")))?;
        receipt_json.push('\n');

        if let Some(r_dir) = opts.receipts_dir {
            for stale_rec in &stale_receipt_siblings {
                ledger.snapshot_and_remove(stale_rec, MAX_PACK_RECEIPT_BYTES)?;
            }
            let per_pack_path = r_dir.join(format!("{}.receipt.json", pack.pack_id));
            ledger.snapshot_and_write(
                &per_pack_path,
                receipt_json.as_bytes(),
                MAX_PACK_RECEIPT_BYTES,
            )?;
        }
        if let Some(legacy_p) = opts.legacy_receipt_path {
            ledger.snapshot_and_write(legacy_p, receipt_json.as_bytes(), MAX_PACK_RECEIPT_BYTES)?;
        }
        Ok(receipt)
    })();

    match commit_res {
        Ok(receipt) => Ok(receipt),
        Err(err) => {
            ledger.rollback();
            Err(err)
        }
    }
}

/// Backward-compatible wrapper around [`install_rule_pack_v1_1_nofollow`] preserving the original
/// 8-argument signature while writing per-pack receipts under `<receipt_parent>/packs/` and
/// synchronizing `<receipt_parent>/adr.lock` when installing into standard sibling `decisions/`.
#[allow(clippy::too_many_arguments)]
pub fn install_rule_pack_provisional_with_options(
    pack: &RulePackManifest,
    dest_rules_dir: &Path,
    dest_adr_dir: &Path,
    receipt_path: &Path,
    maintainers_opt: Option<&MaintainersRegistry>,
    require_signature: bool,
    allow_overwrite: bool,
    now_iso: &str,
) -> Result<PackInstallReceipt, RulePackError> {
    let receipt_parent = receipt_path.parent().filter(|p| !p.as_os_str().is_empty());
    let receipts_dir = receipt_parent.map(|p| p.join("packs"));
    let adr_lockfile_path = receipt_parent
        .filter(|p| dest_adr_dir.parent() == Some(*p))
        .map(|p| p.join("adr.lock"));
    let dest_critic_packs_dir = dest_rules_dir
        .parent()
        .filter(|p| p.file_name().and_then(|s| s.to_str()) == Some(".cortex"))
        .and_then(|p| p.parent())
        .map(|ws| ws.join(".cortex-pack"));

    install_rule_pack_v1_1_nofollow(
        pack,
        &RulePackInstallOptions {
            dest_rules_dir,
            dest_adr_dir,
            dest_critic_packs_dir: dest_critic_packs_dir.as_deref(),
            receipts_dir: receipts_dir.as_deref(),
            legacy_receipt_path: Some(receipt_path),
            adr_lockfile_path: adr_lockfile_path.as_deref(),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt,
            require_signature,
            allow_overwrite,
            now_iso,
        },
    )
}
