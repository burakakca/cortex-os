//! Shared backing-ADR discovery, `H12` ledger eligibility, preflight checks, and solo ledger
//! synchronization helpers for `cortex adr review`, `cortex adr revoke`, and `cortex adr supersede`
//! (`ADR-20261222-9807F7`).

#![forbid(unsafe_code)]

use super::adr_sync_guard::verify_stamped_body_blake3;
use super::common::try_resolve_cortex_home_dir;
use crate::adr::read_regular_file_nofollow;
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use cortex_core::adr_lifecycle::solo_pin::{
    SoloPinOutcome, preflight_solo_lifecycle_pin_dir, verify_solo_lifecycle_pin,
    write_solo_lifecycle_pin,
};
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus,
    AdrLifecycleEntry, AdrLifecycleLedger, AdrLifecycleStatus, AdrRevocationKind,
    generate_adr_lifecycle_ledger_id, load_adr_lifecycle_ledger_nofollow_with_raw,
    write_adr_lifecycle_ledger_atomic_nofollow,
};
use cortex_core::maintainers::{SignatureDecision, verify_adr_signatures_against_policy};
use cortex_core::util::next_monotonic_iso;
use cortex_core::{
    DecisionScopeTarget, EpistemicStatus, MaintainersRegistry, NodeType, PolicyLockfile,
    Reversibility, Sensitivity, adr_frontmatter_signing_digest, derive_canonical_adr_fallback_uid,
    effective_quorum_floor, extract_path_globs_from_text, parse_markdown_adr,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Parsed, `O_NOFOLLOW`-verified backing Markdown ADR metadata for lifecycle operations.
#[derive(Debug, Clone)]
pub(crate) struct BackingAdrRecord {
    pub(crate) uid: String,
    pub(crate) rel_path: PathBuf,
    pub(crate) rel_str: String,
    pub(crate) raw_blake3: String,
    pub(crate) title: String,
    pub(crate) sensitivity: Sensitivity,
    pub(crate) epistemic_status: Option<EpistemicStatus>,
    pub(crate) is_constitutional: bool,
    pub(crate) is_high_risk: bool,
    pub(crate) path_globs: Vec<String>,
    pub(crate) risk_tags: Vec<String>,
    pub(crate) target_bound_digest: Option<String>,
    pub(crate) stamp_tampered: bool,
    pub(crate) git_vetoers: BTreeSet<String>,
    pub(crate) git_vetoer_sigs: Vec<(String, Option<String>)>,
    pub(crate) is_policy_vetoed: bool,
    pub(crate) parsed_body: String,
    pub(crate) reversibility: Reversibility,
    pub(crate) valid_from: Option<String>,
    pub(crate) review_horizon_days: Option<i64>,
}

impl BackingAdrRecord {
    pub(crate) fn as_scope_target(&self) -> DecisionScopeTarget<'_> {
        DecisionScopeTarget {
            path_globs: &self.path_globs,
            risk_tags: &self.risk_tags,
            is_high_risk: self.is_high_risk,
            is_constitutional: self.is_constitutional,
        }
    }

    pub(crate) fn is_git_ledger_shareable(&self) -> bool {
        !self.is_constitutional
            && matches!(self.sensitivity, Sensitivity::Shareable | Sensitivity::Public)
    }
}

/// Return `true` when `rel_str` lies under normalized `_cortex/decisions/`.
pub(crate) fn is_under_cortex_decisions(rel_str: &str) -> bool {
    let norm = rel_str.replace('\\', "/");
    let stripped = norm.trim_start_matches("./");
    stripped.starts_with("_cortex/decisions/")
}

/// Fail closed (`EXIT 78`) when `_cortex/adr.lock` exists and either fails `O_NOFOLLOW` load,
/// lacks an entry for `backing.uid`, mismatches its relative filename, or mismatches `BLAKE3`.
pub(crate) fn verify_adopted_adr_lock_if_present(
    ws: &Path,
    backing: &BackingAdrRecord,
) -> Result<(), (CanonicalExitCode, String)> {
    match verify_dir_chain_nofollow(ws, &["_cortex"]) {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(msg) => return Err((CanonicalExitCode::PolicyTamperDetected, msg)),
    }
    let lock_path = ws.join("_cortex").join("adr.lock");
    let Some(lock) = cortex_core::adr_registry::AdrLockfile::load_nofollow(&lock_path).map_err(
        |e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: failed verifying `_cortex/adr.lock`: {e}"),
            )
        },
    )?
    else {
        return Ok(());
    };
    let Some(entry) = lock.entries.get(&backing.uid) else {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: adopted ADR `{}` (`{}`) is missing from `_cortex/adr.lock`",
                backing.uid, backing.rel_str
            ),
        ));
    };
    let norm_backing_rel = backing.rel_str.replace('\\', "/");
    let rel_under_decisions = norm_backing_rel
        .trim_start_matches("./")
        .strip_prefix("_cortex/decisions/")
        .unwrap_or(&norm_backing_rel);
    let norm_entry_name = entry.file_name.replace('\\', "/");
    let entry_trimmed = norm_entry_name.trim_start_matches("./");
    if rel_under_decisions != entry_trimmed {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: `_cortex/adr.lock` path mismatch for `{}` (expected `{entry_trimmed}`, got `{rel_under_decisions}`)",
                backing.uid
            ),
        ));
    }
    let expected_hex = entry.blake3_hex.trim().to_ascii_lowercase();
    if !cortex_core::ipc_auth::constant_time_eq(
        backing.raw_blake3.as_bytes(),
        expected_hex.as_bytes(),
    ) {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: `_cortex/adr.lock` BLAKE3 mismatch for `{}` (`{}`)",
                backing.uid, backing.rel_str
            ),
        ));
    }
    Ok(())
}

/// Complete map of backing Markdown ADRs keyed by uppercase UID, failing closed on symlinks or
/// duplicate UIDs (`ADR_DUPLICATE_UID`).
#[derive(Debug, Default)]
pub(crate) struct WorkspaceBackingAdrs {
    by_upper_uid: BTreeMap<String, BackingAdrRecord>,
}

impl WorkspaceBackingAdrs {
    pub(crate) fn get(&self, uid: &str) -> Option<&BackingAdrRecord> {
        self.by_upper_uid.get(&uid.trim().to_ascii_uppercase())
    }
}

fn collect_md_files_recursive_nofollow(
    ws: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), (CanonicalExitCode, String)> {
    if depth > 8 {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("ADR directory nesting depth exceeded under `{}`", dir.display()),
        ));
    }
    let entries = fs::read_dir(dir).map_err(|e| {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("failed reading ADR directory `{}`: {e}", dir.display()),
        )
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let p = entry
            .map_err(|e| (CanonicalExitCode::ShallowRepoOrUsage, e.to_string()))?
            .path();
        children.push(p);
    }
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink `{}` in ADR directory",
                    path.display()
                ),
            ));
        }
        if meta.file_type().is_dir() {
            collect_md_files_recursive_nofollow(ws, &path, out, depth + 1)?;
        } else if meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            let rel = path.strip_prefix(ws).map_err(|e| {
                (
                    CanonicalExitCode::PolicyTamperDetected,
                    format!("POLICY_TAMPER_DETECTED: path escaped workspace: {e}"),
                )
            })?;
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Scan `docs/adr/` and `_cortex/decisions/` via `O_NOFOLLOW`, rejecting symlinks (`EXIT 78`) and
/// case-colliding duplicate UIDs (`ADR_DUPLICATE_UID` `EXIT 64`).
pub(crate) fn scan_workspace_backing_adrs(
    ws: &Path,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Result<WorkspaceBackingAdrs, (CanonicalExitCode, String)> {
    let mut rel_files = Vec::new();
    for rel_dir in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        match verify_dir_chain_nofollow(ws, rel_dir) {
            Ok(true) => {
                let abs = rel_dir.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
                collect_md_files_recursive_nofollow(ws, &abs, &mut rel_files, 0)?;
            }
            Ok(false) => {}
            Err(msg) => return Err((CanonicalExitCode::PolicyTamperDetected, msg)),
        }
    }
    rel_files.sort();

    let mut out = WorkspaceBackingAdrs::default();
    for rel_path in rel_files {
        let rel_str = rel_path.to_string_lossy().into_owned();
        let raw = read_regular_file_nofollow(ws, &rel_path).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::PermissionDenied {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            (code, format!("failed reading `{rel_str}`: {e}"))
        })?;
        let raw_blake3 = blake3::hash(raw.as_bytes()).to_hex().to_string();
        let Ok(parsed) = parse_markdown_adr(&raw) else {
            continue;
        };
        let fm = &parsed.frontmatter;
        let uid = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| derive_canonical_adr_fallback_uid(&rel_path));
        let upper = uid.to_ascii_uppercase();
        if let Some(prev) = out.by_upper_uid.get(&upper) {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!(
                    "ADR_DUPLICATE_UID: UID `{uid}` appears in both `{}` and `{rel_str}`; resolve duplicate ADR files before lifecycle review",
                    prev.rel_str
                ),
            ));
        }

        let (stamp_opt, stamp_tampered) = verify_stamped_body_blake3(&raw, &parsed.body, fm);
        let target_bound_digest = stamp_opt
            .as_deref()
            .map(|stamp| adr_frontmatter_signing_digest(fm, stamp));

        let path_globs = if !fm.path_globs.is_empty() {
            fm.path_globs.clone()
        } else {
            parsed
                .raw_frontmatter_yaml
                .as_deref()
                .map(extract_path_globs_from_text)
                .unwrap_or_default()
        };
        let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
            || fm.node_type == Some(NodeType::Axiom)
            || fm
                .risk_tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("constitutional"));
        let is_high_risk = is_constitutional
            || fm.reversibility.unwrap_or(Reversibility::OneWayDoor) == Reversibility::OneWayDoor;
        let sensitivity = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        let title = fm
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| uid.clone());

        // Cryptographically verify maintainer veto signatures ONLY on ADRs that actually carry a
        // `decision: veto` entry — avoiding `O(N)` `ssh-keygen` spawns across all unrelated ADRs
        // and never falling back to unverified raw YAML `cortex_sigs` strings.
        let has_veto_sig_entry = fm
            .cortex_sigs
            .iter()
            .any(|s| s.decision == SignatureDecision::Veto && !s.sig.trim().is_empty());
        let (git_vetoers, git_vetoer_sigs, is_policy_vetoed) = if has_veto_sig_entry
            && let (Some(reg), Some(bound)) = (reg_opt, target_bound_digest.as_deref())
            && !stamp_tampered
        {
            let lock_floor = policy_lock_opt
                .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
                .unwrap_or(1);
            let scope = DecisionScopeTarget {
                path_globs: &path_globs,
                risk_tags: &fm.risk_tags,
                is_high_risk,
                is_constitutional,
            };
            let audit = verify_adr_signatures_against_policy(
                reg,
                &uid,
                bound,
                fm.cortex_sig.as_deref(),
                fm.cortex_signer.as_deref(),
                &fm.cortex_sigs,
                &scope,
                lock_floor,
                now_iso,
            );
            let pairs: Vec<(String, Option<String>)> = audit
                .verified_vetoers
                .iter()
                .map(|vid| {
                    let sig = fm
                        .cortex_sigs
                        .iter()
                        .find(|s| {
                            s.decision == SignatureDecision::Veto
                                && s.signer.trim() == vid
                                && !s.sig.trim().is_empty()
                        })
                        .map(|s| s.sig.trim().to_string());
                    (vid.clone(), sig)
                })
                .collect();
            (audit.verified_vetoers, pairs, audit.verdict.is_vetoed())
        } else {
            (BTreeSet::new(), Vec::new(), false)
        };

        out.by_upper_uid.insert(
            upper,
            BackingAdrRecord {
                uid,
                rel_path,
                rel_str,
                raw_blake3,
                title,
                sensitivity,
                epistemic_status: fm.epistemic_status,
                is_constitutional,
                is_high_risk,
                path_globs,
                risk_tags: fm.risk_tags.clone(),
                target_bound_digest,
                stamp_tampered,
                git_vetoers,
                git_vetoer_sigs,
                is_policy_vetoed,
                parsed_body: parsed.body,
                reversibility: fm.reversibility.unwrap_or(Reversibility::OneWayDoor),
                valid_from: fm.valid_from.clone().or_else(|| fm.stamped_at.clone()),
                review_horizon_days: fm.review_horizon_days,
            },
        );
    }
    Ok(out)
}

/// Preflight-verify `_cortex/` directory chain (non-symlink, owned by current EUID when present,
/// writable parent) BEFORE mutating SQLite so post-commit ledger writes cannot hit a symlink or
/// read-only directory unexpectedly.
pub(crate) fn preflight_ledger_write_target(ws: &Path) -> Result<(), (CanonicalExitCode, String)> {
    match verify_dir_chain_nofollow(ws, &["_cortex"]) {
        Ok(true) => {
            let dir = ws.join("_cortex");
            let ledger_path = ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH);
            match fs::symlink_metadata(&ledger_path) {
                Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                    return Err((
                        CanonicalExitCode::PolicyTamperDetected,
                        format!(
                            "POLICY_TAMPER_DETECTED: `{ADR_LIFECYCLE_LEDGER_REL_PATH}` is a symlink or non-regular file"
                        ),
                    ));
                }
                Ok(_) | Err(_) => {}
            }
            if fs::metadata(&dir)
                .map(|m| m.permissions().readonly())
                .unwrap_or(false)
            {
                return Err((
                    CanonicalExitCode::SandboxUnavailable,
                    format!("`_cortex/` directory at `{}` is read-only", dir.display()),
                ));
            }
            Ok(())
        }
        Ok(false) => {
            if fs::metadata(ws)
                .map(|m| m.permissions().readonly())
                .unwrap_or(false)
            {
                return Err((
                    CanonicalExitCode::SandboxUnavailable,
                    format!("workspace `{}` is read-only; cannot create `_cortex/`", ws.display()),
                ));
            }
            Ok(())
        }
        Err(msg) => Err((CanonicalExitCode::PolicyTamperDetected, msg)),
    }
}

/// Preflight both `_cortex/` and (in solo mode) `<cortex_home>/lifecycle_pins/`.
pub(crate) fn preflight_ledger_and_solo_pin(
    ws: &Path,
    is_team_mode: bool,
    cortex_home: Option<&Path>,
) -> Result<(), (CanonicalExitCode, String)> {
    preflight_ledger_write_target(ws)?;
    if !is_team_mode {
        let Some(ch) = cortex_home else {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED: cannot resolve `$CORTEX_HOME` for solo lifecycle host pin"
                    .to_string(),
            ));
        };
        preflight_solo_lifecycle_pin_dir(ch).map_err(|msg| {
            let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::SandboxUnavailable
            };
            (code, format!("solo lifecycle pin preflight failed: {msg}"))
        })?;
    }
    Ok(())
}

/// Inspect solo host pin status for an existing or absent ledger before applying a new review.
pub(crate) fn ensure_solo_ledger_pin_coherent(
    ws: &Path,
    cortex_home: Option<&Path>,
    existing_raw: Option<&[u8]>,
    existing_ledger: Option<&AdrLifecycleLedger>,
) -> Result<(), (CanonicalExitCode, String)> {
    match verify_solo_lifecycle_pin(cortex_home, ws, existing_raw, existing_ledger) {
        SoloPinOutcome::NotApplicable | SoloPinOutcome::Verified { .. } => Ok(()),
        SoloPinOutcome::Unpinned { reason } => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: unpinned `_cortex/adr_lifecycle.json` detected in solo workspace ({reason}); run `cortex adr review --import-ledger` in `/dev/tty` first to review and trust it"
            ),
        )),
        SoloPinOutcome::LedgerDeleted { pinned_revision } => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: pinned `_cortex/adr_lifecycle.json` (rev {pinned_revision}) was deleted from workspace; restore it from Git before applying new lifecycle reviews"
            ),
        )),
        SoloPinOutcome::SandboxRestricted { detail } => Err((
            CanonicalExitCode::SandboxUnavailable,
            format!("solo lifecycle pin unavailable ({detail})"),
        )),
        SoloPinOutcome::Tamper { reason } => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {reason}"),
        )),
    }
}

/// Resolve explicit `$CORTEX_HOME` for CLI lifecycle operations (respecting `CORTEX_HOME` / `HOME`).
pub(crate) fn resolve_cli_cortex_home() -> Option<PathBuf> {
    try_resolve_cortex_home_dir().ok()
}

/// Preflight solo ledger pin coherence, duplicate-UID hygiene, and `_cortex/` /
/// `$CORTEX_HOME/lifecycle_pins/` writability BEFORE mutating SQLite in `cortex adr supersede`,
/// eliminating post-commit split-brain failures.
pub(crate) fn preflight_solo_deprecation_ledger_if_eligible(
    ws: &Path,
    target_uid: &str,
    target_is_local_only: bool,
    target_is_constitutional: bool,
    now_iso: &str,
) -> Result<(), (CanonicalExitCode, String)> {
    if target_is_constitutional || target_is_local_only {
        return Ok(());
    }
    let adrs = scan_workspace_backing_adrs(ws, None, None, now_iso)?;
    let Some(backing) = adrs.get(target_uid) else {
        return Ok(());
    };
    if !backing.is_git_ledger_shareable()
        || backing.stamp_tampered
        || backing.target_bound_digest.is_none()
    {
        return Ok(());
    }
    let cortex_home = resolve_cli_cortex_home();
    let existing = load_adr_lifecycle_ledger_nofollow_with_raw(ws).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    ensure_solo_ledger_pin_coherent(
        ws,
        cortex_home.as_deref(),
        existing.as_ref().map(|(_, raw, _)| raw.as_slice()),
        existing.as_ref().map(|(l, _, _)| l),
    )?;
    preflight_ledger_and_solo_pin(ws, false, cortex_home.as_deref())
}

/// Synchronize a solo-mode deprecation from DB-only `cortex adr supersede`
/// into `_cortex/adr_lifecycle.json` + `<cortex_home>/lifecycle_pins/` strictly when the target
/// (and any `superseded_by`) satisfies `H12` non-`local_only` + non-`CONSTITUTIONAL` + unique stamped
/// Markdown ADR checks. Returns `Ok(true)` if the ledger was updated, `Ok(false)` if skipped
/// (`H12` local-only / non-Markdown / unstamped), or `Err` on security/I/O failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_solo_deprecation_to_ledger_if_eligible(
    ws: &Path,
    target_uid: &str,
    target_is_local_only: bool,
    target_is_constitutional: bool,
    revocation_kind: AdrRevocationKind,
    superseded_by: Option<&str>,
    superseded_by_is_local_only: bool,
    reason: Option<&str>,
    now_iso: &str,
) -> Result<(bool, Option<String>), (CanonicalExitCode, String)> {
    if target_is_constitutional || target_is_local_only {
        return Ok((
            false,
            Some("H12: skipped `_cortex/adr_lifecycle.json` sync for local_only/CONSTITUTIONAL node".to_string()),
        ));
    }
    let adrs = scan_workspace_backing_adrs(ws, None, None, now_iso)?;
    let Some(backing) = adrs.get(target_uid) else {
        return Ok((false, None));
    };
    if !backing.is_git_ledger_shareable() || backing.stamp_tampered {
        return Ok((
            false,
            Some("H12: skipped `_cortex/adr_lifecycle.json` sync (non-shareable or tampered ADR)".to_string()),
        ));
    }
    let Some(bound_digest) = backing.target_bound_digest.clone() else {
        return Ok((false, None));
    };

    // Enforce `H12` on `superseded_by`: NEVER leak a `local_only` or SQLite-only UID into Git!
    let mut note_opt: Option<String> = None;
    let safe_superseded_by = match superseded_by.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sup) => {
            if superseded_by_is_local_only {
                note_opt = Some(format!(
                    "H12: omitted `local_only` replacement `{sup}` from Git-tracked `_cortex/adr_lifecycle.json`"
                ));
                None
            } else if let Some(sup_backing) = adrs.get(sup)
                && sup_backing.is_git_ledger_shareable()
            {
                Some(sup_backing.uid.clone())
            } else {
                note_opt = Some(format!(
                    "H12: omitted non-Git/local_only replacement `{sup}` from `_cortex/adr_lifecycle.json`"
                ));
                None
            }
        }
        None => None,
    };

    let cortex_home = resolve_cli_cortex_home();
    let existing = load_adr_lifecycle_ledger_nofollow_with_raw(ws).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    let existing_raw = existing.as_ref().map(|(_, raw, _)| raw.as_slice());
    let existing_ledger = existing.as_ref().map(|(l, _, _)| l);
    ensure_solo_ledger_pin_coherent(ws, cortex_home.as_deref(), existing_raw, existing_ledger)?;
    preflight_ledger_and_solo_pin(ws, false, cortex_home.as_deref())?;

    let mut ledger = match existing {
        Some((l, _, _)) => l,
        None => AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
            ledger_id: generate_adr_lifecycle_ledger_id().map_err(|e| {
                (
                    CanonicalExitCode::SandboxUnavailable,
                    format!("failed generating ledger_id: {e}"),
                )
            })?,
            revision: 0,
            entries: BTreeMap::new(),
        },
    };

    let prev_opt = ledger.entries.get(&backing.uid).cloned();
    let entry_rev = prev_opt.as_ref().map_or(1, |p| p.revision.saturating_add(1));
    let updated_at = prev_opt
        .as_ref()
        .map(|p| next_monotonic_iso(&p.updated_at, now_iso))
        .unwrap_or_else(|| now_iso.to_string());
    let next_entry = if let Some(ref prev) = prev_opt
        && prev.status == AdrLifecycleStatus::Deprecated
    {
        if prev.superseded_by.is_some() || safe_superseded_by.is_none() {
            return Ok((false, note_opt));
        }
        AdrLifecycleEntry {
            revision: entry_rev,
            target_bound_digest: prev.target_bound_digest.clone(),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: prev.last_reviewed_at.clone(),
            contest_status: prev.contest_status,
            contest_reason: prev.contest_reason.clone(),
            revocation_kind: prev.revocation_kind,
            superseded_by: safe_superseded_by,
            reason: prev.reason.clone(),
            updated_at,
            signatures: Vec::new(),
        }
    } else {
        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
            .map(|s| cortex_core::util::truncate_utf8_bytes(s, 512).to_string());
        AdrLifecycleEntry {
            revision: entry_rev,
            target_bound_digest: bound_digest,
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: prev_opt.as_ref().and_then(|p| p.last_reviewed_at.clone()),
            contest_status: prev_opt
                .as_ref()
                .map_or(AdrContestStatus::None, |p| p.contest_status),
            contest_reason: prev_opt.as_ref().and_then(|p| p.contest_reason.clone()),
            revocation_kind: Some(revocation_kind),
            superseded_by: safe_superseded_by,
            reason: clean_reason,
            updated_at,
            signatures: Vec::new(),
        }
    };

    ledger.revision = ledger.revision.saturating_add(1);
    ledger.entries.insert(backing.uid.clone(), next_entry);
    let (raw_bytes, _digest) =
        write_adr_lifecycle_ledger_atomic_nofollow(ws, &ledger).map_err(|e| {
            (
                CanonicalExitCode::SandboxUnavailable,
                format!("failed writing `{ADR_LIFECYCLE_LEDGER_REL_PATH}`: {e}"),
            )
        })?;
    if let Some(ch) = cortex_home.as_deref() {
        write_solo_lifecycle_pin(ch, ws, &raw_bytes, ledger.revision).map_err(|e| {
            (
                CanonicalExitCode::SandboxUnavailable,
                format!("failed updating solo lifecycle host pin: {e}"),
            )
        })?;
    }
    Ok((true, note_opt))
}

/// Emit a concise reminder after `cortex adr stamp --staged --allow-restamp` when any re-stamped
/// ADR UID is tracked in `_cortex/adr_lifecycle.json` (`target_bound_digest` refresh notice).
pub(crate) fn warn_if_restamped_uids_in_ledger(ws: &Path, uids: &[String]) {
    let Ok(Some((ledger, _, _))) = load_adr_lifecycle_ledger_nofollow_with_raw(ws) else {
        return;
    };
    for uid in uids {
        if let Some((entry_uid, _)) = ledger.get_entry_ci(uid) {
            eprintln!(
                "note: `{entry_uid}` is tracked in `{ADR_LIFECYCLE_LEDGER_REL_PATH}`; re-sign or reaffirm its updated `target_bound_digest` via `cortex adr review {entry_uid} --reaffirm`."
            );
        }
    }
}

/// Refuse amending a target ADR marked `Deprecated` in a verified `_cortex/adr_lifecycle.json`
/// (team M-of-N SSHSIG or solo pinned ledger).
pub(crate) fn ensure_not_deprecated_in_verified_ledger(
    ws: &Path,
    target_uid: &str,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Result<(), (CanonicalExitCode, String)> {
    let loaded = load_adr_lifecycle_ledger_nofollow_with_raw(ws).map_err(|e| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    let Some((ledger, raw_bytes, _)) = loaded else {
        return Ok(());
    };
    let Some((entry_uid, entry)) = ledger.get_entry_ci(target_uid) else {
        return Ok(());
    };
    if entry.status != AdrLifecycleStatus::Deprecated {
        return Ok(());
    }
    let adrs = scan_workspace_backing_adrs(ws, reg_opt, policy_lock_opt, now_iso)?;
    let Some(backing) = adrs.get(entry_uid) else {
        return Ok(());
    };
    let Some(ref bound) = backing.target_bound_digest else {
        return Ok(());
    };
    let verified = if let Some(reg) = reg_opt {
        let scope = backing.as_scope_target();
        let lock_floor = policy_lock_opt
            .map(|l| cortex_core::effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
            .unwrap_or(1);
        let empty = BTreeSet::new();
        cortex_core::adr_lifecycle::sigs::verify_adr_lifecycle_entry_against_policy(
            reg,
            &ledger.ledger_id,
            entry_uid,
            entry,
            bound,
            &scope,
            lock_floor,
            &empty,
            now_iso,
        )
        .is_ok_and(|a| a.verdict.is_approved())
    } else {
        let ch = resolve_cli_cortex_home();
        matches!(
            verify_solo_lifecycle_pin(ch.as_deref(), ws, Some(&raw_bytes), Some(&ledger)),
            SoloPinOutcome::Verified { .. }
        ) && cortex_core::ipc_auth::constant_time_eq(
            entry.target_bound_digest.as_bytes(),
            bound.as_bytes(),
        )
    };
    if verified {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!(
                "LEDGER_DEPRECATED_TARGET: ADR `{entry_uid}` is marked DEPRECATED in verified `{ADR_LIFECYCLE_LEDGER_REL_PATH}`"
            ),
        ));
    }
    Ok(())
}

/// After DB-only `cortex adr supersede` or team `cortex approve` `DEPRECATE`, either mirror solo
/// deprecation into `_cortex/adr_lifecycle.json` or emit a concise team ledger-sync hint.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_post_supersede_or_approve_ledger_sync(
    ws: &Path,
    is_team_mode: bool,
    target_uid: &str,
    target_is_local_only: bool,
    target_is_constitutional: bool,
    superseded_by: Option<&str>,
    superseded_by_is_local_only: bool,
    reason: Option<&str>,
    now_iso: &str,
    emit_json: bool,
) {
    if target_is_local_only || target_is_constitutional {
        return;
    }
    if is_team_mode {
        if !emit_json
            && let Ok(adrs) = scan_workspace_backing_adrs(ws, None, None, now_iso)
            && adrs
                .get(target_uid)
                .is_some_and(BackingAdrRecord::is_git_ledger_shareable)
        {
            let sup_flag = superseded_by
                .map(|s| format!(" --kind superseded_by_evolution --superseded-by {s}"))
                .unwrap_or_else(|| " --kind out_of_scope".to_string());
            eprintln!(
                "note: to persist deprecation of `{target_uid}` across fresh clones/offline fallback, run `cortex adr review {target_uid} --deprecate{sup_flag} --signer <ID> --sign-key <KEY>`."
            );
        }
        return;
    }
    let kind = if superseded_by.is_some() {
        AdrRevocationKind::SupersededByEvolution
    } else {
        AdrRevocationKind::OutOfScope
    };
    match sync_solo_deprecation_to_ledger_if_eligible(
        ws,
        target_uid,
        target_is_local_only,
        target_is_constitutional,
        kind,
        superseded_by,
        superseded_by_is_local_only,
        reason,
        now_iso,
    ) {
        Ok((_, Some(note))) if !emit_json => {
            eprintln!("note: {note}");
        }
        Ok(_) => {}
        Err((_code, msg)) => {
            eprintln!(
                "warning: SQLite revocation succeeded, but syncing `{ADR_LIFECYCLE_LEDGER_REL_PATH}` failed ({msg}); resolve the ledger state and run `cortex adr review {target_uid} --deprecate` or `--import-ledger` in /dev/tty."
            );
        }
    }
}

pub(crate) fn preflight_solo_node_ledger(
    ws: &Path,
    node: &cortex_core::NodeRecord,
    now_iso: &str,
) -> Result<(), (CanonicalExitCode, String)> {
    preflight_solo_deprecation_ledger_if_eligible(
        ws, &node.uid, node.sensitivity == Sensitivity::LocalOnly,
        node.epistemic_status == EpistemicStatus::Constitutional, now_iso,
    )
}

pub(crate) fn sync_post_supersede_nodes(
    ws: &Path, is_team_mode: bool, old_node: &cortex_core::NodeRecord,
    by_node: &cortex_core::NodeRecord, reason: &str, now_iso: &str, emit_json: bool,
) {
    handle_post_supersede_or_approve_ledger_sync(
        ws, is_team_mode, &old_node.uid, old_node.sensitivity == Sensitivity::LocalOnly,
        old_node.epistemic_status == EpistemicStatus::Constitutional, Some(&by_node.uid),
        by_node.sensitivity == Sensitivity::LocalOnly, Some(reason), now_iso, emit_json,
    );
}
