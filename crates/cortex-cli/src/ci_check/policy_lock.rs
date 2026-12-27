//! Policy lockfile (`policy.lock.json` `v1.1`/`v1.2`/`v1.3`) loading, monotonic ratchet verification
//! (`H6`, `ADR-0003`, `ADR-0011`, `ADR-0020`, `ADR-0021`), 2-step `parent_controls_floor` defense,
//! solo-vs-team maintainer quorum SSHSIG verification, and locked axiom checks for `ci-check`.

#![forbid(unsafe_code)]

use super::git_batch::{GitBatchBlobReader, GitTreeBlobOutcome};
use super::protected::read_nofollow_utf8_file;
use crate::exit_codes::{CanonicalExitCode, POLICY_TAMPER_DETECTED};
use cortex_core::maintainers::{DecisionScopeTarget, MaintainersRegistry};
use cortex_core::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, PolicyLockfile, verify_policy_lock_nofollow,
};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

/// Domain-separated SSHSIG namespace for maintainer-quorum-signed `policy.lock.json` ratchet changes (`H6`).
pub const POLICY_RATCHET_SSHSIG_NAMESPACE: &str = "cortex-policy-ratchet-v1";

pub(crate) fn policy_ratchet_quorum_payload(
    base_lock: &PolicyLockfile,
    candidate_lock: &PolicyLockfile,
) -> String {
    format!(
        "{POLICY_RATCHET_SSHSIG_NAMESPACE}|base={}|candidate={}",
        base_lock.lock_blake3, candidate_lock.lock_blake3
    )
}

pub(crate) fn extract_armored_sshsig_blocks(raw: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
    const END: &str = "-----END SSH SIGNATURE-----";
    let mut out = Vec::new();
    let mut cursor = raw;
    while let Some(start) = cursor.find(BEGIN) {
        let rest = &cursor[start..];
        let Some(end_rel) = rest.find(END) else {
            break;
        };
        let end = end_rel + END.len();
        out.push(rest[..end].trim().to_string());
        cursor = &rest[end..];
    }
    out
}

pub(super) struct RatchetQuorumCtx<'a> {
    pub(super) workspace: &'a Path,
    pub(super) head_oid: &'a str,
    pub(super) head_is_tree: bool,
    pub(super) candidate_is_worktree: bool,
}

pub(super) enum MaintainersLookup {
    Team(MaintainersRegistry),
    SoloMissing,
    Tampered(String),
}

pub(super) enum MaintainersLookupWithHash {
    Team {
        registry: MaintainersRegistry,
        blake3_hex: String,
    },
    SoloMissing,
    Tampered(String),
}

/// Resolve base `_genesis/maintainers.toml` alongside its raw BLAKE3 hex digest from `--policy-dir`
/// (`O_NOFOLLOW`, falling back strictly on `NotFound` to `<effective_base>:_genesis/maintainers.toml`).
/// Solo mode activates ONLY when absent (`NotFound` / `GitTreeBlobOutcome::Missing`); any symlinked
/// or non-directory `_genesis`, symlink/non-regular file, oversize, corrupt UTF-8/TOML, or git error
/// fails closed (`ADR-0011` §3).
pub(super) fn load_base_maintainers_registry_with_hash(
    batch: &mut GitBatchBlobReader,
    policy_dir_opt: Option<&Path>,
    effective_base: &str,
) -> MaintainersLookupWithHash {
    if let Some(pdir) = policy_dir_opt {
        let genesis = pdir.join("_genesis");
        match fs::symlink_metadata(&genesis) {
            Ok(gmeta) if gmeta.file_type().is_symlink() || !gmeta.file_type().is_dir() => {
                return MaintainersLookupWithHash::Tampered(format!(
                    "refusing symlinked or non-directory `{}` inside `--policy-dir`",
                    genesis.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return MaintainersLookupWithHash::Tampered(format!(
                    "failed inspecting `{}` inside `--policy-dir`: {e}",
                    genesis.display()
                ));
            }
        }
        let cand = genesis.join("maintainers.toml");
        match fs::symlink_metadata(&cand) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return MaintainersLookupWithHash::Tampered(format!(
                    "refusing symlink or non-regular `{}` inside `--policy-dir`",
                    cand.display()
                ));
            }
            Ok(_) => {
                return match read_nofollow_utf8_file(&cand, 256 * 1024) {
                    Ok(raw) => match MaintainersRegistry::from_toml_str(&raw) {
                        Ok(registry) => MaintainersLookupWithHash::Team {
                            registry,
                            blake3_hex: blake3::hash(raw.as_bytes()).to_hex().to_string(),
                        },
                        Err(e) => MaintainersLookupWithHash::Tampered(format!(
                            "corrupt `{}` inside `--policy-dir`: {e}",
                            cand.display()
                        )),
                    },
                    Err((_, msg)) => MaintainersLookupWithHash::Tampered(msg),
                };
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return MaintainersLookupWithHash::Tampered(format!(
                    "failed inspecting `{}` inside `--policy-dir`: {e}",
                    cand.display()
                ));
            }
        }
    }

    match batch.lookup_entry(effective_base, "_genesis") {
        Ok(Some(meta)) if meta.mode != "040000" => {
            return MaintainersLookupWithHash::Tampered(format!(
                "`_genesis` at `{effective_base}` has non-directory mode `{}`",
                meta.mode
            ));
        }
        Err((_, reason)) => {
            return MaintainersLookupWithHash::Tampered(format!(
                "failed inspecting `_genesis` at `{effective_base}`: {reason}"
            ));
        }
        _ => {}
    }

    match batch.inspect_blob(effective_base, "_genesis/maintainers.toml", 256 * 1024) {
        GitTreeBlobOutcome::RegularUtf8(maint_toml) => {
            match MaintainersRegistry::from_toml_str(&maint_toml) {
                Ok(registry) => MaintainersLookupWithHash::Team {
                    registry,
                    blake3_hex: blake3::hash(maint_toml.as_bytes()).to_hex().to_string(),
                },
                Err(e) => MaintainersLookupWithHash::Tampered(format!(
                    "corrupt `_genesis/maintainers.toml` at `{effective_base}`: {e}"
                )),
            }
        }
        GitTreeBlobOutcome::Missing => MaintainersLookupWithHash::SoloMissing,
        GitTreeBlobOutcome::Symlink { .. } => MaintainersLookupWithHash::Tampered(format!(
            "`_genesis/maintainers.toml` at `{effective_base}` is a symlink"
        )),
        GitTreeBlobOutcome::NonRegularObject { mode, .. } => MaintainersLookupWithHash::Tampered(
            format!("`_genesis/maintainers.toml` at `{effective_base}` has non-regular mode `{mode}`"),
        ),
        GitTreeBlobOutcome::Oversize { size_bytes } => MaintainersLookupWithHash::Tampered(format!(
            "`_genesis/maintainers.toml` at `{effective_base}` exceeds size cap ({size_bytes} bytes)"
        )),
        GitTreeBlobOutcome::InvalidUtf8 { .. } => MaintainersLookupWithHash::Tampered(format!(
            "`_genesis/maintainers.toml` at `{effective_base}` is not valid UTF-8"
        )),
        GitTreeBlobOutcome::GitError { reason } => MaintainersLookupWithHash::Tampered(format!(
            "failed reading `_genesis/maintainers.toml` at `{effective_base}`: {reason}"
        )),
    }
}

/// Resolve base `_genesis/maintainers.toml` from `--policy-dir` (`O_NOFOLLOW`, falling back strictly
/// on `NotFound` to `<effective_base>:_genesis/maintainers.toml`).
pub(super) fn load_base_maintainers_registry(
    batch: &mut GitBatchBlobReader,
    policy_dir_opt: Option<&Path>,
    effective_base: &str,
) -> MaintainersLookup {
    match load_base_maintainers_registry_with_hash(batch, policy_dir_opt, effective_base) {
        MaintainersLookupWithHash::Team { registry, .. } => MaintainersLookup::Team(registry),
        MaintainersLookupWithHash::SoloMissing => MaintainersLookup::SoloMissing,
        MaintainersLookupWithHash::Tampered(msg) => MaintainersLookup::Tampered(msg),
    }
}

fn verify_policy_ratchet_quorum_signature_with_registry(
    registry: &MaintainersRegistry,
    batch: &mut GitBatchBlobReader,
    ctx: &RatchetQuorumCtx<'_>,
    base_lock: &PolicyLockfile,
    candidate_lock: &PolicyLockfile,
) -> bool {
    let mut sig_blocks = Vec::new();
    for sig_rel in ["policy.lock.json.sigs", "policy.lock.json.sig"] {
        if ctx.candidate_is_worktree || ctx.head_is_tree {
            if let Ok(raw) = read_nofollow_utf8_file(&ctx.workspace.join(sig_rel), 256 * 1024) {
                sig_blocks.extend(extract_armored_sshsig_blocks(&raw));
            }
        } else if let GitTreeBlobOutcome::RegularUtf8(raw) =
            batch.inspect_blob(ctx.head_oid, sig_rel, 256 * 1024)
        {
            sig_blocks.extend(extract_armored_sshsig_blocks(&raw));
        }
    }
    if sig_blocks.is_empty() {
        return false;
    }

    let payload = policy_ratchet_quorum_payload(base_lock, candidate_lock);
    let now_iso = crate::serve::monotonic_iso8601_utc();
    let mut verified_signers: Vec<String> = Vec::new();
    for block in &sig_blocks {
        if let Some((signer_id, _)) =
            crate::commands::governance::sig_verify::verify_sshsig_in_namespace(
                registry,
                POLICY_RATCHET_SSHSIG_NAMESPACE,
                &payload,
                block,
                None,
                &now_iso,
            )
            && !verified_signers.iter().any(|s| s == &signer_id)
        {
            verified_signers.push(signer_id);
        }
    }
    let path_globs = vec![POLICY_LOCK_FILENAME.to_string()];
    let risk_tags = vec!["constitutional".to_string()];
    let scope = DecisionScopeTarget {
        path_globs: &path_globs,
        risk_tags: &risk_tags,
        is_high_risk: true,
        is_constitutional: true,
    };
    let lock_floor = base_lock.effective_controls.quorum_one_way_door.max(1);
    let effective = registry.evaluate_effective_policy(&scope, lock_floor, &now_iso);
    let required_quorum = effective.effective_min_quorum.max(lock_floor).max(1);
    if verified_signers.len() < required_quorum {
        return false;
    }
    let verdict = registry.evaluate_decision_signatures(
        &scope,
        lock_floor,
        &now_iso,
        &verified_signers,
        &[],
    );
    verdict.is_approved()
}

pub(super) fn verify_working_tree_constitution_matches_base_lock(
    workspace: &Path,
    base_lock: &PolicyLockfile,
) -> Result<(), String> {
    let Some(ref expected_hex) = base_lock.constitution_blake3 else {
        return Ok(());
    };
    let const_path = workspace.join("_genesis").join("constitution.yaml");
    cortex_core::policy_ratchet::verify_workspace_target_no_symlink_chain(workspace, &const_path)?;
    let raw = read_nofollow_utf8_file(&const_path, MAX_POLICY_LOCK_BYTES).map_err(|(_, msg)| {
        format!(
            "working-tree `_genesis/constitution.yaml` unreadable under base policy.lock.json: {msg}"
        )
    })?;
    let actual_hex = blake3::hash(raw.as_bytes()).to_hex().to_string();
    if !crate::ipc::constant_time_eq(actual_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(format!(
            "working-tree `_genesis/constitution.yaml` digest `{actual_hex}` does not match base `policy.lock.json` `constitution_blake3` `{expected_hex}`"
        ));
    }
    Ok(())
}

pub(super) fn verify_required_axioms_on_workspace(
    workspace: &Path,
    lock: &PolicyLockfile,
) -> Result<(), String> {
    match cortex_core::Constitution::load_from_workspace(workspace) {
        Ok((constitution, _)) => {
            let ax_errs =
                cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
            if ax_errs.is_empty() {
                Ok(())
            } else {
                Err(format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")))
            }
        }
        Err(e) => Err(format!(
            "POLICY_TAMPER_DETECTED: constitution load failed: {e}"
        )),
    }
}

/// Try reading `<policy_dir>/policy.lock.json` via `O_NOFOLLOW`, returning `Ok(None)` strictly on
/// `NotFound` so callers can fall back to `<effective_base>:policy.lock.json` or workspace lockfile.
fn read_policy_dir_lock_raw(policy_dir: &Path) -> Result<Option<String>, String> {
    let cand = policy_dir.join(POLICY_LOCK_FILENAME);
    match fs::symlink_metadata(&cand) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink or non-regular `{}` inside `--policy-dir`",
            cand.display()
        )),
        Ok(_) => read_nofollow_utf8_file(&cand, MAX_POLICY_LOCK_BYTES)
            .map(Some)
            .map_err(|(_, msg)| msg),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!(
            "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
            cand.display()
        )),
    }
}

/// Load `policy.lock.json` for unborn `HEAD`: tries `<policy_dir>/policy.lock.json` (`O_NOFOLLOW`),
/// falling back strictly on `NotFound` to `verify_policy_lock_nofollow(workspace)`.
pub(super) fn load_unborn_policy_lock(
    workspace: &Path,
    policy_dir: Option<&Path>,
) -> Result<Option<PolicyLockfile>, String> {
    if let Some(pdir) = policy_dir
        && let Some(raw) = read_policy_dir_lock_raw(pdir)?
    {
        return cortex_core::verify_policy_lock_str_canonical(&raw).map(Some);
    }
    verify_policy_lock_nofollow(workspace)
}

pub(super) struct LoadedPolicyLocks {
    pub(super) base_policy_lock: Option<PolicyLockfile>,
    pub(super) head_policy_lock: Option<PolicyLockfile>,
    pub(super) active_policy_lock: Option<PolicyLockfile>,
    pub(super) base_lock_err: Option<String>,
    pub(super) workspace_lock_err: Option<String>,
    pub(super) lock_anomaly_detected: bool,
}

/// Inspect `<policy_dir>` / `<effective_base>`, `<head_oid>`, and working-tree `policy.lock.json`,
/// recording any tamper/deletion into `tampered` (`ADR-0003`, `ADR-0011`, `H6`).
pub(super) fn load_diff_policy_locks(
    batch_reader: &mut GitBatchBlobReader,
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
    policy_dir: Option<&Path>,
    tampered: &mut BTreeSet<String>,
) -> LoadedPolicyLocks {
    let mut base_had_policy_lock = false;
    let mut base_policy_lock = None;
    let mut head_policy_lock = None;
    let mut base_lock_err = None;
    let mut base_raw_opt: Option<String> = None;
    let mut lock_anomaly_detected = false;

    if let Some(pdir) = policy_dir {
        match read_policy_dir_lock_raw(pdir) {
            Ok(Some(raw)) => {
                base_had_policy_lock = true;
                base_raw_opt = Some(raw);
            }
            Ok(None) => {}
            Err(msg) => {
                base_had_policy_lock = true;
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                base_lock_err = Some(msg);
            }
        }
    }

    if base_raw_opt.is_none() && base_lock_err.is_none() {
        match batch_reader.inspect_blob(effective_base, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES)
        {
            GitTreeBlobOutcome::RegularUtf8(raw) => {
                base_had_policy_lock = true;
                base_raw_opt = Some(raw);
            }
            GitTreeBlobOutcome::Missing => {}
            other => {
                base_had_policy_lock = true;
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                base_lock_err = Some(format!(
                    "POLICY_TAMPER_DETECTED: base `{POLICY_LOCK_FILENAME}` unreadable ({other:?})"
                ));
            }
        }
    }

    if let Some(ref base_lock_raw) = base_raw_opt {
        match cortex_core::verify_policy_lock_str_canonical(base_lock_raw) {
            Ok(verified) => base_policy_lock = Some(verified),
            Err(msg) => {
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                base_lock_err = Some(msg);
            }
        }
        match batch_reader.inspect_blob(head_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
            GitTreeBlobOutcome::RegularUtf8(head_lock_raw) if head_lock_raw == *base_lock_raw => {}
            GitTreeBlobOutcome::RegularUtf8(head_lock_raw) => {
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                if let Ok(verified_head) =
                    cortex_core::verify_policy_lock_str_canonical(&head_lock_raw)
                {
                    head_policy_lock = Some(verified_head);
                } else {
                    lock_anomaly_detected = true;
                }
            }
            _ => {
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                lock_anomaly_detected = true;
            }
        }
    } else if !base_had_policy_lock {
        match batch_reader.inspect_blob(head_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
            GitTreeBlobOutcome::Missing => {}
            GitTreeBlobOutcome::RegularUtf8(head_lock_raw) => {
                if let Ok(verified_head) =
                    cortex_core::verify_policy_lock_str_canonical(&head_lock_raw)
                {
                    head_policy_lock = Some(verified_head);
                } else {
                    lock_anomaly_detected = true;
                }
            }
            _ => {
                lock_anomaly_detected = true;
            }
        }
    }

    let mut active_policy_lock = None;
    let mut workspace_lock_err = None;
    match verify_policy_lock_nofollow(workspace) {
        Ok(Some(lock)) => {
            active_policy_lock = Some(lock);
        }
        Ok(None) => {
            if base_had_policy_lock {
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
                lock_anomaly_detected = true;
            }
        }
        Err(lock_err) => {
            tampered.insert(POLICY_LOCK_FILENAME.to_string());
            workspace_lock_err = Some(lock_err);
        }
    }

    LoadedPolicyLocks {
        base_policy_lock,
        head_policy_lock,
        active_policy_lock,
        base_lock_err,
        workspace_lock_err,
        lock_anomaly_detected,
    }
}

pub(super) struct ResolveDiffPolicyLockInput<'a> {
    pub(super) workspace: &'a Path,
    pub(super) effective_base: &'a str,
    pub(super) head_oid: &'a str,
    pub(super) head_is_tree: bool,
    pub(super) policy_approved: bool,
    pub(super) policy_dir: Option<&'a Path>,
    pub(super) egress_env_strictly_local: bool,
}

/// Collect all monotonic ratchet downgrade violations between `base_lock` and `cand_lock`,
/// including 2-step `parent_controls_floor` defense (`ADR-0011` §2).
fn collect_ratchet_downgrades(
    base_lock: &PolicyLockfile,
    cand_lock: &PolicyLockfile,
) -> Vec<String> {
    let mut downgrades = Vec::new();
    if let Err(v) = cortex_core::merge_policy_ratchet(
        &base_lock.effective_controls,
        &cand_lock.effective_controls,
    ) {
        downgrades.extend(v);
    }
    if let Some(ref base_floor) = base_lock.parent_controls_floor {
        match cand_lock.parent_controls_floor.as_ref() {
            None => downgrades.push(
                "parent_controls_floor was dropped from policy.lock.json".to_string(),
            ),
            Some(cand_floor) => {
                if let Err(v) = cortex_core::merge_policy_ratchet(base_floor, cand_floor) {
                    for e in v {
                        downgrades.push(format!("parent_controls_floor relaxed: {e}"));
                    }
                }
            }
        }
        if let Err(v) = cortex_core::merge_policy_ratchet(base_floor, &cand_lock.effective_controls)
        {
            for e in v {
                downgrades.push(format!("effective_controls violate base parent_controls_floor: {e}"));
            }
        }
    }
    if let Some(ref cand_floor) = cand_lock.parent_controls_floor
        && let Err(v) = cortex_core::merge_policy_ratchet(cand_floor, &cand_lock.effective_controls)
    {
        for e in v {
            downgrades.push(format!("effective_controls violate parent_controls_floor: {e}"));
        }
    }
    downgrades
}

pub(super) struct ResolvedPolicyLocks {
    pub(super) effective_policy_lock: Option<PolicyLockfile>,
    pub(super) base_policy_lock: Option<PolicyLockfile>,
    pub(super) active_policy_lock: Option<PolicyLockfile>,
    pub(super) policy_warnings: Vec<String>,
    pub(super) suppress_adr_enrichment: bool,
}

pub(crate) fn env_egress_is_strictly_local() -> bool {
    std::env::var("CORTEX_EGRESS_MODE")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("strictly_local"))
}

fn compute_suppress_adr_enrichment(
    locks: &LoadedPolicyLocks,
    egress_env_strictly_local: bool,
) -> bool {
    if locks.base_lock_err.is_some()
        || locks.workspace_lock_err.is_some()
        || locks.lock_anomaly_detected
        || egress_env_strictly_local
    {
        return true;
    }
    for lock in [
        locks.base_policy_lock.as_ref(),
        locks.head_policy_lock.as_ref(),
        locks.active_policy_lock.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        match cortex_core::policy_lock_egress_strictly_local(lock) {
            Ok(true) | Err(_) => return true,
            Ok(false) => {}
        }
    }
    false
}

fn verify_workspace_required_axioms_pair(
    workspace: &Path,
    effective_policy_lock: Option<&PolicyLockfile>,
    active_policy_lock: Option<&PolicyLockfile>,
) -> Result<(), (u8, &'static str, String)> {
    if let Some(lock) = effective_policy_lock
        && let Err(msg) = verify_required_axioms_on_workspace(workspace, lock)
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            msg,
        ));
    }
    if let Some(wt_lock) = active_policy_lock
        && effective_policy_lock.is_none_or(|eff| eff.lock_blake3 != wt_lock.lock_blake3)
        && let Err(msg) = verify_required_axioms_on_workspace(workspace, wt_lock)
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            msg,
        ));
    }
    Ok(())
}

pub(super) type ResolvePolicyLockResult =
    Result<ResolvedPolicyLocks, (u8, &'static str, String)>;

/// Enforce monotonic `PolicyControls` ratchet + 2-step `parent_controls_floor` defense against
/// `base_policy_lock` (`H6`, `ADR-0011`), solo-vs-team quorum rules, working-tree constitution
/// digest integrity, and locked `required_axiom_ids`.
pub(super) fn verify_and_resolve_effective_policy_lock(
    batch_reader: &mut GitBatchBlobReader,
    input: &ResolveDiffPolicyLockInput<'_>,
    locks: LoadedPolicyLocks,
    tampered_paths: &mut Vec<String>,
) -> ResolvePolicyLockResult {
    let mut ratchet_quorum_verified = false;
    let mut solo_ratchet_approved = false;
    let mut policy_warnings: Vec<String> = Vec::new();

    if let Some(ref base_lock) = locks.base_policy_lock {
        for (cand_opt, candidate_is_worktree) in [
            (locks.head_policy_lock.as_ref(), false),
            (locks.active_policy_lock.as_ref(), true),
        ] {
            let Some(cand_lock) = cand_opt else {
                continue;
            };
            let downgrades = collect_ratchet_downgrades(base_lock, cand_lock);
            if downgrades.is_empty() {
                continue;
            }
            match load_base_maintainers_registry(batch_reader, input.policy_dir, input.effective_base)
            {
                MaintainersLookup::Tampered(msg) => {
                    if !tampered_paths.iter().any(|p| p == POLICY_LOCK_FILENAME) {
                        tampered_paths.push(POLICY_LOCK_FILENAME.to_string());
                    }
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        CanonicalExitCode::PolicyTamperDetected.symbol(),
                        format!("POLICY_TAMPER_DETECTED: {msg}"),
                    ));
                }
                MaintainersLookup::Team(registry) => {
                    let ctx = RatchetQuorumCtx {
                        workspace: input.workspace,
                        head_oid: input.head_oid,
                        head_is_tree: input.head_is_tree,
                        candidate_is_worktree,
                    };
                    if verify_policy_ratchet_quorum_signature_with_registry(
                        &registry,
                        batch_reader,
                        &ctx,
                        base_lock,
                        cand_lock,
                    ) {
                        ratchet_quorum_verified = true;
                    } else {
                        if !tampered_paths.iter().any(|p| p == POLICY_LOCK_FILENAME) {
                            tampered_paths.push(POLICY_LOCK_FILENAME.to_string());
                        }
                        return Err((
                            POLICY_TAMPER_DETECTED,
                            "POLICY_RATCHET_DOWNGRADE",
                            format!(
                                "POLICY_RATCHET_DOWNGRADE: policy.lock.json relaxes effective_controls from `{}` without verified maintainer quorum signature: {}",
                                input.effective_base,
                                downgrades.join("; ")
                            ),
                        ));
                    }
                }
                MaintainersLookup::SoloMissing => {
                    if input.policy_approved {
                        solo_ratchet_approved = true;
                        let warn = format!(
                            "SOLO_REPO_RATCHET_DOWNGRADE_APPROVED: policy.lock.json relaxes controls from `{}` in solo repository (no `_genesis/maintainers.toml`) with explicit `--policy-approved`: {}",
                            input.effective_base,
                            downgrades.join("; ")
                        );
                        if !policy_warnings.contains(&warn) {
                            policy_warnings.push(warn);
                        }
                    } else {
                        if !tampered_paths.iter().any(|p| p == POLICY_LOCK_FILENAME) {
                            tampered_paths.push(POLICY_LOCK_FILENAME.to_string());
                        }
                        return Err((
                            POLICY_TAMPER_DETECTED,
                            "POLICY_RATCHET_DOWNGRADE",
                            format!(
                                "POLICY_RATCHET_DOWNGRADE: policy.lock.json relaxes controls from `{}` in solo repository without `--policy-approved` (apply `cortex:policy-approved`): {}",
                                input.effective_base,
                                downgrades.join("; ")
                            ),
                        ));
                    }
                }
            }
        }
    } else {
        // Brand-new lockfile introduced without a base lockfile: still enforce internal floor consistency.
        for cand_lock in [locks.head_policy_lock.as_ref(), locks.active_policy_lock.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(ref floor) = cand_lock.parent_controls_floor
                && let Err(v) = cortex_core::merge_policy_ratchet(floor, &cand_lock.effective_controls)
            {
                if !tampered_paths.iter().any(|p| p == POLICY_LOCK_FILENAME) {
                    tampered_paths.push(POLICY_LOCK_FILENAME.to_string());
                }
                return Err((
                    POLICY_TAMPER_DETECTED,
                    "POLICY_RATCHET_DOWNGRADE",
                    format!(
                        "POLICY_RATCHET_DOWNGRADE: policy.lock.json effective_controls violate its own parent_controls_floor: {}",
                        v.join("; ")
                    ),
                ));
            }
        }
    }

    let suppress_adr_enrichment =
        compute_suppress_adr_enrichment(&locks, input.egress_env_strictly_local);
    if !input.policy_approved
        && !ratchet_quorum_verified
        && let Some(lock_err) = locks.workspace_lock_err.or(locks.base_lock_err)
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            format!("POLICY_TAMPER_DETECTED: {lock_err}"),
        ));
    }

    let base_policy_lock = locks.base_policy_lock;
    let head_policy_lock = locks.head_policy_lock;
    let active_policy_lock = locks.active_policy_lock;

    let effective_policy_lock = if let Some(base_lock) = base_policy_lock.as_ref() {
        if ratchet_quorum_verified || solo_ratchet_approved {
            active_policy_lock
                .clone()
                .or(head_policy_lock)
                .or_else(|| Some(base_lock.clone()))
        } else if input.policy_approved && active_policy_lock.is_some() {
            active_policy_lock.clone()
        } else {
            if let Err(const_err) =
                verify_working_tree_constitution_matches_base_lock(input.workspace, base_lock)
            {
                if !tampered_paths
                    .iter()
                    .any(|p| p == "_genesis/constitution.yaml")
                {
                    tampered_paths.push("_genesis/constitution.yaml".to_string());
                }
                return Err((
                    POLICY_TAMPER_DETECTED,
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    format!("POLICY_TAMPER_DETECTED: {const_err}"),
                ));
            }
            Some(base_lock.clone())
        }
    } else {
        active_policy_lock.clone().or(head_policy_lock)
    };

    if !input.policy_approved {
        verify_workspace_required_axioms_pair(
            input.workspace,
            effective_policy_lock.as_ref(),
            active_policy_lock.as_ref(),
        )?;
    }

    Ok(ResolvedPolicyLocks {
        effective_policy_lock,
        base_policy_lock,
        active_policy_lock,
        policy_warnings,
        suppress_adr_enrichment,
    })
}
