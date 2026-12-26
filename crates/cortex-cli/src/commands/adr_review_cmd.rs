//! Human `/dev/tty`-gated `cortex adr review` lifecycle governance command
//! (`ADR-20261222-9807F7`, `ADR-0022`).
//!
//! Supports `--reaffirm`, `--contest`, `--resolve-contest`, `--deprecate`, `--co-sign`, and
//! `--import-ledger` with non-subagent ancestry enforcement, lossless `<U+XXXX>` review cards,
//! post-PIN TOCTOU re-verification, `H12` Git-leak exclusion, team `cortex-adr-lifecycle-v1`
//! M-of-N SSHSIG quorum, and solo `$CORTEX_HOME/lifecycle_pins/` keyed-MAC host pinning.

#![forbid(unsafe_code)]

use super::adr_cmd::node_scope_for_adr_governance;
use super::adr_review_card::{GovernanceDigestBinding, verify_governance_and_db_unchanged_post_pin};
use super::adr_review_commit::{
    CandidateEntryInput, ReviewCommitInput, build_candidate_lifecycle_entry,
    commit_review_transition,
};
use super::adr_review_helpers::{
    ensure_solo_ledger_pin_coherent, preflight_ledger_and_solo_pin, resolve_cli_cortex_home,
    scan_workspace_backing_adrs,
};
use super::adr_review_import::{
    read_ro_node_and_meta, run_import_ledger_mode, verify_governance_only_post_pin,
    verify_ledger_unchanged_post_pin,
};
use super::adr_review_lifecycle_card::{AdrReviewCardInput, build_adr_review_card_lines};
use super::common::{compute_workspace_namespace_readonly, resolve_workspace_or_cwd};
use super::governance::ensure_registry_has_active_maintainers;
use super::governance::lifecycle_sig::{
    preflight_team_lifecycle_signing, sign_and_audit_lifecycle_entry,
};
use crate::adr::read_regular_file_nofollow;
use crate::cli::AdrRevocationKindArg;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::HumanTty;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleLedger, AdrLifecycleStatus,
    AdrRevocationKind, MAX_ADR_LIFECYCLE_REASON_BYTES, generate_adr_lifecycle_ledger_id,
    load_adr_lifecycle_ledger_nofollow_with_raw,
};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    Constitution, EpistemicStatus, MaintainersRegistry, NodeType, PolicyLockfile, Sensitivity,
    StageStatus, effective_quorum_floor, is_valid_adr_uid, verify_policy_lock_nofollow,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReviewMode {
    Reaffirm,
    Contest,
    ResolveContest,
    Deprecate,
    CoSign,
    ImportLedger,
}

impl ReviewMode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Reaffirm => "reaffirm",
            Self::Contest => "contest",
            Self::ResolveContest => "resolve_contest",
            Self::Deprecate => "deprecate",
            Self::CoSign => "co_sign",
            Self::ImportLedger => "import_ledger",
        }
    }

    pub(super) fn audit_action(self) -> &'static str {
        match self {
            Self::Reaffirm => "ADR_REVIEW_REAFFIRM",
            Self::Contest => "ADR_REVIEW_CONTEST",
            Self::ResolveContest => "ADR_REVIEW_RESOLVE_CONTEST",
            Self::Deprecate => "ADR_REVIEW_DEPRECATE",
            Self::CoSign => "ADR_REVIEW_CO_SIGN",
            Self::ImportLedger => "ADR_REVIEW_IMPORT_LEDGER",
        }
    }
}

pub struct AdrReviewParams {
    pub uid: Option<String>,
    pub reaffirm: bool,
    pub contest: bool,
    pub resolve_contest: bool,
    pub deprecate: bool,
    pub co_sign: bool,
    pub import_ledger: bool,
    pub reason: Option<String>,
    pub kind: Option<AdrRevocationKindArg>,
    pub superseded_by: Option<String>,
    pub signer: Option<String>,
    pub sign_key: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub explicit_db: Option<PathBuf>,
    pub emit_json: bool,
    pub cortex_home_override: Option<PathBuf>,
}

pub fn cmd_adr_review(params: AdrReviewParams) -> ExitCode {
    let db_for_tty = params.explicit_db.clone();
    cmd_adr_review_inner(params, move |target_summary, review_lines| {
        let tty = HumanTty::acquire_for_db("cortex adr review", db_for_tty.as_deref())?;
        tty.confirm_with_context("cortex adr review", target_summary, review_lines)
    })
}

pub(crate) fn cmd_adr_review_inner<F>(params: AdrReviewParams, confirm_tty: F) -> ExitCode
where
    F: FnOnce(&str, &[String]) -> Result<String, String>,
{
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr review")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    match run_adr_review_verified(params, confirm_tty) {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

pub(super) fn usage_err(msg: impl Into<String>) -> (CanonicalExitCode, String) {
    (CanonicalExitCode::ShallowRepoOrUsage, msg.into())
}

pub(super) fn tamper_err(msg: impl Into<String>) -> (CanonicalExitCode, String) {
    (CanonicalExitCode::PolicyTamperDetected, msg.into())
}

fn resolve_and_validate_mode(params: &AdrReviewParams) -> Result<ReviewMode, (CanonicalExitCode, String)> {
    let mut modes = Vec::new();
    if params.reaffirm {
        modes.push(ReviewMode::Reaffirm);
    }
    if params.contest {
        modes.push(ReviewMode::Contest);
    }
    if params.resolve_contest {
        modes.push(ReviewMode::ResolveContest);
    }
    if params.deprecate {
        modes.push(ReviewMode::Deprecate);
    }
    if params.co_sign {
        modes.push(ReviewMode::CoSign);
    }
    if params.import_ledger {
        modes.push(ReviewMode::ImportLedger);
    }
    if modes.len() != 1 {
        return Err(usage_err(
            "cortex adr review: specify exactly one mode (`--reaffirm`, `--contest`, `--resolve-contest`, `--deprecate`, `--co-sign`, or `--import-ledger`)",
        ));
    }
    let mode = modes[0];
    if let Some(ref r) = params.reason {
        let trimmed = r.trim();
        if trimmed.is_empty() || r.chars().any(char::is_control) || trimmed.len() > MAX_ADR_LIFECYCLE_REASON_BYTES {
            return Err(usage_err(format!(
                "cortex adr review: `--reason` must be non-empty, <= {MAX_ADR_LIFECYCLE_REASON_BYTES} bytes, with no control characters"
            )));
        }
    }
    if mode == ReviewMode::ImportLedger {
        if params.uid.is_some()
            || params.reason.is_some()
            || params.kind.is_some()
            || params.superseded_by.is_some()
            || params.signer.is_some()
            || params.sign_key.is_some()
        {
            return Err(usage_err(
                "cortex adr review --import-ledger does not accept `<UID>`, `--reason`, `--kind`, `--superseded-by`, `--signer`, or `--sign-key`",
            ));
        }
        return Ok(mode);
    }

    let uid = params
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| usage_err("cortex adr review: `<UID>` is required for this mode"))?;
    if uid.chars().any(char::is_control) || !is_valid_adr_uid(uid) {
        return Err(usage_err(
            "cortex adr review: `<UID>` must match ^[A-Z][A-Z0-9_-]{1,63}$",
        ));
    }
    if mode == ReviewMode::Contest && params.reason.is_none() {
        return Err(usage_err(
            "cortex adr review --contest requires `--reason <TEXT>`",
        ));
    }
    if matches!(mode, ReviewMode::Reaffirm | ReviewMode::CoSign) && params.reason.is_some() {
        return Err(usage_err(format!(
            "cortex adr review --{} does not accept `--reason`",
            mode.as_str().replace('_', "-")
        )));
    }
    if mode != ReviewMode::Deprecate && (params.kind.is_some() || params.superseded_by.is_some()) {
        return Err(usage_err(
            "cortex adr review: `--kind` and `--superseded-by` are only valid with `--deprecate`",
        ));
    }
    if let Some(ref sup) = params.superseded_by {
        let s = sup.trim();
        if s.chars().any(char::is_control) || !is_valid_adr_uid(s) {
            return Err(usage_err(
                "cortex adr review: `--superseded-by` must match ^[A-Z][A-Z0-9_-]{1,63}$",
            ));
        }
        if s.eq_ignore_ascii_case(uid) {
            return Err(usage_err(format!(
                "SUPERSEDES_SELF_FORBIDDEN: `{uid}` cannot supersede itself"
            )));
        }
    }
    Ok(mode)
}

struct PreparedTeamSignPlan<'a> {
    signer_id: &'a str,
    key_path: &'a Path,
    owned_scope: super::governance::sig_verify::OwnedDecisionScopeTarget,
    projected_awaiting_co_signers: bool,
    projected_required_quorum: usize,
}

#[allow(clippy::too_many_arguments)]
fn prepare_pre_pin_team_signing<'a>(
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    ledger_id: &str,
    uid: &str,
    next_entry: &cortex_core::adr_lifecycle::AdrLifecycleEntry,
    backing_opt: Option<&super::adr_review_helpers::BackingAdrRecord>,
    ro_node_opt: Option<&cortex_core::NodeRecord>,
    git_vetoers: &BTreeSet<String>,
    eligible_for_git_ledger: bool,
    signer_opt: Option<&'a str>,
    sign_key_opt: Option<&'a Path>,
    now_iso: &str,
) -> Result<PreparedTeamSignPlan<'a>, (CanonicalExitCode, String)> {
    let signer_id = signer_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            tamper_err(
                "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; provide `--signer <ID> --sign-key <KEY>`",
            )
        })?;
    let key_path = sign_key_opt.ok_or_else(|| {
        tamper_err(
            "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; provide `--sign-key <KEY_PATH>`",
        )
    })?;
    let owned_scope = if let Some(b) = backing_opt {
        super::governance::sig_verify::OwnedDecisionScopeTarget {
            path_globs: b.path_globs.clone(),
            risk_tags: b.risk_tags.clone(),
            is_high_risk: b.is_high_risk,
            is_constitutional: b.is_constitutional,
        }
    } else if let Some(n) = ro_node_opt {
        node_scope_for_adr_governance(n)
    } else {
        super::governance::sig_verify::OwnedDecisionScopeTarget::default()
    };
    let pre = preflight_team_lifecycle_signing(
        reg,
        policy_lock_opt,
        ledger_id,
        uid,
        next_entry,
        &owned_scope.as_target(),
        git_vetoers,
        eligible_for_git_ledger,
        signer_id,
        key_path,
        now_iso,
    )
    .map_err(|msg| {
        if msg.contains("already signed") {
            usage_err(msg)
        } else {
            tamper_err(msg)
        }
    })?;
    Ok(PreparedTeamSignPlan {
        signer_id,
        key_path,
        owned_scope,
        projected_awaiting_co_signers: pre.projected_awaiting_co_signers,
        projected_required_quorum: pre.projected_required_quorum,
    })
}

struct FinalizedTeamSigning {
    awaiting_co_signers: bool,
    verified_team_signers: Vec<(String, Option<String>)>,
    required_quorum: usize,
}

#[allow(clippy::too_many_arguments)]
fn finalize_post_pin_team_signing(
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    ledger_id: &str,
    uid: &str,
    next_entry: &mut cortex_core::adr_lifecycle::AdrLifecycleEntry,
    bound_digest: &str,
    target_scope: &cortex_core::DecisionScopeTarget<'_>,
    git_vetoers: &BTreeSet<String>,
    eligible_for_git_ledger: bool,
    signer_id: &str,
    key_path: &Path,
    now_iso: &str,
) -> Result<FinalizedTeamSigning, (CanonicalExitCode, String)> {
    let sign_out = sign_and_audit_lifecycle_entry(
        reg,
        policy_lock_opt,
        ledger_id,
        uid,
        next_entry,
        bound_digest,
        target_scope,
        git_vetoers,
        signer_id,
        key_path,
        now_iso,
    )
    .map_err(|msg| {
        if msg.contains("already signed") {
            usage_err(msg)
        } else {
            tamper_err(msg)
        }
    })?;
    next_entry.signatures.push(sign_out.signature);
    let required_quorum = sign_out.audit.effective_policy.effective_min_quorum;
    let verified_team_signers = sign_out
        .audit
        .verified_approvers
        .iter()
        .map(|approver| {
            let sig = next_entry
                .signatures
                .iter()
                .find(|s| s.signer == *approver)
                .map(|s| s.sig.clone());
            (approver.clone(), sig)
        })
        .collect();
    let awaiting_co_signers = !sign_out.audit.verdict.is_approved();
    if awaiting_co_signers
        && !(eligible_for_git_ledger && !sign_out.audit.verified_approvers.is_empty())
    {
        return Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: lifecycle review for `{uid}` did not meet required quorum ({}/{}): {}",
            sign_out.audit.verified_approvers.len(),
            required_quorum,
            sign_out.audit.verdict.reason().unwrap_or("denied")
        )));
    }
    Ok(FinalizedTeamSigning {
        awaiting_co_signers,
        verified_team_signers,
        required_quorum,
    })
}

fn run_adr_review_verified<F>(
    params: AdrReviewParams,
    confirm_tty: F,
) -> Result<(), (CanonicalExitCode, String)>
where
    F: FnOnce(&str, &[String]) -> Result<String, String>,
{
    let mode = resolve_and_validate_mode(&params)?;
    let ws = resolve_workspace_or_cwd(params.workspace).map_err(usage_err)?;
    let policy_lock_opt = verify_policy_lock_nofollow(&ws).map_err(tamper_err)?;
    let (reg_opt, maint_blake3) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws).map_err(|e| {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
            ))
        })? {
            Some((r, d)) => (Some(r), Some(d)),
            None => (None, None),
        };
    let now_iso = monotonic_iso8601_utc();
    ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso).map_err(tamper_err)?;
    let gov_binding = GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);
    let cortex_home = params
        .cortex_home_override
        .or_else(resolve_cli_cortex_home);

    if mode == ReviewMode::ImportLedger {
        return run_import_ledger_mode(
            &ws,
            params.explicit_db,
            cortex_home.as_deref(),
            reg_opt.as_ref(),
            policy_lock_opt.as_ref(),
            &gov_binding,
            &now_iso,
            params.emit_json,
            confirm_tty,
        );
    }

    let uid = params.uid.as_deref().unwrap().trim().to_string();
    if mode == ReviewMode::CoSign && reg_opt.is_none() {
        return Err(usage_err(
            "cortex adr review --co-sign requires `_genesis/maintainers.toml` (team mode)",
        ));
    }

    if let Ok((constitution, true)) = Constitution::load_from_workspace(&ws)
        && constitution
            .axioms
            .iter()
            .any(|a| a.id.trim().eq_ignore_ascii_case(&uid))
    {
        return Err(tamper_err(format!(
            "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot review/deprecate CONSTITUTIONAL axiom `{uid}`"
        )));
    }

    let adrs = scan_workspace_backing_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    )?;
    let backing_opt = adrs.get(&uid).cloned();
    if let Some(ref b) = backing_opt {
        if b.uid != uid {
            return Err(usage_err(format!(
                "ADR_UID_COLLISION: requested `{uid}` differs in casing from backing ADR `{}`",
                b.uid
            )));
        }
        if b.is_constitutional {
            return Err(tamper_err(format!(
                "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: backing ADR `{uid}` is CONSTITUTIONAL/Axiom"
            )));
        }
        if b.stamp_tampered {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: backing ADR `{}` has a tampered stamp/digest",
                b.rel_str
            )));
        }
    }

    let existing_ledger_loaded = load_adr_lifecycle_ledger_nofollow_with_raw(&ws)
        .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?;
    let pre_ledger_digest = existing_ledger_loaded.as_ref().map(|(_, _, d)| *d);
    if reg_opt.is_none() {
        ensure_solo_ledger_pin_coherent(
            &ws,
            cortex_home.as_deref(),
            existing_ledger_loaded.as_ref().map(|(_, r, _)| r.as_slice()),
            existing_ledger_loaded.as_ref().map(|(l, _, _)| l),
        )?;
    }

    let stateless_cosign = mode == ReviewMode::CoSign && params.explicit_db.is_none();
    let ro_ns = compute_workspace_namespace_readonly(&ws);
    let ro_node_and_meta = if stateless_cosign {
        None
    } else {
        read_ro_node_and_meta(params.explicit_db.as_deref(), &ro_ns, &uid)?
    };
    let ro_node_opt = ro_node_and_meta.as_ref().map(|(n, _)| n);
    let ro_meta_opt = ro_node_and_meta.as_ref().and_then(|(_, m)| m.as_ref());

    if let Some(node) = ro_node_opt {
        if node.epistemic_status == EpistemicStatus::Constitutional || node.node_type == NodeType::Axiom {
            return Err(tamper_err(format!(
                "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot review/deprecate CONSTITUTIONAL node `{uid}`"
            )));
        }
        if node.epistemic_status != EpistemicStatus::HumanVerified {
            let allowed_h8_vetoed_deprecate = mode == ReviewMode::Deprecate
                && node.epistemic_status == EpistemicStatus::Provisional
                && node.stage_status == StageStatus::Deprecated
                && backing_opt.as_ref().is_some_and(|b| {
                    b.epistemic_status == Some(EpistemicStatus::HumanVerified) && b.is_policy_vetoed
                });
            if !allowed_h8_vetoed_deprecate {
                return Err(usage_err(format!(
                    "cortex adr review: target `{uid}` must be HUMAN_VERIFIED (got {})",
                    node.epistemic_status.as_str()
                )));
            }
        }
        if node.stage_status == StageStatus::Archived {
            return Err(usage_err(format!(
                "cortex adr review: target `{uid}` is ARCHIVED and cannot be reviewed"
            )));
        }
    } else if backing_opt.is_none() {
        return Err(usage_err(format!(
            "cortex adr review: target `{uid}` not found in SQLite or workspace ADRs"
        )));
    }

    let effective_sensitivity = match (backing_opt.as_ref(), ro_node_opt) {
        (Some(b), Some(n)) => {
            if b.sensitivity == Sensitivity::LocalOnly || n.sensitivity == Sensitivity::LocalOnly {
                Sensitivity::LocalOnly
            } else {
                b.sensitivity
            }
        }
        (Some(b), None) => b.sensitivity,
        (None, Some(n)) => n.sensitivity,
        (None, None) => Sensitivity::LocalOnly,
    };

    let eligible_for_git_ledger = if let Some(ref b) = backing_opt {
        if b.is_git_ledger_shareable() && effective_sensitivity != Sensitivity::LocalOnly {
            if b.target_bound_digest.is_none() {
                return Err(usage_err(format!(
                    "cortex adr review: backing ADR `{}` is unstamped (`PROVISIONAL`); seal it via `cortex adr stamp --staged` first",
                    b.rel_str
                )));
            }
            if b.epistemic_status != Some(EpistemicStatus::HumanVerified) && ro_node_opt.is_none() {
                return Err(usage_err(format!(
                    "cortex adr review: backing ADR `{}` is not HUMAN_VERIFIED",
                    b.rel_str
                )));
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    if mode == ReviewMode::CoSign && !eligible_for_git_ledger {
        return Err(usage_err(format!(
            "cortex adr review --co-sign requires a shareable/public stamped Git ADR (`{uid}` is not eligible for `_cortex/adr_lifecycle.json`)"
        )));
    }

    // Strict `H12` check on `--superseded-by` whenever writing into Git-tracked `_cortex/adr_lifecycle.json`.
    let clean_superseded_by = params
        .superseded_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if eligible_for_git_ledger
        && let Some(ref sup_uid) = clean_superseded_by
    {
        let Some(sup_b) = adrs.get(sup_uid) else {
            return Err(usage_err(format!(
                "H12_LOCAL_ONLY_LEDGER_FORBIDDEN: `--superseded-by {sup_uid}` has no Git-tracked Markdown ADR; refusing to write non-Git/SQLite-only UID into `_cortex/adr_lifecycle.json`"
            )));
        };
        if !sup_b.is_git_ledger_shareable() {
            return Err(usage_err(format!(
                "H12_LOCAL_ONLY_LEDGER_FORBIDDEN: `--superseded-by {sup_uid}` is `local_only` or CONSTITUTIONAL and cannot be referenced in Git-tracked `_cortex/adr_lifecycle.json`"
            )));
        }
        if let Some((sup_node, _)) =
            read_ro_node_and_meta(params.explicit_db.as_deref(), &ro_ns, sup_uid)?
            && sup_node.sensitivity == Sensitivity::LocalOnly
        {
            return Err(usage_err(format!(
                "H12_LOCAL_ONLY_LEDGER_FORBIDDEN: `--superseded-by {sup_uid}` is `local_only` in SQLite and cannot be referenced in Git-tracked `_cortex/adr_lifecycle.json`"
            )));
        }
    }

    let existing_entry_opt = existing_ledger_loaded
        .as_ref()
        .and_then(|(l, _, _)| l.entries.get(&uid))
        .cloned();
    let ledger_is_deprecated = existing_entry_opt
        .as_ref()
        .is_some_and(|e| e.status == AdrLifecycleStatus::Deprecated);
    let db_is_deprecated = ro_node_opt.is_some_and(|n| n.stage_status == StageStatus::Deprecated);
    let current_contest_status = existing_entry_opt
        .as_ref()
        .map(|e| e.contest_status)
        .or_else(|| {
            ro_meta_opt.map(|m| match m.contest_status.as_str() {
                "contested" => AdrContestStatus::Contested,
                "resolved" => AdrContestStatus::Resolved,
                _ => AdrContestStatus::None,
            })
        })
        .unwrap_or(AdrContestStatus::None);
    let current_contest_reason = existing_entry_opt
        .as_ref()
        .and_then(|e| e.contest_reason.clone())
        .or_else(|| ro_meta_opt.and_then(|m| m.contest_reason.clone()));
    let current_last_reviewed = existing_entry_opt
        .as_ref()
        .and_then(|e| e.last_reviewed_at.clone())
        .or_else(|| ro_meta_opt.and_then(|m| m.last_reviewed_at.clone()));

    let clean_reason = params
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let requested_kind = params.kind.map(AdrRevocationKind::from);

    let ledger = match existing_ledger_loaded {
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

    let bound_digest = backing_opt
        .as_ref()
        .and_then(|b| b.target_bound_digest.clone())
        .unwrap_or_else(|| {
            blake3::hash(format!("sqlite-only-adr-review:{ro_ns}:{uid}").as_bytes())
                .to_hex()
                .to_string()
        });

    let mut next_entry = build_candidate_lifecycle_entry(&CandidateEntryInput {
        mode,
        uid: &uid,
        bound_digest: &bound_digest,
        existing_entry_opt: existing_entry_opt.as_ref(),
        ledger_is_deprecated,
        db_is_deprecated,
        eligible_for_git_ledger,
        current_contest_status,
        current_contest_reason: current_contest_reason.as_deref(),
        current_last_reviewed: current_last_reviewed.as_deref(),
        clean_reason: clean_reason.as_deref(),
        clean_superseded_by: clean_superseded_by.as_deref(),
        requested_kind,
        now_iso: &now_iso,
    })?;

    // Pre-PIN team preflight (zero `ssh-keygen -Y sign` before review card & `/dev/tty` PIN)
    // or solo policy.lock quorum floor check.
    let mut awaiting_co_signers = false;
    let mut verified_team_signers: Vec<(String, Option<String>)> = Vec::new();
    let mut required_quorum = 1usize;
    let empty_vetoers = BTreeSet::new();
    let git_vetoers = backing_opt
        .as_ref()
        .map(|b| &b.git_vetoers)
        .unwrap_or(&empty_vetoers);

    let team_sign_plan = if let Some(reg) = reg_opt.as_ref() {
        let plan = prepare_pre_pin_team_signing(
            reg,
            policy_lock_opt.as_ref(),
            &ledger.ledger_id,
            &uid,
            &next_entry,
            backing_opt.as_ref(),
            ro_node_opt,
            git_vetoers,
            eligible_for_git_ledger,
            params.signer.as_deref(),
            params.sign_key.as_deref(),
            &now_iso,
        )?;
        awaiting_co_signers = plan.projected_awaiting_co_signers;
        required_quorum = plan.projected_required_quorum;
        Some(plan)
    } else {
        let is_hr = backing_opt
            .as_ref()
            .map(|b| b.is_high_risk)
            .or_else(|| ro_node_opt.map(|n| node_scope_for_adr_governance(n).is_high_risk))
            .unwrap_or(true);
        let lock_floor = policy_lock_opt
            .as_ref()
            .map(|l| effective_quorum_floor(&l.effective_controls, is_hr))
            .unwrap_or(1);
        if lock_floor > 1 {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 but `_genesis/maintainers.toml` is absent"
            )));
        }
        None
    };

    if eligible_for_git_ledger {
        preflight_ledger_and_solo_pin(&ws, reg_opt.is_some(), cortex_home.as_deref())?;
    }

    let projected_awaiting_co_signers = awaiting_co_signers;
    let will_sync_db = !projected_awaiting_co_signers && !stateless_cosign;
    let card_title = backing_opt
        .as_ref()
        .map(|b| b.title.as_str())
        .or_else(|| ro_node_opt.map(|n| n.title.as_str()));
    let (target_summary, review_card) = build_adr_review_card_lines(&AdrReviewCardInput {
        namespace: &ro_ns,
        mode_label: mode.as_str(),
        uid: &uid,
        title: card_title,
        file_rel: backing_opt.as_ref().map(|b| b.rel_str.as_str()),
        effective_sensitivity: effective_sensitivity.as_str(),
        eligible_for_git_ledger,
        revocation_kind: next_entry.revocation_kind.map(|k| k.as_str()),
        superseded_by: next_entry.superseded_by.as_deref(),
        reason: next_entry
            .contest_reason
            .as_deref()
            .or(next_entry.reason.as_deref()),
        signer: params.signer.as_deref(),
        is_team_mode: reg_opt.is_some(),
        will_sync_db,
        projected_required_quorum: projected_awaiting_co_signers.then_some(required_quorum),
    });
    let verified_channel = confirm_tty(&target_summary, &review_card).map_err(tamper_err)?;

    // Post-PIN TOCTOU re-verification strictly BEFORE invoking `ssh-keygen -Y sign`.
    if stateless_cosign || projected_awaiting_co_signers {
        verify_governance_only_post_pin(&ws, &gov_binding)?;
    } else {
        verify_governance_and_db_unchanged_post_pin(&ws, params.explicit_db.as_deref(), &gov_binding)
            .map_err(tamper_err)?;
    }
    if let Some(ref b) = backing_opt {
        let cur_raw = read_regular_file_nofollow(&ws, &b.rel_path).map_err(|e| {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{}` unreadable post-PIN: {e})",
                b.rel_str
            ))
        })?;
        let cur_b3 = blake3::hash(cur_raw.as_bytes()).to_hex().to_string();
        if !constant_time_eq(b.raw_blake3.as_bytes(), cur_b3.as_bytes()) {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{}` modified while awaiting PIN confirmation)",
                b.rel_str
            )));
        }
    }
    verify_ledger_unchanged_post_pin(&ws, pre_ledger_digest)?;

    // Post-PIN team signing (`ssh-keygen -Y sign`) and final quorum audit.
    if let (Some(reg), Some(plan)) = (reg_opt.as_ref(), team_sign_plan.as_ref()) {
        let finalized = finalize_post_pin_team_signing(
            reg,
            policy_lock_opt.as_ref(),
            &ledger.ledger_id,
            &uid,
            &mut next_entry,
            &bound_digest,
            &plan.owned_scope.as_target(),
            git_vetoers,
            eligible_for_git_ledger,
            plan.signer_id,
            plan.key_path,
            &now_iso,
        )?;
        awaiting_co_signers = finalized.awaiting_co_signers;
        verified_team_signers = finalized.verified_team_signers;
        required_quorum = finalized.required_quorum;
        if !awaiting_co_signers && !stateless_cosign && projected_awaiting_co_signers {
            verify_governance_and_db_unchanged_post_pin(
                &ws,
                params.explicit_db.as_deref(),
                &gov_binding,
            )
            .map_err(tamper_err)?;
        }
    }

    commit_review_transition(ReviewCommitInput {
        ws: &ws,
        ro_ns,
        mode,
        uid: &uid,
        signer: params.signer.as_deref(),
        explicit_db: params.explicit_db,
        cortex_home: cortex_home.as_deref(),
        is_team_mode: reg_opt.is_some(),
        eligible_for_git_ledger,
        awaiting_co_signers,
        stateless_cosign,
        emit_json: params.emit_json,
        verified_channel: &verified_channel,
        verified_team_signers: &verified_team_signers,
        required_quorum,
        backing_opt: backing_opt.as_ref(),
        next_entry,
        ledger,
        now_iso: &now_iso,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::adr_lifecycle::solo_pin::{SoloPinOutcome, verify_solo_lifecycle_pin};
    use cortex_core::adr_lifecycle::{
        ADR_LIFECYCLE_LEDGER_REL_PATH, load_adr_lifecycle_ledger_nofollow_with_raw,
    };
    use cortex_core::db::adr_epistemic_ops::get_adr_epistemic_meta;
    use cortex_core::db::nodes::get_node_by_namespace_and_uid;
    use cortex_core::{
        ApprovalAttestation, CortexEngine, NewNode, Reversibility, adr_frontmatter_signing_digest,
        parse_markdown_adr, sign_adr_ssh_keygen,
    };
    use std::cell::RefCell;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cx-adr-rev-cmd-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn init_git(ws: &Path) {
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@cortex.local"][..],
            &["config", "user.name", "Cortex Test"][..],
            &["config", "commit.gpgsign", "false"][..],
        ] {
            assert!(Command::new("git").arg("-C").arg(ws).args(args).status().unwrap().success());
        }
    }

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .unwrap()
                .success()
        );
        let pubk = fs::read_to_string(kp.with_extension("pub")).unwrap().trim().to_string();
        (kp, pubk)
    }

    fn solo_stamped_adr(uid: &str, title: &str, sensitivity: &str, body: &str) -> String {
        let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
        let draft = format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: {sensitivity}\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
            body.trim()
        );
        let parsed = parse_markdown_adr(&draft).unwrap();
        let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
        format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: {sensitivity}\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\n---\n\n{}\n",
            body.trim()
        )
    }

    fn team_signed_adr(
        uid: &str,
        title: &str,
        body: &str,
        signers: &[(&str, &Path)],
    ) -> String {
        let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
        let draft = format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
            body.trim()
        );
        let parsed = parse_markdown_adr(&draft).unwrap();
        let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
        let mut sigs_yaml = String::new();
        for (id, kp) in signers {
            let sig = sign_adr_ssh_keygen(kp, uid, &bound).unwrap();
            let ind = sig.lines().map(|l| format!("      {l}")).collect::<Vec<_>>().join("\n");
            sigs_yaml.push_str(&format!(
                "  - signer: {id}\n    decision: approve\n    sig: |-\n{ind}\n"
            ));
        }
        format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n{sigs_yaml}---\n\n{}\n",
            body.trim()
        )
    }

    fn seed_node(
        db_path: &Path,
        ws: &Path,
        uid: &str,
        title: &str,
        sens: Sensitivity,
        epistemic: EpistemicStatus,
    ) {
        let engine = CortexEngine::open(db_path, None, None, None, 2).unwrap();
        let ns = crate::commands::common::resolve_workspace_namespace(ws, None);
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-human".into(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: uid.into(),
                    namespace: ns,
                    node_type: if epistemic == EpistemicStatus::Constitutional {
                        NodeType::Axiom
                    } else {
                        NodeType::Decision
                    },
                    title: title.into(),
                    body: format!("Decision body for {uid}."),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: epistemic,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(sens),
                    model_id: None,
                    valid_from: "2025-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2025-01-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
    }

    fn base_params(ws: &Path, db: Option<PathBuf>, ch: &Path) -> AdrReviewParams {
        AdrReviewParams {
            uid: None,
            reaffirm: false,
            contest: false,
            resolve_contest: false,
            deprecate: false,
            co_sign: false,
            import_ledger: false,
            reason: None,
            kind: None,
            superseded_by: None,
            signer: None,
            sign_key: None,
            workspace: Some(ws.to_path_buf()),
            explicit_db: db,
            emit_json: true,
            cortex_home_override: Some(ch.to_path_buf()),
        }
    }

    fn run_review_for_test<F>(params: AdrReviewParams, confirm_tty: F) -> ExitCode
    where
        F: FnOnce(&str, &[String]) -> Result<String, String>,
    {
        match run_adr_review_verified(params, confirm_tty) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err((code, msg)) => {
                eprintln!("{msg}");
                ExitCode::from(code)
            }
        }
    }

    #[test]
    fn solo_full_lifecycle_review_card_escaping_h12_guards_and_toctou_abort() {
        let tmp = TmpDir::new("solo-full");
        let ws = tmp.path().join("repo");
        let ch = tmp.path().join("cortex-home");
        let db = tmp.path().join("cortex.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(&ch).unwrap();
        init_git(&ws);

        fs::write(
            ws.join("docs/adr/ADR-7001-base.md"),
            solo_stamped_adr("ADR-7001", "Base Protocol", "shareable", "## Decision\nUse v1."),
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-7002-new.md"),
            solo_stamped_adr("ADR-7002", "Next Protocol", "shareable", "## Decision\nUse v2."),
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-7003-secret.md"),
            solo_stamped_adr("ADR-7003", "Secret Internal", "local_only", "## Decision\nLocal secret."),
        )
        .unwrap();

        seed_node(&db, &ws, "ADR-7001", "Base Protocol", Sensitivity::Shareable, EpistemicStatus::HumanVerified);
        seed_node(&db, &ws, "ADR-7002", "Next Protocol", Sensitivity::Shareable, EpistemicStatus::HumanVerified);
        seed_node(&db, &ws, "ADR-7003", "Secret Internal", Sensitivity::LocalOnly, EpistemicStatus::HumanVerified);
        seed_node(&db, &ws, "AX-001", "Constitutional Axiom", Sensitivity::Public, EpistemicStatus::Constitutional);

        // 1. Strict flag validation & CONSTITUTIONAL rejection.
        let mut bad_contest = base_params(&ws, Some(db.clone()), &ch);
        bad_contest.uid = Some("ADR-7001".into());
        bad_contest.contest = true;
        assert_eq!(
            run_review_for_test(bad_contest, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        let mut bad_const = base_params(&ws, Some(db.clone()), &ch);
        bad_const.uid = Some("AX-001".into());
        bad_const.deprecate = true;
        assert_eq!(
            run_review_for_test(bad_const, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 2. H12 zero-Git-leak: local_only target updates SQLite only (zero ledger file created!).
        let mut secret_reaffirm = base_params(&ws, Some(db.clone()), &ch);
        secret_reaffirm.uid = Some("ADR-7003".into());
        secret_reaffirm.reaffirm = true;
        assert_eq!(
            run_review_for_test(secret_reaffirm, |_, lines| {
                assert!(lines.iter().any(|l| l.contains("SQLite-only")));
                Ok("tty_pin_verified".into())
            }),
            ExitCode::from(EXIT_OK)
        );
        assert!(
            !ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH).exists(),
            "H12: local_only target must NEVER create or write _cortex/adr_lifecycle.json"
        );

        // 3. H12 zero-Git-leak: shareable target CANNOT reference local_only `--superseded-by`!
        let mut h12_sup = base_params(&ws, Some(db.clone()), &ch);
        h12_sup.uid = Some("ADR-7001".into());
        h12_sup.deprecate = true;
        h12_sup.superseded_by = Some("ADR-7003".into());
        assert_eq!(
            run_review_for_test(h12_sup, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert!(!ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH).exists());

        // 4. Reaffirm -> Contest (with control-char `<U+XXXX>` review card check!) -> Resolve -> Deprecate.
        let mut p1 = base_params(&ws, Some(db.clone()), &ch);
        p1.uid = Some("ADR-7001".into());
        p1.reaffirm = true;
        assert_eq!(
            run_review_for_test(p1, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );

        // Verify solo host-local 0600 keyed-MAC pin matches written ledger.
        let (l1, raw1, _) = load_adr_lifecycle_ledger_nofollow_with_raw(&ws).unwrap().unwrap();
        assert_eq!(l1.revision, 1);
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&ch), &ws, Some(&raw1), Some(&l1)),
            SoloPinOutcome::Verified { revision: 1, .. }
        ));

        // Contest with invisible Bidi char U+202E -> card MUST render `<U+202E>` + WARNING!
        let captured_lines: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let mut p2 = base_params(&ws, Some(db.clone()), &ch);
        p2.uid = Some("ADR-7001".into());
        p2.contest = true;
        p2.reason = Some("Perf drift\u{202E}hidden".into());
        assert_eq!(
            run_review_for_test(p2, |_, lines| {
                *captured_lines.borrow_mut() = lines.to_vec();
                Ok("tty_pin_verified".into())
            }),
            ExitCode::from(EXIT_OK)
        );
        let joined_card = captured_lines.borrow().join("\n");
        assert!(joined_card.contains("<U+202E>"), "review card must escape Bidi: {joined_card}");
        assert!(joined_card.contains("WARNING:"), "review card must warn on hidden chars: {joined_card}");

        // Post-PIN TOCTOU abort: mutate ledger while waiting for PIN -> EXIT 78, zero DB change!
        let mut p_toctou = base_params(&ws, Some(db.clone()), &ch);
        p_toctou.uid = Some("ADR-7001".into());
        p_toctou.resolve_contest = true;
        let ws_mut = ws.clone();
        assert_eq!(
            run_review_for_test(p_toctou, move |_, _| {
                fs::write(ws_mut.join(ADR_LIFECYCLE_LEDGER_REL_PATH), "{}").unwrap();
                Ok("tty_pin_verified".into())
            }),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
        // Restore valid rev-2 ledger before continuing.
        let prev_ledger_bytes = {
            let (mut l, _, _) = (l1.clone(), raw1.clone(), [0u8; 32]);
            l.revision = 2;
            l.entries.get_mut("ADR-7001").unwrap().revision = 2;
            l.entries.get_mut("ADR-7001").unwrap().contest_status = AdrContestStatus::Contested;
            l.entries.get_mut("ADR-7001").unwrap().contest_reason =
                Some("Perf drift\u{202E}hidden".into());
            cortex_core::adr_lifecycle::write_adr_lifecycle_ledger_atomic_nofollow(&ws, &l).unwrap().0
        };
        cortex_core::adr_lifecycle::solo_pin::write_solo_lifecycle_pin(&ch, &ws, &prev_ledger_bytes, 2).unwrap();

        // Resolve contest -> Deprecate with `--superseded-by ADR-7002`.
        let mut p3 = base_params(&ws, Some(db.clone()), &ch);
        p3.uid = Some("ADR-7001".into());
        p3.resolve_contest = true;
        p3.reason = Some("Verified benchmark".into());
        assert_eq!(
            run_review_for_test(p3, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );

        let mut p4 = base_params(&ws, Some(db.clone()), &ch);
        p4.uid = Some("ADR-7001".into());
        p4.deprecate = true;
        p4.kind = Some(AdrRevocationKindArg::SupersededByEvolution);
        p4.superseded_by = Some("ADR-7002".into());
        p4.reason = Some("Replaced by v2".into());
        assert_eq!(
            run_review_for_test(p4, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );

        let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
        let ns = crate::commands::common::resolve_workspace_namespace(&ws, None);
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, &ns, "ADR-7001").unwrap().unwrap();
        assert_eq!(node.stage_status, StageStatus::Deprecated);
        let meta = get_adr_epistemic_meta(&conn, &ns, "ADR-7001").unwrap().unwrap();
        assert_eq!(meta.revocation_kind.as_deref(), Some("superseded_by_evolution"));
    }

    #[test]
    fn team_quorum2_cosign_stateless_and_import_ledger_unsynced_active_fk_safe() {
        let tmp = TmpDir::new("team-cosign");
        let ws = tmp.path().join("repo");
        let keys = tmp.path().join("keys");
        let ch = tmp.path().join("cortex-home");
        let db = tmp.path().join("cortex.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&ch).unwrap();
        init_git(&ws);

        let (alice_kp, alice_pub) = gen_key(&keys, "alice");
        let (bob_kp, bob_pub) = gen_key(&keys, "bob");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "version = \"1\"\nquorum_two_way_door = 2\nquorum_one_way_door = 2\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n\n[[maintainers]]\nid = \"bob\"\nrole = \"security\"\npubkey = \"{bob_pub}\"\n\n[[approval_policies]]\nname = \"two-sig\"\nmin_quorum = 2\n"
            ),
        )
        .unwrap();

        fs::write(
            ws.join("docs/adr/ADR-8001-core.md"),
            team_signed_adr("ADR-8001", "Core Auth", "## Decision\nUse Ed25519.", &[("alice", &alice_kp), ("bob", &bob_kp)]),
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-8002-old.md"),
            team_signed_adr("ADR-8002", "Old Auth", "## Decision\nUse HMAC.", &[("alice", &alice_kp), ("bob", &bob_kp)]),
        )
        .unwrap();

        // Maintainer 1 (`alice`) runs `--reaffirm` on ADR-8001 (quorum 2 -> AWAITING_CO_SIGNERS,
        // does NOT touch DB even when `--db` is absent or passed!).
        let mut p1 = base_params(&ws, Some(db.clone()), &ch);
        p1.uid = Some("ADR-8001".into());
        p1.reaffirm = true;
        p1.signer = Some("alice".into());
        p1.sign_key = Some(alice_kp.clone());
        assert_eq!(
            run_review_for_test(p1, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );
        let (l_after_1, _, _) = load_adr_lifecycle_ledger_nofollow_with_raw(&ws).unwrap().unwrap();
        assert_eq!(l_after_1.revision, 1);
        assert_eq!(l_after_1.entries["ADR-8001"].signatures.len(), 1);
        assert!(!db.exists(), "1/2 AWAITING_CO_SIGNERS must not create/mutate DB");

        // Maintainer 2 (`bob`) runs `--co-sign` WITHOUT `--db` (`StatelessZeroDb`):
        // preserves exact `revision` & `updated_at`, appends bob's sig, creates ZERO DB!
        let updated_before = l_after_1.entries["ADR-8001"].updated_at.clone();
        let mut p2 = base_params(&ws, None, &ch);
        p2.uid = Some("ADR-8001".into());
        p2.co_sign = true;
        p2.signer = Some("bob".into());
        p2.sign_key = Some(bob_kp.clone());
        assert_eq!(
            run_review_for_test(p2, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );
        let (l_after_2, _, _) = load_adr_lifecycle_ledger_nofollow_with_raw(&ws).unwrap().unwrap();
        assert_eq!(l_after_2.revision, 1, "--co-sign must NOT bump ledger revision");
        assert_eq!(l_after_2.entries["ADR-8001"].revision, 1);
        assert_eq!(l_after_2.entries["ADR-8001"].updated_at, updated_before);
        assert_eq!(l_after_2.entries["ADR-8001"].signatures.len(), 2);
        assert!(!db.exists(), "stateless --co-sign without --db must open ZERO SQLite files");

        // Also deprecate ADR-8002 with 2-of-2 signatures (alice -> bob).
        let mut d1 = base_params(&ws, Some(db.clone()), &ch);
        d1.uid = Some("ADR-8002".into());
        d1.deprecate = true;
        d1.kind = Some(AdrRevocationKindArg::OutOfScope);
        d1.reason = Some("Retired HMAC".into());
        d1.signer = Some("alice".into());
        d1.sign_key = Some(alice_kp);
        assert_eq!(
            run_review_for_test(d1, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );
        let mut d2 = base_params(&ws, None, &ch);
        d2.uid = Some("ADR-8002".into());
        d2.co_sign = true;
        d2.signer = Some("bob".into());
        d2.sign_key = Some(bob_kp);
        assert_eq!(
            run_review_for_test(d2, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK)
        );

        // Fresh empty DB: `--import-ledger` MUST materialize deprecated ADR-8002 AND safely skip
        // unsynced active ADR-8001 (without failing FK constraints on `adr_epistemic_meta`)!
        let mut imp = base_params(&ws, Some(db.clone()), &ch);
        imp.import_ledger = true;
        assert_eq!(
            run_review_for_test(imp, |_, lines| {
                assert!(lines.iter().any(|l| l.contains("ADR-8002")));
                Ok("tty_pin_verified".into())
            }),
            ExitCode::from(EXIT_OK)
        );
        let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
        let ns = crate::commands::common::resolve_workspace_namespace(&ws, None);
        let conn = engine.cortex_pool().acquire().unwrap();
        let n8002 = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8002").unwrap().unwrap();
        assert_eq!(n8002.stage_status, StageStatus::Deprecated);
        assert!(
            get_node_by_namespace_and_uid(&conn, &ns, "ADR-8001").unwrap().is_none(),
            "unsynced active ADR-8001 skipped without FK failure"
        );
    }

    #[test]
    fn team_review_persists_db_deprecated_and_h8_vetoed_adrs_to_ledger() {
        let tmp = TmpDir::new("team-dep-h8");
        let ws = tmp.path().join("repo");
        let keys = tmp.path().join("keys");
        let ch = tmp.path().join("cortex-home");
        let db = tmp.path().join("cortex.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&ch).unwrap();
        init_git(&ws);

        let (alice_kp, alice_pub) = gen_key(&keys, "alice");
        let (sec_kp, sec_pub) = gen_key(&keys, "sec");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n\n[[maintainers]]\nid = \"sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n\n[[approval_policies]]\nname = \"default\"\nmin_quorum = 1\nveto_roles = [\"security\"]\n"
            ),
        )
        .unwrap();

        // 1. ADR-8101: synced & already DEPRECATED in SQLite (simulating team `cortex approve DEPRECATE`)
        //    with NO entry in `_cortex/adr_lifecycle.json` yet -> `cortex adr review --deprecate`
        //    MUST succeed and persist the initial `Deprecated` entry into `_cortex/adr_lifecycle.json`!
        let adr_8101 = team_signed_adr(
            "ADR-8101",
            "Legacy OAuth Flow",
            "## Decision\nUse implicit OAuth flow.",
            &[("alice", &alice_kp)],
        );
        fs::write(ws.join("docs/adr/ADR-8101-oauth.md"), &adr_8101).unwrap();

        // 2. ADR-8102: approved by alice, then vetoed by security (`sec`) -> md_sync `H8`-downgrades
        //    to `PROVISIONAL + DEPRECATED` -> `cortex adr review --deprecate --kind vetoed_security`
        //    MUST succeed, persist ledger entry, and keep canonical H8 state without oscillation!
        let adr_8102_base = team_signed_adr(
            "ADR-8102",
            "Shared Root Key",
            "## Decision\nShare one root key across tenants.",
            &[("alice", &alice_kp)],
        );
        fs::write(ws.join("docs/adr/ADR-8102-key.md"), &adr_8102_base).unwrap();

        let ns = crate::commands::common::resolve_workspace_namespace(&ws, None);
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            engine
                .sync_markdown_dir_with_home(
                    &ws.join("docs/adr"),
                    &ns,
                    "2026-12-20T09:00:00Z",
                    Some(&ch),
                )
                .unwrap();

            // Simulate prior team `cortex approve DEPRECATE` on ADR-8101 in SQLite only.
            let mut conn = engine.cortex_pool().acquire().unwrap();
            let outcome = crate::commands::adr_supersede_link::execute_atomic_revoke_tx(
                &mut conn,
                &crate::commands::adr_supersede_link::RevokeTxRequest {
                    namespace: &ns,
                    target_uid: "ADR-8101",
                    superseded_by_uid: None,
                    mut_id: "HITL-PRE-DEP-8101",
                    actor: "alice",
                    reason: "Retired in DB via approve",
                    approvals: &[crate::commands::adr_supersede_link::RevokeApproval {
                        reviewer_id: "alice",
                        channel: "maintainer_sshsig",
                        signature: None,
                    }],
                    forbid_constitutional_target: true,
                    revocation_kind: None,
                },
            )
            .unwrap();
            assert_eq!(outcome.updated_node.stage_status, StageStatus::Deprecated);
        }

        // Now add security veto signature onto ADR-8102 and re-sync -> H8 downgrade to PROVISIONAL + DEPRECATED.
        {
            let parsed = cortex_core::parse_markdown_adr(&adr_8102_base).unwrap();
            let stamp = parsed.frontmatter.stamped_blake3.as_deref().unwrap();
            let bound = cortex_core::adr_frontmatter_signing_digest(&parsed.frontmatter, stamp);
            let veto_sig = cortex_core::maintainers::sign_adr_veto_sshsig(
                &sec_kp,
                "ADR-8102",
                &bound,
            )
            .unwrap();
            let mut vetoed_md = adr_8102_base.clone();
            let marker = "\n---\n";
            let pos = vetoed_md.rfind(marker).unwrap();
            vetoed_md.insert_str(
                pos,
                &format!(
                    "\n  - signer: sec\n    decision: veto\n    sig: |\n      {}",
                    veto_sig.replace('\n', "\n      ")
                ),
            );
            fs::write(ws.join("docs/adr/ADR-8102-key.md"), &vetoed_md).unwrap();

            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            engine
                .sync_markdown_dir_with_home(
                    &ws.join("docs/adr"),
                    &ns,
                    "2026-12-20T10:00:00Z",
                    Some(&ch),
                )
                .unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let n8102 = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8102").unwrap().unwrap();
            assert_eq!(n8102.epistemic_status, EpistemicStatus::Provisional);
            assert_eq!(n8102.stage_status, StageStatus::Deprecated);
        }

        // H-4 check: persist already-DB-deprecated ADR-8101 to `_cortex/adr_lifecycle.json` without `--superseded-by`!
        let mut p_8101 = base_params(&ws, Some(db.clone()), &ch);
        p_8101.uid = Some("ADR-8101".into());
        p_8101.deprecate = true;
        p_8101.kind = Some(AdrRevocationKindArg::OutOfScope);
        p_8101.reason = Some("Persist DB deprecation to ledger".into());
        p_8101.signer = Some("alice".into());
        p_8101.sign_key = Some(alice_kp.clone());
        assert_eq!(
            run_review_for_test(p_8101, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK),
            "team adr review --deprecate must persist already-DB-deprecated ADR into ledger"
        );

        // H-3 check: persist already-H8-vetoed ADR-8102 to `_cortex/adr_lifecycle.json`!
        let mut p_8102 = base_params(&ws, Some(db.clone()), &ch);
        p_8102.uid = Some("ADR-8102".into());
        p_8102.deprecate = true;
        p_8102.kind = Some(AdrRevocationKindArg::VetoedSecurity);
        p_8102.reason = Some("Security vetoed shared root key".into());
        p_8102.signer = Some("alice".into());
        p_8102.sign_key = Some(alice_kp);
        assert_eq!(
            run_review_for_test(p_8102, |_, _| Ok("tty_pin_verified".into())),
            ExitCode::from(EXIT_OK),
            "team adr review --deprecate --kind vetoed_security must succeed on H8-downgraded ADR"
        );

        let (ledger, _, _) = load_adr_lifecycle_ledger_nofollow_with_raw(&ws).unwrap().unwrap();
        assert_eq!(ledger.entries["ADR-8101"].status, AdrLifecycleStatus::Deprecated);
        assert_eq!(ledger.entries["ADR-8102"].status, AdrLifecycleStatus::Deprecated);
        assert_eq!(
            ledger.entries["ADR-8102"].revocation_kind,
            Some(AdrRevocationKind::VetoedSecurity)
        );

        // Verify SQLite keeps ADR-8102 in canonical H8 state (PROVISIONAL + DEPRECATED) and visible
        // in `list_revoked_decisions`, with zero oscillation on re-sync.
        let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
        let rev_before = {
            let conn = engine.cortex_pool().acquire().unwrap();
            let n8102 = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8102").unwrap().unwrap();
            assert_eq!(n8102.epistemic_status, EpistemicStatus::Provisional);
            assert_eq!(n8102.stage_status, StageStatus::Deprecated);
            let revoked = cortex_core::db::list_revoked_decisions(&conn, &ns, "cloud_llm", 10).unwrap();
            assert!(
                revoked.iter().any(|r| r.uid == "ADR-8102"),
                "H8-vetoed ADR-8102 must remain in list_revoked_decisions"
            );
            n8102.rev_seq
        };
        engine
            .sync_markdown_dir_with_home(&ws.join("docs/adr"), &ns, "2026-12-21T10:00:00Z", Some(&ch))
            .unwrap();
        let conn = engine.cortex_pool().acquire().unwrap();
        let n8102_after = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8102").unwrap().unwrap();
        assert_eq!(n8102_after.rev_seq, rev_before, "post-review md_sync must not oscillate H8");
    }

    #[test]
    fn team_review_shows_review_card_and_confirms_tty_before_signing_key_invocation() {
        let dir = TmpDir::new("pin-before-sign");
        let ws = dir.path().join("ws");
        let ch = dir.path().join("ch");
        let db = dir.path().join("cortex.sqlite");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&ch).unwrap();
        init_git(&ws);

        let (alice_kp, alice_pub) = gen_key(dir.path(), "alice");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"staff\"\npubkey = \"{alice_pub}\"\n"
            ),
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-8201-order.md"),
            team_signed_adr("ADR-8201", "Pin Before Sign", "## Decision\nRequire PIN first.", &[("alice", &alice_kp)]),
        )
        .unwrap();

        // A valid regular file with non-SSH-key contents passes pre-PIN O_NOFOLLOW key validation
        // but would fail if `ssh-keygen -Y sign` ran before `confirm_tty`.
        let dummy_key = dir.path().join("dummy_not_a_real_ssh_key");
        fs::write(&dummy_key, "not-a-valid-openssh-key\n").unwrap();

        let tty_called = std::cell::Cell::new(false);
        let mut p = base_params(&ws, Some(db.clone()), &ch);
        p.uid = Some("ADR-8201".into());
        p.reaffirm = true;
        p.signer = Some("alice".into());
        p.sign_key = Some(dummy_key.clone());
        let res = run_adr_review_verified(p, |_summary, card| {
            tty_called.set(true);
            assert!(
                card.iter().any(|l| l.contains("ADR-8201")),
                "review card must show target UID before signing: {card:?}"
            );
            Err("operator aborted at PIN".to_string())
        });
        assert!(
            tty_called.get(),
            "confirm_tty must be invoked BEFORE ssh-keygen -Y sign"
        );
        let (code, err_msg) = res.expect_err("PIN abort must fail");
        assert_eq!(code, CanonicalExitCode::PolicyTamperDetected);
        assert!(err_msg.contains("operator aborted at PIN"), "got: {err_msg}");

        // Unknown signer must still fail in preflight BEFORE prompting `/dev/tty` PIN.
        let tty_called_bad = std::cell::Cell::new(false);
        let mut p_bad = base_params(&ws, Some(db), &ch);
        p_bad.uid = Some("ADR-8201".into());
        p_bad.reaffirm = true;
        p_bad.signer = Some("unknown-maintainer".into());
        p_bad.sign_key = Some(dummy_key);
        let err_bad = run_adr_review_verified(p_bad, |_, _| {
            tty_called_bad.set(true);
            Ok("tty_pin_verified".into())
        })
        .expect_err("unknown signer must fail before PIN");
        assert!(!tty_called_bad.get(), "unknown signer must reject before confirm_tty");
        assert_eq!(err_bad.0, CanonicalExitCode::PolicyTamperDetected);
    }
}
