//! Human `/dev/tty`-gated `cortex adr amend <OLD_UID> --by <NEW_UID>` governance command
//! (`ADR-20261222-BD73E9` §5).
//!
//! Records a non-deprecating amendment link (`NEW_UID` amends `OLD_UID`) in frontmatter and/or
//! SQLite `adr_amendments`, enforcing:
//! - Non-subagent process ancestry and `/dev/tty` lossless `<U+XXXX>` review card + PIN confirmation.
//! - Post-PIN TOCTOU re-verification of `policy.lock.json`, `_genesis/maintainers.toml`, `--file`
//!   `BLAKE3` digest, and DB symlink chain (`GOVERNANCE_CHANGED_SINCE_REVIEW`, `FILE_CHANGED_SINCE_REVIEW`).
//! - `ADR-0004` `src ∪ dst` cross-domain RBAC conjunction with real SQLite + Markdown `verified_vetoers`
//!   evaluated strictly against updated in-memory `next_raw`.
//! - DB-before-file commit ordering (`OLD_UID` stays `ACTIVE + HUMAN_VERIFIED`; its Markdown file is
//!   never mutated), rejecting `CONSTITUTIONAL`, `PROVISIONAL`, `DEPRECATED`, `ARCHIVED`, self-amendment,
//!   and `amends ∩ supersedes != ∅`.

#![forbid(unsafe_code)]

use super::adr_cmd::{
    SupersedeConjunctionCtx, build_single_node_supersede_scope,
    evaluate_supersede_pair_conjunction, lookup_ws_node_or_bola, notify_running_daemon_wal_sync,
    query_verified_vetoers_for_nodes, resolve_audit_events_db_if_available,
    verify_file_authorizes_supersede, verify_markdown_adr_stamp_and_vetoers,
};
use super::adr_review_card::{
    GovernanceDigestBinding, build_amend_review_card_lines,
    verify_governance_and_db_unchanged_post_pin,
};
use super::common::{
    compute_workspace_namespace_readonly, open_local_cli_engine, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use super::governance::{append_governance_audit_entry, ensure_registry_has_active_maintainers};
use crate::adr::{
    read_regular_file_nofollow, resolve_workspace_relative_md_path, stamp_markdown_document,
    stamp_markdown_document_with_sig, update_adr_amends_frontmatter,
    write_regular_file_atomic_nofollow,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::HumanTty;
use cortex_core::db::adr_epistemic_ops::{
    has_active_supersedes_edge_between, upsert_adr_amendment_active,
};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    AdrAmendmentOrigin, EpistemicStatus, MaintainersRegistry, NodeType, Reversibility, StageStatus,
    effective_quorum_floor, extract_path_globs_from_text, is_valid_adr_uid, parse_markdown_adr,
    sign_adr_ssh_keygen, verify_adr_signature, verify_policy_lock_nofollow,
};
use rusqlite::TransactionBehavior;
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[allow(clippy::too_many_arguments)]
pub fn cmd_adr_amend(
    old_uid: String,
    by_uid: String,
    file: Option<PathBuf>,
    reason: Option<String>,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let db_for_tty = explicit_db.clone();
    cmd_adr_amend_inner(
        AdrAmendParams {
            old_uid,
            by_uid,
            file,
            reason,
            signer,
            sign_key,
            workspace,
            explicit_db,
            emit_json,
        },
        move |target_summary, review_lines| {
            let tty = HumanTty::acquire_for_db("cortex adr amend", db_for_tty.as_deref())?;
            tty.confirm_with_context("cortex adr amend", target_summary, review_lines)
        },
    )
}

pub(crate) struct AdrAmendParams {
    pub(crate) old_uid: String,
    pub(crate) by_uid: String,
    pub(crate) file: Option<PathBuf>,
    pub(crate) reason: Option<String>,
    pub(crate) signer: Option<String>,
    pub(crate) sign_key: Option<PathBuf>,
    pub(crate) workspace: Option<PathBuf>,
    pub(crate) explicit_db: Option<PathBuf>,
    pub(crate) emit_json: bool,
}

fn exit_for_io(err: &io::Error) -> ExitCode {
    if err.kind() == io::ErrorKind::PermissionDenied
        || err.to_string().contains("POLICY_TAMPER_DETECTED")
    {
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    } else {
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    }
}

fn validate_uid_pair(old_uid: &str, by_uid: &str) -> Result<(), String> {
    if old_uid.is_empty()
        || by_uid.is_empty()
        || old_uid.chars().any(char::is_control)
        || by_uid.chars().any(char::is_control)
        || !is_valid_adr_uid(old_uid)
        || !is_valid_adr_uid(by_uid)
    {
        return Err(
            "cortex adr amend: `<OLD_UID>` and `--by <NEW_UID>` must match ^[A-Z][A-Z0-9_-]{1,63}$"
                .to_string(),
        );
    }
    if old_uid.eq_ignore_ascii_case(by_uid) {
        return Err(format!(
            "SELF_AMENDMENT_FORBIDDEN: ADR `{by_uid}` cannot amend itself"
        ));
    }
    Ok(())
}

struct PrePinFileState {
    rel_path: PathBuf,
    rel_str: String,
    raw: String,
    raw_blake3: String,
    was_human_verified: bool,
}

#[allow(clippy::too_many_arguments)]
fn load_and_validate_amend_file_pre_pin(
    ws: &Path,
    file_path: &Path,
    old_trimmed: &str,
    by_trimmed: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&cortex_core::PolicyLockfile>,
    now_iso: &str,
) -> Result<PrePinFileState, (ExitCode, String)> {
    let rel_path = resolve_workspace_relative_md_path(ws, file_path)
        .map_err(|e| (exit_for_io(&e), format!("cortex adr amend aborted: {e}")))?;
    let rel_str = rel_path.to_string_lossy().into_owned();
    let raw = read_regular_file_nofollow(ws, &rel_path).map_err(|e| {
        (
            exit_for_io(&e),
            format!("cortex adr amend failed reading `{rel_str}`: {e}"),
        )
    })?;
    let raw_blake3 = blake3::hash(raw.as_bytes()).to_hex().to_string();
    let parsed = parse_markdown_adr(&raw).map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("cortex adr amend failed parsing `{rel_str}`: {e}"),
        )
    })?;
    if let Some(fm_uid) = parsed
        .frontmatter
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && fm_uid != by_trimmed
    {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!(
                "cortex adr amend: file `{rel_str}` declares `uid: {fm_uid}`, expected `--by {by_trimmed}`"
            ),
        ));
    }
    if parsed
        .frontmatter
        .supersedes
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case(old_trimmed))
    {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!(
                "AMENDS_SUPERSEDES_CONFLICT: file `{rel_str}` already lists `{old_trimmed}` in `supersedes:`"
            ),
        ));
    }
    if let Some(reg) = reg_opt {
        verify_markdown_adr_stamp_and_vetoers(&raw, by_trimmed, reg, policy_lock_opt, now_iso)
            .map_err(|msg| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg))?;
        if signer.is_some() || sign_key.is_some() {
            let Some(s_id) = signer.map(str::trim).filter(|s| !s.is_empty()) else {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    "POLICY_TAMPER_DETECTED: `cortex adr amend --file --sign-key` requires an active `--signer <MAINTAINER_ID>`"
                        .to_string(),
                ));
            };
            if sign_key.is_none() {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    "POLICY_TAMPER_DETECTED: `cortex adr amend --file --signer` requires `--sign-key <KEY_PATH>`"
                        .to_string(),
                ));
            }
            let Some(maint) = reg.maintainers.iter().find(|m| m.id == s_id) else {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "POLICY_TAMPER_DETECTED: unknown maintainer `{s_id}` in `_genesis/maintainers.toml`"
                    ),
                ));
            };
            if !maint.is_active_at(now_iso) {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "POLICY_TAMPER_DETECTED: maintainer `{s_id}` is revoked at `{now_iso}`"
                    ),
                ));
            }
        }
    }
    Ok(PrePinFileState {
        rel_path,
        rel_str,
        raw,
        raw_blake3,
        was_human_verified: parsed.frontmatter.epistemic_status
            == Some(EpistemicStatus::HumanVerified),
    })
}

pub(crate) fn cmd_adr_amend_inner<F>(params: AdrAmendParams, confirm_tty: F) -> ExitCode
where
    F: FnOnce(&str, &[String]) -> Result<String, String>,
{
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr amend")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    cmd_adr_amend_verified(params, confirm_tty)
}

struct LoadedAmendGovernance {
    policy_lock_opt: Option<cortex_core::PolicyLockfile>,
    reg_opt: Option<MaintainersRegistry>,
    gov_binding: GovernanceDigestBinding,
}

fn load_amend_governance_and_guard_target(
    ws: &Path,
    old_trimmed: &str,
    now_iso: &str,
) -> Result<LoadedAmendGovernance, ExitCode> {
    let policy_lock_opt = match verify_policy_lock_nofollow(ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
    };
    let (reg_opt, maint_blake3) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        };
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), now_iso) {
        eprintln!("{msg}");
        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    if let Ok((constitution, true)) = cortex_core::Constitution::load_from_workspace(ws)
        && constitution
            .axioms
            .iter()
            .any(|a| a.id.trim().eq_ignore_ascii_case(old_trimmed))
    {
        eprintln!(
            "CONSTITUTIONAL_AMENDS_FORBIDDEN: cannot amend CONSTITUTIONAL axiom `{old_trimmed}`"
        );
        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    if let Err((code, msg)) = super::adr_review_helpers::ensure_not_deprecated_in_verified_ledger(
        ws,
        old_trimmed,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        now_iso,
    ) {
        eprintln!("{msg}");
        return Err(ExitCode::from(code));
    }
    let gov_binding = GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);
    Ok(LoadedAmendGovernance {
        policy_lock_opt,
        reg_opt,
        gov_binding,
    })
}

fn verify_amend_file_unchanged_post_pin(ws: &Path, pf: &PrePinFileState) -> Result<(), ExitCode> {
    let cur_raw = match read_regular_file_nofollow(ws, &pf.rel_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{}` unreadable post-PIN: {e})",
                pf.rel_str
            );
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
    };
    let cur_b3 = blake3::hash(cur_raw.as_bytes()).to_hex().to_string();
    if !constant_time_eq(pf.raw_blake3.as_bytes(), cur_b3.as_bytes()) {
        eprintln!(
            "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{}` modified while awaiting PIN confirmation)",
            pf.rel_str
        );
        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    Ok(())
}

struct PreparedAmendFileUpdate {
    file_updated: bool,
    updated_file_rel: String,
    updated_file_raw: String,
    pending_file_write: Option<(PathBuf, String, String)>,
}

struct AmendFilePrepCtx<'a> {
    old_trimmed: &'a str,
    by_trimmed: &'a str,
    now_iso: &'a str,
    signer: Option<&'a str>,
    sign_key: Option<&'a Path>,
    reg_opt: Option<&'a MaintainersRegistry>,
    policy_lock_opt: Option<&'a cortex_core::PolicyLockfile>,
}

fn prepare_amend_file_update(
    pf: PrePinFileState,
    ctx: &AmendFilePrepCtx<'_>,
) -> Result<PreparedAmendFileUpdate, ExitCode> {
    let (mut next_raw, changed) = match update_adr_amends_frontmatter(&pf.raw, ctx.old_trimmed) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("cortex adr amend failed updating frontmatter: {e}");
            return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        }
    };
    let mut wrote = changed;
    if ctx.sign_key.is_some() {
        match stamp_markdown_document_with_sig(
            &next_raw,
            &pf.rel_str,
            ctx.now_iso,
            ctx.signer,
            ctx.sign_key,
        ) {
            Ok((signed, _, _)) => {
                if let Some(reg) = ctx.reg_opt
                    && let Some(s_id) = ctx.signer.map(str::trim).filter(|s| !s.is_empty())
                {
                    match verify_markdown_adr_stamp_and_vetoers(
                        &signed,
                        ctx.by_trimmed,
                        reg,
                        ctx.policy_lock_opt,
                        ctx.now_iso,
                    ) {
                        Ok(verified) if verified.approvers.iter().any(|a| a == s_id) => {}
                        Ok(_) => {
                            eprintln!(
                                "POLICY_TAMPER_DETECTED: `--sign-key` does not verify against active maintainer `{s_id}` in `_genesis/maintainers.toml`"
                            );
                            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                        }
                        Err(msg) => {
                            eprintln!("{msg}");
                            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                        }
                    }
                }
                next_raw = signed;
                wrote = true;
            }
            Err(e) => {
                eprintln!("cortex adr amend signing failed: {e}");
                return Err(exit_for_io(&e));
            }
        }
    } else if ctx.reg_opt.is_none() && changed && pf.was_human_verified {
        match stamp_markdown_document(&next_raw, &pf.rel_str, ctx.now_iso) {
            Ok((restamped, _, _)) => {
                next_raw = restamped;
            }
            Err(e) => {
                eprintln!("cortex adr amend solo re-stamp failed: {e}");
                return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
            }
        }
    } else if ctx.reg_opt.is_some() && changed {
        eprintln!(
            "note: updating `amends:` on `{}` cleared stale maintainer signatures; co-sign via `cortex adr stamp --staged --signer <ID> --sign-key <KEY>` before sealing.",
            pf.rel_str
        );
    }
    let pending_file_write = wrote.then(|| (pf.rel_path, pf.rel_str.clone(), next_raw.clone()));
    Ok(PreparedAmendFileUpdate {
        file_updated: wrote,
        updated_file_rel: pf.rel_str,
        updated_file_raw: next_raw,
        pending_file_write,
    })
}

fn cmd_adr_amend_verified<F>(params: AdrAmendParams, confirm_tty: F) -> ExitCode
where
    F: FnOnce(&str, &[String]) -> Result<String, String>,
{
    let AdrAmendParams {
        old_uid,
        by_uid,
        file,
        reason,
        signer,
        sign_key,
        workspace,
        explicit_db,
        emit_json,
    } = params;

    let old_trimmed = old_uid.trim();
    let by_trimmed = by_uid.trim();
    if let Err(msg) = validate_uid_pair(old_trimmed, by_trimmed) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let now_iso = monotonic_iso8601_utc();
    let LoadedAmendGovernance {
        policy_lock_opt,
        reg_opt,
        gov_binding,
    } = match load_amend_governance_and_guard_target(&ws, old_trimmed, &now_iso) {
        Ok(g) => g,
        Err(code) => return code,
    };

    let pre_file = if let Some(ref fp) = file {
        match load_and_validate_amend_file_pre_pin(
            &ws,
            fp,
            old_trimmed,
            by_trimmed,
            signer.as_deref(),
            sign_key.as_deref(),
            reg_opt.as_ref(),
            policy_lock_opt.as_ref(),
            &now_iso,
        ) {
            Ok(state) => Some(state),
            Err((code, msg)) => {
                eprintln!("{msg}");
                return code;
            }
        }
    } else {
        None
    };

    let uses_explicit_db = explicit_db.is_some();
    let should_sync_db = uses_explicit_db || file.is_none();
    let ro_ns = compute_workspace_namespace_readonly(&ws);
    let (target_summary, review_card) = build_amend_review_card_lines(
        &ro_ns,
        old_trimmed,
        by_trimmed,
        pre_file.as_ref().map(|f| f.rel_str.as_str()),
        reason.as_deref(),
        signer.as_deref(),
        should_sync_db,
    );
    if let Err(msg) = confirm_tty(&target_summary, &review_card) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // Post-PIN TOCTOU re-verification: governance digests, DB symlink chain, and `--file` BLAKE3.
    if let Err(msg) =
        verify_governance_and_db_unchanged_post_pin(&ws, explicit_db.as_deref(), &gov_binding)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if let Some(ref pf) = pre_file
        && let Err(code) = verify_amend_file_unchanged_post_pin(&ws, pf)
    {
        return code;
    }

    // Prepare updated `--file` contents in memory BEFORE any DB commit or disk write.
    let mut file_updated = false;
    let mut updated_file_rel: Option<String> = None;
    let mut updated_file_raw: Option<String> = None;
    let mut pending_file_write: Option<(PathBuf, String, String)> = None;

    if let Some(pf) = pre_file {
        let prepared = match prepare_amend_file_update(
            pf,
            &AmendFilePrepCtx {
                old_trimmed,
                by_trimmed,
                now_iso: &now_iso,
                signer: signer.as_deref(),
                sign_key: sign_key.as_deref(),
                reg_opt: reg_opt.as_ref(),
                policy_lock_opt: policy_lock_opt.as_ref(),
            },
        ) {
            Ok(p) => p,
            Err(code) => return code,
        };
        file_updated = prepared.file_updated;
        updated_file_rel = Some(prepared.updated_file_rel);
        updated_file_raw = Some(prepared.updated_file_raw);
        pending_file_write = prepared.pending_file_write;
    }

    let mut db_synced = false;
    let mut amendment_origin = "none";
    let audit_events_db = resolve_audit_events_db_if_available(explicit_db.as_deref());
    let ws_ns = if should_sync_db {
        resolve_workspace_namespace(&ws, None)
    } else {
        ro_ns
    };

    // Commit SQLite BEFORE writing `--file` so DB authorization/validation failures never leave disk mutated.
    if should_sync_db {
        let engine = match open_local_cli_engine(explicit_db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return if e.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::SandboxUnavailable)
                };
            }
        };
        let mut conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex adr amend db error: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let by_node = match lookup_ws_node_or_bola(&conn, &ws, &ws_ns, by_trimmed) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                eprintln!("cortex adr amend: amending ADR `{by_trimmed}` not found in SQLite");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let old_node = match lookup_ws_node_or_bola(&conn, &ws, &ws_ns, old_trimmed) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                eprintln!("cortex adr amend: amended ADR `{old_trimmed}` not found in SQLite");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        if by_node.namespace != old_node.namespace {
            eprintln!(
                "NAMESPACE_BOLA_DENIED: `{by_trimmed}` and `{old_trimmed}` belong to different namespaces"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if !matches!(
            by_node.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) || by_node.stage_status != StageStatus::Active
        {
            eprintln!(
                "cortex adr amend: amending ADR `{by_trimmed}` must be ACTIVE and HUMAN_VERIFIED/CONSTITUTIONAL"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if old_node.epistemic_status == EpistemicStatus::Constitutional {
            eprintln!(
                "CONSTITUTIONAL_AMENDS_FORBIDDEN: cannot amend CONSTITUTIONAL node `{old_trimmed}`"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if old_node.stage_status != StageStatus::Active
            || old_node.epistemic_status != EpistemicStatus::HumanVerified
        {
            eprintln!(
                "cortex adr amend: amended ADR `{old_trimmed}` must be ACTIVE and HUMAN_VERIFIED (got stage={}, epistemic={})",
                old_node.stage_status.as_str(),
                old_node.epistemic_status.as_str()
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if has_active_supersedes_edge_between(&conn, &by_node.namespace, &by_node.uid, &old_node.uid)
            .unwrap_or(false)
        {
            eprintln!(
                "AMENDS_SUPERSEDES_CONFLICT: `{by_trimmed}` already has an active SUPERSEDES edge to `{old_trimmed}`"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if let Err(msg) = cortex_core::conflicts_ops::ensure_no_active_conflict_between(&conn, &by_node.namespace, &by_node.uid, &old_node.uid) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }

        // Extract scope strictly from updated in-memory `next_raw` (`exclude_path_globs` NEVER narrows RBAC).
        let (file_globs, file_risk_tags, file_is_high_risk, file_is_constitutional) =
            if let Some(ref raw_md) = updated_file_raw
                && let Ok(parsed_file) = parse_markdown_adr(raw_md)
            {
                let fg = if !parsed_file.frontmatter.path_globs.is_empty() {
                    parsed_file.frontmatter.path_globs
                } else {
                    parsed_file
                        .raw_frontmatter_yaml
                        .as_deref()
                        .map(extract_path_globs_from_text)
                        .unwrap_or_default()
                };
                let fc = parsed_file.frontmatter.epistemic_status
                    == Some(EpistemicStatus::Constitutional)
                    || parsed_file.frontmatter.node_type == Some(NodeType::Axiom);
                let fh = parsed_file
                    .frontmatter
                    .reversibility
                    .unwrap_or(Reversibility::OneWayDoor)
                    == Reversibility::OneWayDoor
                    || fc;
                (fg, parsed_file.frontmatter.risk_tags, fh, fc)
            } else {
                (Vec::new(), Vec::new(), false, false)
            };
        let db_vetoers =
            query_verified_vetoers_for_nodes(&conn, &by_node.namespace, &[by_trimmed, old_trimmed]);

        if let Some(reg) = reg_opt.as_ref() {
            let conj_ctx = SupersedeConjunctionCtx {
                by_node: &by_node,
                old_node: &old_node,
                file_globs: &file_globs,
                file_risk_tags: &file_risk_tags,
                file_is_high_risk,
                file_is_constitutional,
                reg,
                policy_lock_opt: policy_lock_opt.as_ref(),
                now_iso: &now_iso,
            };
            let mut authorized = false;
            if let Some(ref raw_md) = updated_file_raw {
                match verify_file_authorizes_supersede(raw_md, by_trimmed, &conj_ctx, &db_vetoers) {
                    Ok(Some(_)) => authorized = true,
                    Ok(None) => {}
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                }
            }
            if !authorized
                && let (Some(s_id), Some(key_path)) = (
                    signer.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    sign_key.as_deref(),
                )
            {
                let digest =
                    blake3::hash(format!("cortex-adr-amend:{by_trimmed}->{old_trimmed}").as_bytes())
                        .to_hex()
                        .to_string();
                let sig = match sign_adr_ssh_keygen(key_path, by_trimmed, &digest) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("cortex adr amend signing failed: {e}");
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                };
                if let Some(verified_id) =
                    verify_adr_signature(reg, by_trimmed, &digest, &sig, Some(s_id), &now_iso)
                {
                    match evaluate_supersede_pair_conjunction(
                        &conj_ctx,
                        std::slice::from_ref(&verified_id),
                        &db_vetoers,
                    ) {
                        Ok(true) => authorized = true,
                        Ok(false) => {}
                        Err(msg) => {
                            eprintln!("{msg}");
                            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                        }
                    }
                }
            }
            if !authorized {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` requires quorum-verified maintainer signature(s) covering BOTH `{by_trimmed}` and `{old_trimmed}` without vetoes to record SQLite amendment"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        } else {
            let by_scope = build_single_node_supersede_scope(
                &by_node,
                &file_globs,
                &file_risk_tags,
                file_is_high_risk,
                file_is_constitutional,
            );
            let old_scope = build_single_node_supersede_scope(&old_node, &[], &[], false, false);
            let by_floor = policy_lock_opt
                .as_ref()
                .map(|l| effective_quorum_floor(&l.effective_controls, by_scope.is_high_risk))
                .unwrap_or(1);
            let old_floor = policy_lock_opt
                .as_ref()
                .map(|l| effective_quorum_floor(&l.effective_controls, old_scope.is_high_risk))
                .unwrap_or(1);
            let required_floor = by_floor.max(old_floor);
            if required_floor > 1 {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {required_floor} > 1 but `_genesis/maintainers.toml` is absent"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }

        let origin = if file.is_some() {
            AdrAmendmentOrigin::Frontmatter
        } else {
            AdrAmendmentOrigin::CliDb
        };
        let reason_clean = reason.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let saved_rec = {
            let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("cortex adr amend transaction failed: {e}");
                    return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                }
            };
            if has_active_supersedes_edge_between(
                &tx,
                &by_node.namespace,
                &by_node.uid,
                &old_node.uid,
            )
            .unwrap_or(false)
            {
                eprintln!(
                    "AMENDS_SUPERSEDES_CONFLICT: `{by_trimmed}` has an active SUPERSEDES edge to `{old_trimmed}`"
                );
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            if let Err(msg) = cortex_core::conflicts_ops::ensure_no_active_conflict_between(&tx, &by_node.namespace, &by_node.uid, &old_node.uid) {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            let rec = match upsert_adr_amendment_active(
                &tx,
                &by_node.namespace,
                &by_node.uid,
                &old_node.uid,
                origin,
                &now_iso,
                reason_clean.unwrap_or("adr_amend_cli"),
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("cortex adr amend DB upsert failed: {e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            if let Err(e) = tx.commit() {
                eprintln!("cortex adr amend commit failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            rec
        };
        amendment_origin = saved_rec.origin.as_str();
        engine.rcu().apply_amendment_mutation(&saved_rec);
        let _ = engine.persist_snapshot();
        if !uses_explicit_db {
            notify_running_daemon_wal_sync(&ws);
        }
        db_synced = true;
    }

    // Write `--file` ONLY AFTER SQLite commit succeeded (never touching `OLD_UID`'s file).
    if let Some((rel_path, rel_str, next_raw)) = pending_file_write
        && let Err(e) = write_regular_file_atomic_nofollow(&ws, &rel_path, &next_raw)
    {
        eprintln!("cortex adr amend failed writing `{rel_str}`: {e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if let Err(e) = append_governance_audit_entry(
        audit_events_db.as_deref(),
        signer.as_deref().unwrap_or("local_human_cli"),
        "ADR_AMEND",
        Some(by_trimmed),
        &ws_ns,
        json!({
            "old_uid": old_trimmed,
            "by_uid": by_trimmed,
            "file": updated_file_rel,
            "file_updated": file_updated,
            "db_synced": db_synced,
            "origin": amendment_origin,
            "reason": reason.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        }),
        &now_iso,
    ) {
        eprintln!("{e}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "old_uid": old_trimmed,
                "by_uid": by_trimmed,
                "file": updated_file_rel,
                "file_updated": file_updated,
                "db_synced": db_synced,
                "origin": amendment_origin,
            })
        );
    } else {
        println!(
            "cortex adr amend: {} amends {} (file_updated={}, db_synced={}, origin={})",
            by_trimmed, old_trimmed, file_updated, db_synced, amendment_origin
        );
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::adr_sync::sync_and_approve_locally_stamped_adr;
    use cortex_core::db::adr_epistemic_ops::get_adr_amendment;
    use cortex_core::db::get_node_by_namespace_and_uid;
    use cortex_core::CortexEngine;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cx-adr-amend-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("ws/docs/adr")).unwrap();
        assert!(
            Command::new("git")
                .current_dir(p.join("ws"))
                .args(["init", "-q", "-b", "main"])
                .status()
                .unwrap()
                .success()
        );
        p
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
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .unwrap()
            .trim()
            .to_string();
        (kp, pubkey)
    }

    #[test]
    fn adr_amend_solo_file_and_db_preserves_old_active_detects_toctou_and_enforces_rbac() {
        let base = temp_dir("core");
        let ws = base.join("ws");
        let db = base.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&ws, None);
        let now = "2026-12-22T12:00:00Z";

        let old_path = ws.join("docs/adr/ADR-0010.md");
        let new_path = ws.join("docs/adr/ADR-0011.md");
        let (old_stamped, _, _) = stamp_markdown_document(
            "---\nuid: ADR-0010\ntitle: Baseline Auth\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nRequire bearer tokens.\n",
            "docs/adr/ADR-0010.md",
            now,
        )
        .unwrap();
        let (new_stamped, _, _) = stamp_markdown_document(
            "---\nuid: ADR-0011\ntitle: Auth Clock Skew\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nAllow 30s clock skew.\n",
            "docs/adr/ADR-0011.md",
            now,
        )
        .unwrap();
        fs::write(&old_path, &old_stamped).unwrap();
        fs::write(&new_path, &new_stamped).unwrap();

        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            sync_and_approve_locally_stamped_adr(&engine, &old_path, "ADR-0010", &ns, now).unwrap();
            sync_and_approve_locally_stamped_adr(&engine, &new_path, "ADR-0011", &ns, now).unwrap();
        }

        // 1. Self-amendment rejected with EXIT 64.
        let rc_self = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0010".into(),
                file: None,
                reason: None,
                signer: None,
                sign_key: None,
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_self, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        // 2. Post-PIN TOCTOU file tamper aborts with EXIT 78 and leaves DB clean.
        let new_path_for_tamper = new_path.clone();
        let new_stamped_for_tamper = new_stamped.clone();
        let rc_toctou = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0011".into(),
                file: Some(PathBuf::from("docs/adr/ADR-0011.md")),
                reason: Some("Escaped\u{001B}[31mReason".into()),
                signer: None,
                sign_key: None,
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            move |_, lines| {
                // Verify lossless `<U+001B>` review card escaping.
                assert!(
                    lines.iter().any(|l| l.contains("<U+001B>")),
                    "review card must escape ANSI CSI losslessly: {lines:?}"
                );
                // Tamper file during PIN prompt!
                fs::write(
                    &new_path_for_tamper,
                    format!("{new_stamped_for_tamper}\nTampered!\n"),
                )
                .unwrap();
                Ok("tty_pin_verified".into())
            },
        );
        assert_eq!(rc_toctou, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        // Restore untampered file.
        fs::write(&new_path, &new_stamped).unwrap();

        // 3. Successful solo `--file --db` amendment: re-stamps solo file with valid `cortex_bound_blake3`,
        // preserves `ADR-0010` as ACTIVE + untouched on disk, writes `origin = 'frontmatter'`.
        let rc_ok = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0011".into(),
                file: Some(PathBuf::from("docs/adr/ADR-0011.md")),
                reason: Some("Allow 30s skew".into()),
                signer: None,
                sign_key: None,
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: true,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_ok, ExitCode::from(EXIT_OK));
        assert_eq!(
            fs::read_to_string(&old_path).unwrap(),
            old_stamped,
            "OLD_UID file must never be mutated"
        );
        let updated_new = fs::read_to_string(&new_path).unwrap();
        let parsed_new = parse_markdown_adr(&updated_new).unwrap();
        assert_eq!(parsed_new.frontmatter.amends, vec!["ADR-0010".to_string()]);
        assert!(parsed_new.frontmatter.cortex_bound_blake3.is_some());

        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let old_rec = get_node_by_namespace_and_uid(&conn, &ns, "ADR-0010")
                .unwrap()
                .unwrap();
            assert_eq!(old_rec.stage_status, StageStatus::Active);
            assert_eq!(old_rec.epistemic_status, EpistemicStatus::HumanVerified);
            let amend = get_adr_amendment(&conn, &ns, "ADR-0011", "ADR-0010")
                .unwrap()
                .unwrap();
            assert_eq!(amend.stage_status, StageStatus::Active);
            assert_eq!(amend.origin, AdrAmendmentOrigin::Frontmatter);
        }

        // 4. Subsequent DB-only `adr amend` preserves `'frontmatter'` origin (monotonic origin guard).
        let rc_db_only = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0011".into(),
                file: None,
                reason: Some("Re-affirm".into()),
                signer: None,
                sign_key: None,
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_db_only, ExitCode::from(EXIT_OK));
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let amend = get_adr_amendment(&conn, &ns, "ADR-0011", "ADR-0010")
                .unwrap()
                .unwrap();
            assert_eq!(
                amend.origin,
                AdrAmendmentOrigin::Frontmatter,
                "DB-only re-amend must not downgrade 'frontmatter' origin to 'cli_db'"
            );
        }

        // 5. Team RBAC conjunction: unsigned `--file --db` mutation fails closed BEFORE writing disk!
        let (sec_k, sec_pub) = gen_key(&base, "sec");
        let (dev_k, dev_pub) = gen_key(&base, "dev");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "quorum_two_way_door = 1\nquorum_one_way_door = 1\n\
                 [[maintainers]]\nid = \"sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n\
                 [[maintainers]]\nid = \"dev\"\nrole = \"engineer\"\npubkey = \"{dev_pub}\"\n\
                 [[approval_policies]]\nname = \"auth\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 1\nrequired_roles = [\"security\"]\n"
            ),
        )
        .unwrap();
        let third_path = ws.join("docs/adr/ADR-0012.md");
        let (third_raw, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-0012\ntitle: Auth Header\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nAdd header.\n",
            "docs/adr/ADR-0012.md",
            now,
            Some("sec"),
            Some(&sec_k),
        )
        .unwrap();
        fs::write(&third_path, &third_raw).unwrap();
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            sync_and_approve_locally_stamped_adr(&engine, &third_path, "ADR-0012", &ns, now)
                .unwrap();
        }
        // Attempting with `dev` (lacking required `security` role for `crates/auth/**`) fails closed
        // AND leaves `ADR-0012.md` UNMODIFIED on disk (DB-before-file atomicity)!
        let rc_rbac_deny = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0012".into(),
                file: Some(PathBuf::from("docs/adr/ADR-0012.md")),
                reason: None,
                signer: Some("dev".into()),
                sign_key: Some(dev_k),
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_rbac_deny, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert_eq!(
            fs::read_to_string(&third_path).unwrap(),
            third_raw,
            "failed DB RBAC must NOT write mutated --file to disk"
        );
        // Authorized `sec` maintainer succeeds!
        let rc_rbac_ok = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-0010".into(),
                by_uid: "ADR-0012".into(),
                file: Some(PathBuf::from("docs/adr/ADR-0012.md")),
                reason: Some("Security-approved clarification".into()),
                signer: Some("sec".into()),
                sign_key: Some(sec_k.clone()),
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_rbac_ok, ExitCode::from(EXIT_OK));

        // 6. Negative target matrix: CONSTITUTIONAL (file-only + DB), PROVISIONAL, DEPRECATED,
        //    and active SUPERSEDES conflict must all fail closed!
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\naxioms:\n  - id: AX-001\n    statement: \"Immutable axiom.\"\n    reversibility: one_way_door\n",
        )
        .unwrap();
        let rc_const_file_only = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "AX-001".into(),
                by_uid: "ADR-0012".into(),
                file: Some(PathBuf::from("docs/adr/ADR-0012.md")),
                reason: None,
                signer: Some("sec".into()),
                sign_key: Some(sec_k.clone()),
                workspace: Some(ws.clone()),
                explicit_db: None,
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(
            rc_const_file_only,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "file-only adr amend targeting CONSTITUTIONAL AX-001 must fail closed"
        );

        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            let _ = engine
                .insert_node_attested(
                    &cortex_core::NewNode {
                        uid: "ADR-PROV-99".into(),
                        namespace: ns.clone(),
                        node_type: NodeType::Decision,
                        title: "Provisional Draft".into(),
                        body: "Draft only.".into(),
                        reversibility: cortex_core::Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(cortex_core::Sensitivity::Shareable),
                        model_id: None,
                        valid_from: "2026-12-22T10:00:00Z".into(),
                        origin_trace_id: None,
                        review_horizon_days: Some(90),
                        created_at: "2026-12-22T10:00:00Z".into(),
                    },
                    &cortex_core::ApprovalAttestation::Provisional,
                )
                .unwrap();
            let att = cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "sec".into(),
            };
            let _ = engine
                .insert_node_attested(
                    &cortex_core::NewNode {
                        uid: "ADR-SUP-TGT".into(),
                        namespace: ns.clone(),
                        node_type: NodeType::Decision,
                        title: "Superseded Target".into(),
                        body: "Old decision.".into(),
                        reversibility: cortex_core::Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(cortex_core::Sensitivity::Shareable),
                        model_id: None,
                        valid_from: "2026-12-22T10:00:00Z".into(),
                        origin_trace_id: None,
                        review_horizon_days: Some(90),
                        created_at: "2026-12-22T10:00:00Z".into(),
                    },
                    &att,
                )
                .unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let _ = cortex_core::db::edges_ops::insert_edge_for_namespace(
                &conn,
                &ns,
                &cortex_core::NewEdge {
                    edge_id: "EDGE-SUP-TEST-AMEND".into(),
                    src_uid: "ADR-0012".into(),
                    dst_uid: "ADR-SUP-TGT".into(),
                    relation: cortex_core::EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-22T10:05:00Z".into(),
                    updated_at: "2026-12-22T10:05:00Z".into(),
                },
            )
            .unwrap();
        }
        // Provisional target rejected.
        let rc_prov = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-PROV-99".into(),
                by_uid: "ADR-0012".into(),
                file: None,
                reason: None,
                signer: Some("sec".into()),
                sign_key: Some(sec_k.clone()),
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(rc_prov, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        // Active SUPERSEDES conflict rejected (`amends ∩ supersedes == ∅`).
        let rc_sup_conflict = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-SUP-TGT".into(),
                by_uid: "ADR-0012".into(),
                file: None,
                reason: None,
                signer: Some("sec".into()),
                sign_key: Some(sec_k.clone()),
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(
            rc_sup_conflict,
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        // Active CONFLICTS_WITH collision rejected on DB sync (`AMENDS_CONFLICTS_WITH_COLLISION`).
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
            let att = cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "sec".into(),
            };
            let n_cf = engine
                .insert_node_attested(
                    &cortex_core::NewNode {
                        uid: "ADR-CF-TGT".into(),
                        namespace: ns.clone(),
                        node_type: NodeType::Decision,
                        title: "Conflicting Target".into(),
                        body: "Conflicting policy.".into(),
                        reversibility: cortex_core::Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(cortex_core::Sensitivity::Shareable),
                        model_id: None,
                        valid_from: "2026-12-22T10:00:00Z".into(),
                        origin_trace_id: None,
                        review_horizon_days: Some(90),
                        created_at: "2026-12-22T10:00:00Z".into(),
                    },
                    &att,
                )
                .unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let n_by = cortex_core::db::nodes::get_node_by_namespace_and_uid(&conn, &ns, "ADR-0012")
                .unwrap()
                .unwrap();
            let _ = cortex_core::conflicts_ops::upsert_conflict_edge_active_in_tx(
                &conn,
                &ns,
                &n_by,
                &n_cf,
                "2026-12-22T10:06:00Z",
                "active conflict",
            )
            .unwrap();
        }
        let rc_cf_conflict = cmd_adr_amend_verified(
            AdrAmendParams {
                old_uid: "ADR-CF-TGT".into(),
                by_uid: "ADR-0012".into(),
                file: None,
                reason: None,
                signer: Some("sec".into()),
                sign_key: Some(sec_k),
                workspace: Some(ws.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            |_, _| Ok("tty_pin_verified".into()),
        );
        assert_eq!(
            rc_cf_conflict,
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        let _ = fs::remove_dir_all(&base);
    }
}
