//! Dedicated orchestrator for `cortex adr stamp --staged [--db <PATH> | --no-db]`
//! (`ADR-20261225-3CBE7C`).
//!
//! - Default (`no_db == false`): full human seal against `$CORTEX_HOME/cortex.sqlite` (or explicit
//!   `--db <PATH>`) with DB-before-Markdown commit ordering (`SQLite + ADR_SYNC_* -> snapshot +
//!   daemon WAL notify -> atomic O_NOFOLLOW Markdown write + git add -> ADR_STAMP`).
//! - Explicit `--no-db` (`StatelessZeroDb`): strictly `0` SQLite opens (including `events.sqlite`),
//!   `0` `.git/cortex/` writes, and full policy parity with `verify_local_human_verified_adr`.

#![forbid(unsafe_code)]

use super::adr_cmd::{notify_running_daemon_wal_sync, resolve_audit_events_db_if_available};
use super::adr_review_card::{GovernanceDigestBinding, PreStampStagedEntry};
use super::adr_review_helpers::warn_if_restamped_uids_in_ledger;
use super::adr_stamp_preflight::{
    StampPresealOutcome, preflight_and_lint_staged_adrs, run_stamp_preseal_gate,
};
use super::adr_sync::{AdrSyncOutcome, sync_and_approve_locally_stamped_adr_from_raw};
use super::adr_sync_guard::CollisionVerdict;
use super::common::{
    is_canonical_default_cortex_db, open_local_cli_engine, open_local_cli_engine_in_cortex_home,
    resolve_workspace_namespace, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
    validate_explicit_sqlite_path,
};
use super::governance::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    resolve_events_db_path_for_conn,
};
use crate::adr::{
    StampBatchWriteError, StampedAdrWithDoc, prepare_stamped_adr_batch_with_sig,
    stamp_verified_adr_batch_with_sig, validate_signing_key_nofollow,
    write_and_stage_stamped_adr_batch,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::{
    MaintainersRegistry, NodeType, PolicyLockfile, Reversibility, effective_quorum_floor,
    verify_no_symlink_chain_full, verify_policy_lock_nofollow,
};
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn canonical_for_tamper_str(msg: &str) -> CanonicalExitCode {
    if msg.contains("POLICY_TAMPER_DETECTED") {
        CanonicalExitCode::PolicyTamperDetected
    } else {
        CanonicalExitCode::ShallowRepoOrUsage
    }
}

fn exit_for_tamper_str(msg: &str) -> ExitCode {
    ExitCode::from(canonical_for_tamper_str(msg))
}

fn canonical_for_io(err: &io::Error) -> CanonicalExitCode {
    if err.kind() == io::ErrorKind::PermissionDenied
        || err.raw_os_error() == Some(libc::ELOOP)
        || err.to_string().contains("POLICY_TAMPER_DETECTED")
    {
        CanonicalExitCode::PolicyTamperDetected
    } else {
        CanonicalExitCode::ShallowRepoOrUsage
    }
}

fn exit_for_io(err: &io::Error) -> ExitCode {
    ExitCode::from(canonical_for_io(err))
}

fn canonical_from_exit(code: ExitCode, msg: &str) -> CanonicalExitCode {
    if code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected) {
        CanonicalExitCode::PolicyTamperDetected
    } else if code == ExitCode::from(CanonicalExitCode::CiViolation) {
        CanonicalExitCode::CiViolation
    } else if code == ExitCode::from(CanonicalExitCode::SandboxUnavailable) {
        CanonicalExitCode::SandboxUnavailable
    } else {
        canonical_for_tamper_str(msg)
    }
}

fn emit_stamp_error(
    emit_json: bool,
    code: CanonicalExitCode,
    msg: &str,
    extra: Option<serde_json::Map<String, serde_json::Value>>,
) -> ExitCode {
    if emit_json {
        crate::fmt::emit_cli_json_error_with_fields(code, None, msg, extra);
    }
    eprintln!("{msg}");
    ExitCode::from(code)
}

fn sync_outcome_str(outcome: AdrSyncOutcome) -> &'static str {
    match outcome {
        AdrSyncOutcome::Promoted => "promoted",
        AdrSyncOutcome::Refreshed => "refreshed",
        AdrSyncOutcome::Unchanged => "unchanged",
        AdrSyncOutcome::PendingQuorum => "pending_quorum",
        AdrSyncOutcome::DowngradedPendingQuorum => "downgraded_pending_quorum",
    }
}

pub(super) struct AdrStampCliArgs {
    pub(super) staged: bool,
    pub(super) signer: Option<String>,
    pub(super) sign_key: Option<PathBuf>,
    pub(super) allow_restamp: bool,
    pub(super) no_db: bool,
    pub(super) workspace: Option<PathBuf>,
    pub(super) explicit_db: Option<PathBuf>,
    pub(super) json: bool,
}

fn validate_regular_db_target_nofollow(path: &Path, label: &str) -> Result<(), String> {
    verify_no_symlink_chain_full(path)?;
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} target `{}` is not a regular file",
            path.display()
        ));
    }
    Ok(())
}

fn format_shell_paths(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| {
            if p.is_empty()
                || p.bytes().any(|b| {
                    !b.is_ascii_alphanumeric() && !matches!(b, b'/' | b'.' | b'-' | b'_' | b'@')
                })
            {
                format!("'{}'", p.replace('\'', "'\\''"))
            } else {
                p.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn preflight_stamp_db_and_events_nofollow(
    target_db: &Path,
) -> Result<Option<PathBuf>, (ExitCode, String)> {
    validate_regular_db_target_nofollow(target_db, "database")
        .map_err(|msg| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg))?;
    let preflight_events_db = resolve_audit_events_db_if_available(Some(target_db));
    if let Some(ref ev) = preflight_events_db {
        validate_regular_db_target_nofollow(ev, "audit ledger")
            .map_err(|msg| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg))?;
    }
    Ok(preflight_events_db)
}

pub(super) fn resolve_stamp_target_db(explicit_db: Option<&Path>) -> Result<PathBuf, (ExitCode, String)> {
    match explicit_db {
        Some(p) => {
            validate_explicit_sqlite_path(p, "database")
                .map_err(|m| (exit_for_tamper_str(&m), format!("cortex adr stamp --staged aborted: {m}")))?;
            Ok(p.to_path_buf())
        }
        None => try_resolve_cortex_home_dir()
            .map(|h| h.join("cortex.sqlite"))
            .map_err(|m| (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), format!("cortex adr stamp --staged aborted: {m}"))),
    }
}

pub(super) fn enforce_solo_db_verdict_quorum(
    entries: &[PreStampStagedEntry],
    verdicts: &[CollisionVerdict],
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
) -> Result<(), (ExitCode, String)> {
    if reg_opt.is_some() {
        return Ok(());
    }
    let Some(lock) = policy_lock_opt else {
        return Ok(());
    };
    for (entry, verdict) in entries.iter().zip(verdicts.iter()) {
        let db_high_risk = match verdict {
            CollisionVerdict::RestampHumanVerified { .. } => true,
            CollisionVerdict::ExistingHumanVerifiedUnchanged(existing)
            | CollisionVerdict::PromoteProvisional(existing) => {
                existing.reversibility == Reversibility::OneWayDoor
                    || existing.node_type == NodeType::Axiom
                    || existing.epistemic_status == cortex_core::EpistemicStatus::Constitutional
            }
            CollisionVerdict::InsertNew => false,
        };
        let floor = effective_quorum_floor(&lock.effective_controls, db_high_risk);
        if floor > 1 {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {floor} > 1 for existing ADR `{}` but `_genesis/maintainers.toml` is absent",
                    entry.snapshot.uid
                ),
            ));
        }
    }
    Ok(())
}

fn validate_stamp_policy_prerequisites(
    entries: &[PreStampStagedEntry],
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    no_db: bool,
    now_iso: &str,
) -> Result<(), (ExitCode, String)> {
    let tamper = |m: String| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m);
    let has_sign_key = sign_key.is_some();
    ensure_registry_has_active_maintainers(reg_opt, now_iso).map_err(tamper)?;
    let signer_trimmed = signer.map(str::trim).filter(|s| !s.is_empty());
    if signer.is_some() && signer_trimmed.is_none() {
        return Err(tamper(
            "POLICY_TAMPER_DETECTED: `--signer` must not be empty or whitespace".to_string(),
        ));
    }

    match reg_opt {
        None => {
            if has_sign_key || signer_trimmed.is_some() {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `--signer`/`--sign-key` cannot be used when `_genesis/maintainers.toml` is absent".to_string(),
                ));
            }
            if let Some(lock) = policy_lock_opt {
                for entry in entries {
                    let floor = effective_quorum_floor(
                        &lock.effective_controls,
                        entry.is_high_risk_frontmatter,
                    );
                    if floor > 1 {
                        return Err(tamper(format!(
                            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {floor} > 1 for `{}` but `_genesis/maintainers.toml` is absent",
                            entry.snapshot.uid
                        )));
                    }
                }
            }
        }
        Some(reg) => {
            if no_db && (signer_trimmed.is_none() || !has_sign_key) {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; `cortex adr stamp --staged --no-db` requires `--signer <ID> --sign-key <PATH>`".to_string(),
                ));
            }
            if signer_trimmed.is_some() != has_sign_key {
                return Err(tamper(
                    "POLICY_TAMPER_DETECTED: `--signer` and `--sign-key` must be supplied together when `_genesis/maintainers.toml` is active".to_string(),
                ));
            }
            if let Some(s_id) = signer_trimmed {
                let Some(maint) = reg.maintainers.iter().find(|m| m.id == s_id) else {
                    return Err(tamper(format!(
                        "POLICY_TAMPER_DETECTED: unknown maintainer `{s_id}` in `_genesis/maintainers.toml`"
                    )));
                };
                if !maint.is_active_at(now_iso) {
                    return Err(tamper(format!(
                        "POLICY_TAMPER_DETECTED: maintainer `{s_id}` is revoked at `{now_iso}`"
                    )));
                }
            }
            if let Some(key_path) = sign_key {
                validate_signing_key_nofollow(key_path).map_err(|e| {
                    (
                        exit_for_io(&e),
                        format!("cortex adr stamp --staged aborted: invalid `--sign-key`: {e}"),
                    )
                })?;
            }
            if !no_db && signer_trimmed.is_none() {
                for entry in entries {
                    if !entry.has_verified_team_approver {
                        return Err(tamper(format!(
                            "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; staged ADR `{}` (`{}`) carries no current-digest verified maintainer approval signature — re-run with `--signer <ID> --sign-key <PATH>`",
                            entry.snapshot.uid, entry.raw_item.relative_path
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn run_adr_stamp_cli(args: AdrStampCliArgs) -> ExitCode {
    let emit_json = args.json;
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr stamp")
    {
        return emit_stamp_error(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg, None);
    }
    if !args.staged && args.no_db {
        return emit_stamp_error(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            "cortex adr stamp --no-db requires `--staged` (`cortex adr stamp --staged --no-db`)",
            None,
        );
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            return emit_stamp_error(emit_json, CanonicalExitCode::ShallowRepoOrUsage, &e, None);
        }
    };

    // Fail closed (`EXIT 78`) on ANY `policy.lock.json` or `_genesis/maintainers.toml`
    // tamper/parse error BEFORE mutating staged Markdown files or opening SQLite.
    let policy_lock_opt: Option<PolicyLockfile> = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            return emit_stamp_error(
                emit_json,
                CanonicalExitCode::PolicyTamperDetected,
                &msg,
                None,
            );
        }
    };
    let (reg_opt, maint_blake3): (Option<MaintainersRegistry>, Option<[u8; 32]>) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                let msg = format!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                );
                return emit_stamp_error(
                    emit_json,
                    CanonicalExitCode::PolicyTamperDetected,
                    &msg,
                    None,
                );
            }
        };
    let gov_binding =
        GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);
    let now_iso = monotonic_iso8601_utc();

    // Preflight & lint staged ADR files with ZERO DB opens or disk writes.
    let preflight_entries = match preflight_and_lint_staged_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    ) {
        Ok(items) => items,
        Err((code, msg)) => {
            return emit_stamp_error(emit_json, canonical_from_exit(code, &msg), &msg, None);
        }
    };

    if let Err((code, msg)) = validate_stamp_policy_prerequisites(
        &preflight_entries,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        args.signer.as_deref(),
        args.sign_key.as_deref(),
        args.no_db,
        &now_iso,
    ) {
        return emit_stamp_error(emit_json, canonical_from_exit(code, &msg), &msg, None);
    }

    let preseal = match run_stamp_preseal_gate(
        &ws,
        args.no_db,
        args.explicit_db.as_deref(),
        preflight_entries,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &gov_binding,
        args.signer.as_deref(),
        args.allow_restamp,
        &now_iso,
    ) {
        Ok(res) => res,
        Err((code, msg)) => {
            return emit_stamp_error(emit_json, canonical_from_exit(code, &msg), &msg, None);
        }
    };

    match preseal {
        StampPresealOutcome::StatelessNoDb(raw_items) => execute_stamp_no_db(
            &ws,
            &raw_items,
            &now_iso,
            args.signer.as_deref(),
            args.sign_key.as_deref(),
            args.allow_restamp,
            emit_json,
        ),
        StampPresealOutcome::DbSync {
            verified_channel,
            target_db,
            items,
        } => execute_stamp_db_sync(
            &ws,
            StampDbSyncRequest {
                explicit_db: args.explicit_db,
                target_db,
                items,
                verified_channel,
                now_iso,
                signer: args.signer,
                sign_key: args.sign_key,
                allow_restamp: args.allow_restamp,
                emit_json,
            },
            reg_opt.as_ref(),
            policy_lock_opt.as_ref(),
        ),
    }
}

struct StampDbSyncRequest {
    explicit_db: Option<PathBuf>,
    target_db: PathBuf,
    items: Vec<crate::adr::StagedAdrRawItem>,
    verified_channel: String,
    now_iso: String,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    allow_restamp: bool,
    emit_json: bool,
}

fn execute_stamp_no_db(
    ws: &Path,
    raw_items: &[crate::adr::StagedAdrRawItem],
    now_iso: &str,
    signer: Option<&str>,
    sign_key: Option<&Path>,
    allow_restamp: bool,
    emit_json: bool,
) -> ExitCode {
    let stamped_docs =
        match stamp_verified_adr_batch_with_sig(ws, raw_items, now_iso, signer, sign_key) {
            Ok(docs) => docs,
            Err(e) => {
                let msg = format!("cortex adr stamp --staged --no-db aborted: {e}");
                return emit_stamp_error(emit_json, canonical_for_io(&e), &msg, None);
            }
        };
    if allow_restamp {
        let uids: Vec<String> = stamped_docs.iter().map(|d| d.item.uid.clone()).collect();
        warn_if_restamped_uids_in_ledger(ws, &uids);
    }
    let no_db_note = "note: --no-db skipped SQLite sync; online cortex serve recall will not see these ADR(s) until synced via `cortex adr stamp --staged` (without --no-db).";
    eprintln!("{no_db_note}");
    if emit_json {
        let stamped: Vec<serde_json::Value> = stamped_docs
            .iter()
            .map(|d| {
                json!({
                    "uid": d.item.uid,
                    "relative_path": d.item.relative_path,
                    "body_blake3": d.item.body_blake3,
                    "sync_outcome": serde_json::Value::Null,
                })
            })
            .collect();
        crate::fmt::print_json(&json!({
            "ok": true,
            "status": "ok",
            "mode": "no_db",
            "stamped_count": stamped_docs.len(),
            "signed": sign_key.is_some(),
            "signer": signer.map(str::trim).filter(|s| !s.is_empty()),
            "db_synced": false,
            "stamped": stamped,
            "pending_quorum_uids": Vec::<String>::new(),
            "downgraded_pending_quorum_uids": Vec::<String>::new(),
            "warnings": [no_db_note],
        }));
    } else {
        println!(
            "cortex adr stamp --staged --no-db: stamped {} ADR file(s) (SQLite not synced)",
            stamped_docs.len()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn verify_preserved_team_approve_sigs(
    prepared: &[crate::adr::StampedAdrWithDoc],
    reg_opt: Option<&MaintainersRegistry>,
    sign_key: Option<&Path>,
) -> Result<(), String> {
    if reg_opt.is_none() || sign_key.is_some() {
        return Ok(());
    }
    for entry in prepared {
        let has_preserved_approve = cortex_core::parse_markdown_adr(&entry.rendered_doc)
            .ok()
            .is_some_and(|p| {
                p.frontmatter
                    .cortex_sigs
                    .iter()
                    .any(|s| s.decision == cortex_core::SignatureDecision::Approve)
                    || p.frontmatter
                        .cortex_sig
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
            });
        if !has_preserved_approve {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is active; stamping `{}` (`{}`) without `--signer`/`--sign-key` did not preserve any maintainer approval signature — re-run with `--signer <ID> --sign-key <PATH>`",
                entry.item.uid, entry.item.relative_path
            ));
        }
    }
    Ok(())
}

fn handle_stamp_write_error(err: StampBatchWriteError, emit_json: bool) -> ExitCode {
    let msg = format!("cortex adr stamp --staged aborted: {err}");
    let code = canonical_for_io(err.io_error());
    let mut extra = serde_json::Map::new();
    match &err {
        StampBatchWriteError::WriteFailed {
            written_paths,
            failed_path,
            ..
        } => {
            extra.insert("written_paths".to_string(), json!(written_paths));
            extra.insert("failed_path".to_string(), json!(failed_path));
            let hint = if !written_paths.is_empty() {
                format!(
                    "SQLite was updated and earlier file(s) were stamped on disk but not yet staged; run `git add {}`, resolve `{failed_path}`, and re-run with the exact original flags.",
                    format_shell_paths(written_paths)
                )
            } else {
                format!(
                    "SQLite was updated before `{failed_path}` could be written; resolve the disk error and re-run with the exact original flags."
                )
            };
            extra.insert("hint".to_string(), json!(hint));
            eprintln!("note: {hint}");
        }
        StampBatchWriteError::GitAddFailed { written_paths, .. } => {
            extra.insert("written_paths".to_string(), json!(written_paths));
            let hint = format!(
                "SQLite is synced and the ADR file(s) are already stamped on disk; run `git add {}` directly (no re-stamp needed).",
                format_shell_paths(written_paths)
            );
            extra.insert("hint".to_string(), json!(hint));
            eprintln!("note: {hint}");
        }
    }
    emit_stamp_error(emit_json, code, &msg, Some(extra))
}

fn emit_stamp_db_sync_output(
    prepared: &[crate::adr::StampedAdrWithDoc],
    outcomes: &[(String, AdrSyncOutcome)],
    signer: Option<&str>,
    signed: bool,
    emit_json: bool,
) {
    let pending: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| *o == AdrSyncOutcome::PendingQuorum)
        .map(|(u, _)| u.as_str())
        .collect();
    let downgraded: Vec<&str> = outcomes
        .iter()
        .filter(|(_, o)| *o == AdrSyncOutcome::DowngradedPendingQuorum)
        .map(|(u, _)| u.as_str())
        .collect();
    let mut warnings = Vec::new();
    if !pending.is_empty() {
        let msg = format!(
            "note: staged PROVISIONAL in SQLite awaiting maintainer SSHSIG quorum: {}",
            pending.join(", ")
        );
        eprintln!("{msg}");
        warnings.push(msg);
    }
    if !downgraded.is_empty() {
        let msg = format!(
            "note: H8 downgraded to PROVISIONAL in SQLite awaiting maintainer SSHSIG quorum: {}",
            downgraded.join(", ")
        );
        eprintln!("{msg}");
        warnings.push(msg);
    }
    if emit_json {
        let stamped: Vec<serde_json::Value> = prepared
            .iter()
            .zip(outcomes.iter())
            .map(|(entry, (_, outcome))| {
                json!({
                    "uid": entry.item.uid,
                    "relative_path": entry.item.relative_path,
                    "body_blake3": entry.item.body_blake3,
                    "sync_outcome": sync_outcome_str(*outcome),
                })
            })
            .collect();
        crate::fmt::print_json(&json!({
            "ok": true,
            "status": "ok",
            "mode": "db_sync",
            "stamped_count": prepared.len(),
            "signed": signed,
            "signer": signer.map(str::trim).filter(|s| !s.is_empty()),
            "db_synced": true,
            "stamped": stamped,
            "pending_quorum_uids": pending,
            "downgraded_pending_quorum_uids": downgraded,
            "warnings": warnings,
        }));
    } else {
        println!(
            "cortex adr stamp --staged: stamped {} ADR file(s)",
            prepared.len()
        );
    }
}

struct BatchPass2Context<'a> {
    ws: &'a Path,
    ws_ns: &'a str,
    reg_opt: Option<&'a MaintainersRegistry>,
    policy_lock_opt: Option<&'a PolicyLockfile>,
    now_iso: &'a str,
}

fn sync_batch_pass2_links(
    engine: &cortex_core::CortexEngine,
    ctx: &BatchPass2Context<'_>,
    prepared: &[StampedAdrWithDoc],
    outcomes: &[(String, AdrSyncOutcome)],
) {
    if prepared.len() <= 1 {
        return;
    }
    let Ok(conn) = engine.cortex_pool().acquire() else {
        return;
    };
    for (entry, (_, outcome)) in prepared.iter().zip(outcomes.iter()) {
        if !matches!(
            outcome,
            AdrSyncOutcome::Promoted | AdrSyncOutcome::Refreshed | AdrSyncOutcome::Unchanged
        ) {
            continue;
        }
        let Ok(parsed) = cortex_core::parse_markdown_adr(&entry.rendered_doc) else {
            continue;
        };
        let fm = &parsed.frontmatter;
        if fm.supersedes.is_empty() && fm.amends.is_empty() && fm.depends_on.is_empty() {
            continue;
        }
        let Ok(Some(node)) =
            cortex_core::db::get_node_by_namespace_and_uid(&conn, ctx.ws_ns, &entry.item.uid)
        else {
            continue;
        };
        let md_full_path = ctx.ws.join(&entry.item.relative_path);
        let Ok(incoming) = crate::commands::adr_sync_guard::build_incoming_adr_snapshot(
            &entry.rendered_doc,
            &md_full_path,
            Some(&entry.item.uid),
            true,
        ) else {
            continue;
        };
        let (approvers, vetoers) = if let Some(reg) = ctx.reg_opt {
            let bound = cortex_core::adr_frontmatter_signing_digest(fm, &entry.item.body_blake3);
            let (is_high_risk, is_constitutional) =
                crate::commands::adr_sync_guard::classify_adr_risk_flags(
                    fm.node_type.unwrap_or(cortex_core::NodeType::Decision),
                    incoming.reversibility.unwrap_or(cortex_core::Reversibility::OneWayDoor),
                    &incoming.risk_tags,
                    Some((node.node_type, node.reversibility)),
                );
            let target = cortex_core::DecisionScopeTarget {
                path_globs: &incoming.path_globs,
                risk_tags: &incoming.risk_tags,
                is_high_risk,
                is_constitutional,
            };
            let lock_quorum = ctx
                .policy_lock_opt
                .map(|l| cortex_core::effective_quorum_floor(&l.effective_controls, is_high_risk))
                .unwrap_or(1);
            let audit = cortex_core::verify_adr_signatures_against_policy(
                reg,
                &entry.item.uid,
                &bound,
                fm.cortex_sig.as_deref(),
                fm.cortex_signer.as_deref(),
                &fm.cortex_sigs,
                &target,
                lock_quorum,
                ctx.now_iso,
            );
            (
                audit.verified_approvers.into_iter().collect::<Vec<_>>(),
                audit.verified_vetoers.into_iter().collect::<Vec<_>>(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let _ = crate::commands::adr_sync_guard::sync_adr_links_and_meta_post_commit(
            &conn,
            engine,
            &node,
            fm,
            &incoming,
            ctx.reg_opt,
            ctx.policy_lock_opt,
            &approvers,
            &vetoers,
            ctx.now_iso,
        );
    }
}

fn execute_stamp_db_sync(
    ws: &Path,
    req: StampDbSyncRequest,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
) -> ExitCode {
    let emit_json = req.emit_json;
    let prepared = match prepare_stamped_adr_batch_with_sig(
        &req.items,
        &req.now_iso,
        req.signer.as_deref(),
        req.sign_key.as_deref(),
    ) {
        Ok(docs) => docs,
        Err(e) => {
            let msg = format!("cortex adr stamp --staged aborted: {e}");
            return emit_stamp_error(emit_json, canonical_for_io(&e), &msg, None);
        }
    };

    if let Err(msg) = verify_preserved_team_approve_sigs(&prepared, reg_opt, req.sign_key.as_deref())
    {
        return emit_stamp_error(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg, None);
    }

    let preflight_events_db = match preflight_stamp_db_and_events_nofollow(&req.target_db) {
        Ok(ev) => ev,
        Err((code, msg)) => {
            return emit_stamp_error(emit_json, canonical_from_exit(code, &msg), &msg, None);
        }
    };

    let ws_ns = resolve_workspace_namespace(ws, None);
    let notify_default_daemon = is_canonical_default_cortex_db(&req.target_db);
    let engine = match req.explicit_db {
        Some(p) => open_local_cli_engine(Some(p)),
        None => open_local_cli_engine_in_cortex_home(req.target_db.parent(), None, None),
    };
    let engine = match engine {
        Ok(eng) => eng,
        Err(e) => {
            let msg = format!("cortex adr stamp --staged aborted: {e}");
            return emit_stamp_error(emit_json, canonical_for_tamper_str(&e), &msg, None);
        }
    };

    let audit_events_db = engine
        .cortex_pool()
        .acquire()
        .ok()
        .and_then(|c| resolve_events_db_path_for_conn(&c))
        .or(preflight_events_db);
    if let Some(ref ev) = audit_events_db
        && let Err(msg) = validate_regular_db_target_nofollow(ev, "audit ledger")
    {
        return emit_stamp_error(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg, None);
    }

    // Commit SQLite sync per file BEFORE mutating staged Markdown on disk.
    let mut outcomes: Vec<(String, AdrSyncOutcome)> = Vec::with_capacity(prepared.len());
    for entry in &prepared {
        let md_full_path = ws.join(&entry.item.relative_path);
        match sync_and_approve_locally_stamped_adr_from_raw(
            &engine,
            &md_full_path,
            &entry.rendered_doc,
            &entry.item.uid,
            &ws_ns,
            &req.now_iso,
            &req.verified_channel,
            reg_opt,
            policy_lock_opt,
            req.allow_restamp,
        ) {
            Ok(outcome) => outcomes.push((entry.item.uid.clone(), outcome)),
            Err(e) => {
                let msg = format!("cortex adr stamp --staged sync failed for {}: {e}", entry.item.uid);
                let mut extra = serde_json::Map::new();
                if !outcomes.is_empty() {
                    if let Err(se) = engine.persist_snapshot() {
                        eprintln!("WARN: failed persisting snapshot.bin after partial sync: {se}");
                    }
                    drop(engine);
                    if notify_default_daemon {
                        notify_running_daemon_wal_sync(ws);
                    }
                    let committed: Vec<&str> = outcomes.iter().map(|(u, _)| u.as_str()).collect();
                    let hint = format!(
                        "earlier ADR(s) already committed to SQLite ({}) with zero Markdown files written; fix or unstage `{}` and re-run with the original flags to complete disk stamping.",
                        committed.join(", "),
                        entry.item.relative_path
                    );
                    extra.insert("committed_uids".to_string(), json!(committed));
                    extra.insert("hint".to_string(), json!(hint));
                    eprintln!("note: {hint}");
                }
                return emit_stamp_error(
                    emit_json,
                    canonical_for_tamper_str(&e),
                    &msg,
                    (!extra.is_empty()).then_some(extra),
                );
            }
        }
    }

    let pass2_ctx = BatchPass2Context {
        ws,
        ws_ns: &ws_ns,
        reg_opt,
        policy_lock_opt,
        now_iso: &req.now_iso,
    };
    sync_batch_pass2_links(&engine, &pass2_ctx, &prepared, &outcomes);

    // Persist snapshot, release SQLite handles, and notify live daemon WAL.
    if let Err(e) = engine.persist_snapshot() {
        eprintln!("WARN: failed persisting snapshot.bin: {e}");
    }
    drop(engine);
    if notify_default_daemon {
        notify_running_daemon_wal_sync(ws);
    }

    // Atomically write all stamped Markdown files, then `git add` all written paths.
    if let Err(err) = write_and_stage_stamped_adr_batch(ws, &prepared) {
        return handle_stamp_write_error(err, emit_json);
    }

    // Record `ADR_STAMP` audit entries only after disk stamping + staging succeed.
    let actor = if req.sign_key.is_some() {
        req.signer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local_human_cli")
    } else {
        "local_human_cli"
    };
    for entry in &prepared {
        if let Err(e) = append_governance_audit_entry(
            audit_events_db.as_deref(),
            actor,
            "ADR_STAMP",
            Some(&entry.item.uid),
            &ws_ns,
            json!({
                "relative_path": entry.item.relative_path,
                "body_blake3": entry.item.body_blake3,
                "signed": req.sign_key.is_some(),
            }),
            &req.now_iso,
        ) {
            return emit_stamp_error(emit_json, CanonicalExitCode::PolicyTamperDetected, &e, None);
        }
    }

    if req.allow_restamp {
        let uids: Vec<String> = prepared.iter().map(|d| d.item.uid.clone()).collect();
        warn_if_restamped_uids_in_ledger(ws, &uids);
    }

    emit_stamp_db_sync_output(
        &prepared,
        &outcomes,
        req.signer.as_deref(),
        req.sign_key.is_some(),
        emit_json,
    );
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
#[path = "adr_stamp_cmd_tests.rs"]
mod tests;
