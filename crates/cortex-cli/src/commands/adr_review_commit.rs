//! SQLite, RCU, `_cortex/adr_lifecycle.json`, solo host-pin, and audit-ledger commit path
//! for `cortex adr review`.

#![forbid(unsafe_code)]

use super::adr_cmd::{
    lookup_ws_node_or_bola, resolve_audit_events_db_if_available, short_nonce_hex,
};
use super::adr_review_cmd::{ReviewMode, tamper_err, usage_err};
use super::adr_review_helpers::BackingAdrRecord;
use super::adr_supersede_link::{RevokeApproval, RevokeTxRequest, execute_atomic_revoke_tx};
use super::common::resolve_workspace_namespace;
use super::governance::append_governance_audit_entry;
use crate::exit_codes::CanonicalExitCode;
use crate::serve::monotonic_iso8601_after;
use cortex_core::adr_lifecycle::solo_pin::write_solo_lifecycle_pin;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleStatus, AdrRevocationKind, serialize_adr_lifecycle_ledger,
    write_adr_lifecycle_ledger_atomic_nofollow,
};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::util::next_monotonic_iso;
use cortex_core::db::adr_epistemic_ops::upsert_adr_epistemic_lifecycle;
use cortex_core::db::nodes::{get_node_by_namespace_and_uid, request_hitl_mutation_for_namespace};
use cortex_core::md_sync_lifecycle::{
    VerifiedLifecycleMatch, apply_verified_lifecycle_deprecation, apply_verified_lifecycle_veto_h8,
};
use cortex_core::{
    EpistemicStatus, HitlAction, NodeType, StageStatus, build_canonical_adr_stored_body,
};
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub(super) struct CandidateEntryInput<'a> {
    pub mode: ReviewMode,
    pub uid: &'a str,
    pub bound_digest: &'a str,
    pub existing_entry_opt: Option<&'a AdrLifecycleEntry>,
    pub ledger_is_deprecated: bool,
    pub db_is_deprecated: bool,
    pub eligible_for_git_ledger: bool,
    pub current_contest_status: AdrContestStatus,
    pub current_contest_reason: Option<&'a str>,
    pub current_last_reviewed: Option<&'a str>,
    pub clean_reason: Option<&'a str>,
    pub clean_superseded_by: Option<&'a str>,
    pub requested_kind: Option<AdrRevocationKind>,
    pub now_iso: &'a str,
}

pub(super) fn build_candidate_lifecycle_entry(
    input: &CandidateEntryInput<'_>,
) -> Result<AdrLifecycleEntry, (CanonicalExitCode, String)> {
    // Post-deprecation immutability applies once `_cortex/adr_lifecycle.json` already carries a
    // `Deprecated` entry (or for SQLite-only targets already deprecated in SQLite). When a
    // Git-eligible ADR was deprecated in SQLite (e.g., via `cortex adr revoke`, `cortex approve`,
    // or `H8` veto) but has no `Deprecated` ledger entry yet, allow `cortex adr review --deprecate`
    // to record the initial `Deprecated` ledger entry while still forbidding active-only modes.
    let locked_deprecated =
        input.ledger_is_deprecated || (input.db_is_deprecated && !input.eligible_for_git_ledger);
    if locked_deprecated {
        match input.mode {
            ReviewMode::CoSign => {}
            ReviewMode::Deprecate => {
                let existing_sup = input
                    .existing_entry_opt
                    .and_then(|e| e.superseded_by.as_deref());
                if input.clean_superseded_by.is_none() || existing_sup.is_some() {
                    return Err(usage_err(format!(
                        "cortex adr review: `{}` is already DEPRECATED (only `--co-sign` or attaching an initial `--superseded-by` is permitted)",
                        input.uid
                    )));
                }
                if let (Some(req_k), Some(prev_k)) = (
                    input.requested_kind,
                    input.existing_entry_opt.and_then(|e| e.revocation_kind),
                ) && req_k != prev_k
                {
                    return Err(usage_err(format!(
                        "cortex adr review: cannot mutate immutable revocation_kind `{}` -> `{}` on already-deprecated `{}`",
                        prev_k.as_str(),
                        req_k.as_str(),
                        input.uid
                    )));
                }
                if let (Some(req_r), Some(prev_r)) = (
                    input.clean_reason,
                    input.existing_entry_opt.and_then(|e| e.reason.as_deref()),
                ) && req_r != prev_r
                {
                    return Err(usage_err(format!(
                        "cortex adr review: cannot mutate immutable reason on already-deprecated `{}`",
                        input.uid
                    )));
                }
            }
            _ => {
                return Err(usage_err(format!(
                    "cortex adr review: `{}` is DEPRECATED; `{}` is forbidden on deprecated ADRs",
                    input.uid,
                    input.mode.as_str()
                )));
            }
        }
    } else if input.db_is_deprecated {
        if input.mode != ReviewMode::Deprecate {
            return Err(usage_err(format!(
                "cortex adr review: `{}` is DEPRECATED; `{}` is forbidden on deprecated ADRs",
                input.uid,
                input.mode.as_str()
            )));
        }
    } else {
        match input.mode {
            ReviewMode::Reaffirm if input.current_contest_status == AdrContestStatus::Contested => {
                return Err(usage_err(format!(
                    "cortex adr review: `{}` is currently contested; resolve it via `cortex adr review {} --resolve-contest` before reaffirming",
                    input.uid, input.uid
                )));
            }
            ReviewMode::ResolveContest
                if input.current_contest_status != AdrContestStatus::Contested =>
            {
                return Err(usage_err(format!(
                    "cortex adr review: `{}` is not currently contested (contest_status={})",
                    input.uid,
                    input.current_contest_status.as_str()
                )));
            }
            _ => {}
        }
    }

    if input.mode == ReviewMode::CoSign {
        let existing = input.existing_entry_opt.cloned().ok_or_else(|| {
            usage_err(format!(
                "cortex adr review --co-sign: `{}` has no existing entry in `{ADR_LIFECYCLE_LEDGER_REL_PATH}`",
                input.uid
            ))
        })?;
        if !constant_time_eq(
            existing.target_bound_digest.as_bytes(),
            input.bound_digest.as_bytes(),
        ) {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: `{}` target_bound_digest in ledger does not match current on-disk ADR",
                input.uid
            )));
        }
        return Ok(existing);
    }

    let entry_rev = input
        .existing_entry_opt
        .map_or(1, |e| e.revision.saturating_add(1));
    let updated_at = input
        .existing_entry_opt
        .map(|e| next_monotonic_iso(&e.updated_at, input.now_iso))
        .unwrap_or_else(|| input.now_iso.to_string());
    let entry = match input.mode {
        ReviewMode::Reaffirm => AdrLifecycleEntry {
            revision: entry_rev,
            target_bound_digest: input.bound_digest.to_string(),
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some(updated_at.clone()),
            contest_status: if input.current_contest_status == AdrContestStatus::Resolved {
                AdrContestStatus::Resolved
            } else {
                AdrContestStatus::None
            },
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at,
            signatures: Vec::new(),
        },
        ReviewMode::Contest => AdrLifecycleEntry {
            revision: entry_rev,
            target_bound_digest: input.bound_digest.to_string(),
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: input.current_last_reviewed.map(ToOwned::to_owned),
            contest_status: AdrContestStatus::Contested,
            contest_reason: input.clean_reason.map(ToOwned::to_owned),
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at,
            signatures: Vec::new(),
        },
        ReviewMode::ResolveContest => AdrLifecycleEntry {
            revision: entry_rev,
            target_bound_digest: input.bound_digest.to_string(),
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some(updated_at.clone()),
            contest_status: AdrContestStatus::Resolved,
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: input.clean_reason.map(ToOwned::to_owned),
            updated_at,
            signatures: Vec::new(),
        },
        ReviewMode::Deprecate => {
            if locked_deprecated
                && let Some(prev) = input.existing_entry_opt
            {
                AdrLifecycleEntry {
                    revision: entry_rev,
                    target_bound_digest: prev.target_bound_digest.clone(),
                    status: AdrLifecycleStatus::Deprecated,
                    last_reviewed_at: prev.last_reviewed_at.clone(),
                    contest_status: prev.contest_status,
                    contest_reason: prev.contest_reason.clone(),
                    revocation_kind: prev.revocation_kind,
                    superseded_by: input.clean_superseded_by.map(ToOwned::to_owned),
                    reason: prev.reason.clone(),
                    updated_at,
                    signatures: Vec::new(),
                }
            } else {
                let eff_kind = input.requested_kind.unwrap_or_else(|| {
                    if input.clean_superseded_by.is_some() {
                        AdrRevocationKind::SupersededByEvolution
                    } else {
                        AdrRevocationKind::OutOfScope
                    }
                });
                AdrLifecycleEntry {
                    revision: entry_rev,
                    target_bound_digest: input.bound_digest.to_string(),
                    status: AdrLifecycleStatus::Deprecated,
                    last_reviewed_at: input.current_last_reviewed.map(ToOwned::to_owned),
                    contest_status: input.current_contest_status,
                    contest_reason: input.current_contest_reason.map(ToOwned::to_owned),
                    revocation_kind: Some(eff_kind),
                    superseded_by: input.clean_superseded_by.map(ToOwned::to_owned),
                    reason: input.clean_reason.map(ToOwned::to_owned),
                    updated_at,
                    signatures: Vec::new(),
                }
            }
        }
        ReviewMode::CoSign | ReviewMode::ImportLedger => unreachable!(),
    };
    Ok(entry)
}

pub(super) struct ReviewCommitInput<'a> {
    pub ws: &'a Path,
    pub ro_ns: String,
    pub mode: ReviewMode,
    pub uid: &'a str,
    pub signer: Option<&'a str>,
    pub explicit_db: Option<PathBuf>,
    pub cortex_home: Option<&'a Path>,
    pub is_team_mode: bool,
    pub eligible_for_git_ledger: bool,
    pub awaiting_co_signers: bool,
    pub stage_pending_deprecate: bool,
    pub stateless_cosign: bool,
    pub emit_json: bool,
    pub verified_channel: &'a str,
    pub verified_team_signers: &'a [(String, Option<String>)],
    pub required_quorum: usize,
    pub backing_opt: Option<&'a BackingAdrRecord>,
    pub next_entry: AdrLifecycleEntry,
    pub ledger: AdrLifecycleLedger,
    pub now_iso: &'a str,
}

fn find_pending_deprecate_mutation_in_tx(
    tx: &rusqlite::Transaction<'_>,
    namespace: &str,
    uid: &str,
    rev_seq: i64,
) -> Result<Option<String>, (CanonicalExitCode, String)> {
    tx.query_row(
        "SELECT mutation_id FROM pending_hitl_mutations
         WHERE target_namespace = ?1
           AND target_uid = ?2
           AND target_rev_seq = ?3
           AND status = 'PENDING'
           AND requested_action = 'DEPRECATE'
         ORDER BY created_at DESC LIMIT 1",
        rusqlite::params![namespace, uid, rev_seq],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| usage_err(format!("cortex adr review pending lookup failed: {e}")))
}

fn emit_staged_pending_deprecate_output(
    input: &ReviewCommitInput<'_>,
    uid: &str,
    stage_status: &str,
    mut_id: &str,
    already_staged: bool,
) {
    if input.emit_json {
        crate::fmt::print_json(&json!({
            "ok": true,
            "status": "quorum_pending",
            "mode": input.mode.as_str(),
            "uid": uid,
            "stage_status": stage_status,
            "mutation_id": mut_id,
            "already_staged": already_staged,
            "required_quorum": input.required_quorum,
            "db_synced": true,
            "ledger_written": false,
            "solo_pin_written": false,
        }));
    } else if already_staged {
        println!(
            "QUORUM_PENDING: `{mut_id}` is already staged to deprecate `{uid}` (requires {} approvals); complete via `cortex approve {mut_id} --sign-key <KEY>`",
            input.required_quorum
        );
    } else {
        println!(
            "QUORUM_PENDING: staged `{mut_id}` to deprecate `{uid}` (requires {} approvals); complete via `cortex approve {mut_id} --sign-key <KEY>`",
            input.required_quorum
        );
    }
}

fn stage_pending_sqlite_deprecate(
    input: &ReviewCommitInput<'_>,
) -> Result<(), (CanonicalExitCode, String)> {
    if let Some(by_uid) = input.next_entry.superseded_by.as_deref() {
        return Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: `cortex adr review --deprecate --superseded-by` on a SQLite-only target requires maintainer quorum; stage deprecation without `--superseded-by`, complete via `cortex approve <MUT_ID> --sign-key <KEY>`, then link via `cortex adr supersede {} --by {by_uid} --signer <ID> --sign-key <KEY>`",
            input.uid
        )));
    }
    let audit_events_db = resolve_audit_events_db_if_available(input.explicit_db.as_deref());
    let ws_ns = resolve_workspace_namespace(input.ws, None);
    let db_handle =
        super::common::open_local_cli_sqlite_only(input.explicit_db.clone()).map_err(|e| {
            if e.contains("POLICY_TAMPER_DETECTED") {
                tamper_err(e)
            } else {
                (CanonicalExitCode::SandboxUnavailable, e)
            }
        })?;
    let mut conn = db_handle.pool.acquire().map_err(|e| {
        (
            CanonicalExitCode::SandboxUnavailable,
            format!("DB acquire failed: {e}"),
        )
    })?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| usage_err(format!("cortex adr review failed starting transaction: {e}")))?;
    let existing = if input.backing_opt.is_some() {
        get_node_by_namespace_and_uid(&tx, &ws_ns, input.uid)
            .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?
    } else {
        lookup_ws_node_or_bola(&tx, input.ws, &ws_ns, input.uid).map_err(tamper_err)?
    }
    .ok_or_else(|| {
        usage_err(format!(
            "cortex adr review: `{}` not found in SQLite namespace `{ws_ns}`",
            input.uid
        ))
    })?;
    if existing.epistemic_status == EpistemicStatus::Constitutional
        || existing.node_type == NodeType::Axiom
    {
        return Err(tamper_err(format!(
            "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot mutate CONSTITUTIONAL node `{}`",
            input.uid
        )));
    }
    if existing.epistemic_status != EpistemicStatus::HumanVerified {
        return Err(usage_err(format!(
            "cortex adr review: `{}` must be HUMAN_VERIFIED to deprecate",
            input.uid
        )));
    }
    if existing.stage_status != StageStatus::Active {
        return Err(usage_err(format!(
            "cortex adr review: `{}` is {} and cannot be staged for deprecation",
            input.uid,
            existing.stage_status.as_str()
        )));
    }

    let existing_mut_id =
        find_pending_deprecate_mutation_in_tx(&tx, &existing.namespace, &existing.uid, existing.rev_seq)?;
    let actor = input
        .signer
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local_human_adr_review");
    let dep_reason = input
        .next_entry
        .reason
        .as_deref()
        .unwrap_or("deprecated via cortex adr review");
    let rev_ts = monotonic_iso8601_after(&existing.valid_from);
    let (mut_id, already_staged) = if let Some(prev_id) = existing_mut_id {
        drop(tx);
        drop(conn);
        (prev_id, true)
    } else {
        let fresh_id = format!("HITL-REV-{}", short_nonce_hex());
        request_hitl_mutation_for_namespace(
            &tx,
            &fresh_id,
            &existing.namespace,
            &existing.uid,
            existing.rev_seq,
            HitlAction::Deprecate,
            actor,
            dep_reason,
            &rev_ts,
        )
        .map_err(|e| usage_err(format!("cortex adr review failed staging HITL mutation: {e}")))?;
        tx.commit()
            .map_err(|e| usage_err(format!("cortex adr review commit failed: {e}")))?;
        drop(conn);
        db_handle.checkpoint_and_notify_daemon(input.ws);

        append_governance_audit_entry(
            audit_events_db.as_deref(),
            actor,
            "ADR_REVIEW_DEPRECATE_STAGED",
            Some(&existing.uid),
            &existing.namespace,
            json!({
                "mutation_id": fresh_id,
                "reason": dep_reason,
                "required_quorum": input.required_quorum,
                "verified_initiator": actor,
            }),
            &rev_ts,
        )
        .map_err(tamper_err)?;
        (fresh_id, false)
    };

    emit_staged_pending_deprecate_output(
        input,
        &existing.uid,
        existing.stage_status.as_str(),
        &mut_id,
        already_staged,
    );
    Ok(())
}

fn emit_review_commit_output(
    input: &ReviewCommitInput<'_>,
    db_synced: bool,
    ledger_written: bool,
    solo_pin_written: bool,
) {
    let status_label = if input.awaiting_co_signers {
        "awaiting_co_signers"
    } else if input.stateless_cosign {
        "co_signed"
    } else {
        "applied"
    };
    if input.emit_json {
        crate::fmt::print_json(&json!({
            "ok": true,
            "status": status_label,
            "mode": input.mode.as_str(),
            "uid": input.uid,
            "lifecycle_status": input.next_entry.status.as_str(),
            "contest_status": input.next_entry.contest_status.as_str(),
            "revocation_kind": input.next_entry.revocation_kind.map(|k| k.as_str()),
            "superseded_by": input.next_entry.superseded_by,
            "last_reviewed_at": input.next_entry.last_reviewed_at,
            "ledger_revision": ledger_written.then_some(input.ledger.revision),
            "entry_revision": ledger_written.then_some(input.next_entry.revision),
            "verified_signatures": input.verified_team_signers.len(),
            "required_quorum": input.required_quorum,
            "db_synced": db_synced,
            "ledger_written": ledger_written,
            "solo_pin_written": solo_pin_written,
        }));
    } else if input.awaiting_co_signers {
        println!(
            "AWAITING_CO_SIGNERS: wrote `{}` ({}) to `{ADR_LIFECYCLE_LEDGER_REL_PATH}` ({}/{} signatures); co-sign via `cortex adr review {} --co-sign --signer <ID> --sign-key <KEY>`",
            input.uid,
            input.mode.as_str(),
            input.verified_team_signers.len(),
            input.required_quorum,
            input.uid,
        );
    } else {
        println!(
            "cortex adr review: {} `{}` -> status={} (db_synced={}, ledger_written={}, solo_pin={})",
            input.mode.as_str(),
            input.uid,
            input.next_entry.status.as_str(),
            db_synced,
            ledger_written,
            solo_pin_written
        );
        if !input.eligible_for_git_ledger {
            eprintln!(
                "note: H12 local_only / non-Markdown guard active — updated SQLite only (not written to `{ADR_LIFECYCLE_LEDGER_REL_PATH}`)."
            );
        }
    }
}

pub(super) fn commit_review_transition(
    mut input: ReviewCommitInput<'_>,
) -> Result<(), (CanonicalExitCode, String)> {
    if input.stage_pending_deprecate {
        return stage_pending_sqlite_deprecate(&input);
    }
    // Prepare and validate the candidate ledger (size/entry/revision caps) BEFORE mutating SQLite
    // so a cap violation can never leave SQLite and `_cortex/adr_lifecycle.json` diverged.
    if input.eligible_for_git_ledger {
        if input.mode != ReviewMode::CoSign {
            input.ledger.revision = input.ledger.revision.saturating_add(1);
        }
        input
            .ledger
            .entries
            .insert(input.uid.to_string(), input.next_entry.clone());
        let _ = serialize_adr_lifecycle_ledger(&input.ledger).map_err(|e| {
            usage_err(format!(
                "invalid `{ADR_LIFECYCLE_LEDGER_REL_PATH}` transition: {e}"
            ))
        })?;
    }

    let will_sync_db = !input.awaiting_co_signers && !input.stateless_cosign;
    let mut db_synced = false;
    let audit_events_db = if will_sync_db {
        resolve_audit_events_db_if_available(input.explicit_db.as_deref())
    } else {
        None
    };
    let ws_ns = if will_sync_db {
        resolve_workspace_namespace(input.ws, None)
    } else {
        input.ro_ns.clone()
    };

    if will_sync_db {
        let db_handle = super::common::open_local_cli_sqlite_only(input.explicit_db.clone()).map_err(|e| {
            if e.contains("POLICY_TAMPER_DETECTED") {
                tamper_err(e)
            } else {
                (CanonicalExitCode::SandboxUnavailable, e)
            }
        })?;
        let mut conn = db_handle.pool.acquire().map_err(|e| {
            (
                CanonicalExitCode::SandboxUnavailable,
                format!("DB acquire failed: {e}"),
            )
        })?;
        let model_id = super::common::read_sqlite_meta_model_id(&conn);
        let live_opt = if input.backing_opt.is_some() {
            get_node_by_namespace_and_uid(&conn, &ws_ns, input.uid)
                .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?
        } else {
            lookup_ws_node_or_bola(&conn, input.ws, &ws_ns, input.uid).map_err(tamper_err)?
        };
        if let Some(ref n) = live_opt
            && (n.epistemic_status == EpistemicStatus::Constitutional
                || n.node_type == NodeType::Axiom)
        {
            return Err(tamper_err(format!(
                "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot mutate CONSTITUTIONAL node `{}`",
                input.uid
            )));
        }

        if input.next_entry.status == AdrLifecycleStatus::Deprecated {
            if let Some(backing) = input.backing_opt
                && backing.is_policy_vetoed
                && !backing.git_vetoer_sigs.is_empty()
            {
                let stored_body = build_canonical_adr_stored_body(
                    &backing.parsed_body,
                    &backing.path_globs,
                    &backing.risk_tags,
                );
                let vf = backing
                    .valid_from
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(input.now_iso);
                let signers_set: BTreeSet<String> = if !input.verified_team_signers.is_empty() {
                    input
                        .verified_team_signers
                        .iter()
                        .map(|(id, _)| id.clone())
                        .collect()
                } else {
                    BTreeSet::from(["local_human_cli".to_string()])
                };
                let matched = VerifiedLifecycleMatch {
                    entry: input.next_entry.clone(),
                    verified_signers: signers_set,
                    channel: if input.is_team_mode {
                        "maintainer_lifecycle_sshsig"
                    } else {
                        "local_human_tty"
                    },
                };
                let _ = apply_verified_lifecycle_veto_h8(
                    &mut conn,
                    None,
                    &ws_ns,
                    input.uid,
                    &backing.title,
                    &stored_body,
                    NodeType::Decision,
                    backing.reversibility,
                    Some(backing.sensitivity),
                    vf,
                    backing.review_horizon_days.unwrap_or(180).max(1),
                    &model_id,
                    &matched,
                    &backing.git_vetoer_sigs,
                    input.now_iso,
                    audit_events_db.as_deref(),
                )
                .map_err(|e| usage_err(format!("H8 veto deprecation sync failed: {e}")))?;
                db_synced = true;
            } else if let Some(ref existing) = live_opt {
                if existing.epistemic_status != EpistemicStatus::HumanVerified {
                    return Err(usage_err(format!(
                        "cortex adr review: `{}` must be HUMAN_VERIFIED to deprecate",
                        input.uid
                    )));
                }
                let mut_id = format!("HITL-REV-{}", short_nonce_hex());
                let approvals: Vec<RevokeApproval<'_>> = if !input.verified_team_signers.is_empty()
                {
                    input
                        .verified_team_signers
                        .iter()
                        .map(|(id, sig)| RevokeApproval {
                            reviewer_id: id.as_str(),
                            channel: "maintainer_lifecycle_sshsig",
                            signature: sig.as_deref(),
                        })
                        .collect()
                } else {
                    vec![RevokeApproval {
                        reviewer_id: "local_human_cli",
                        channel: input.verified_channel,
                        signature: None,
                    }]
                };
                let actor = input
                    .signer
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("local_human_adr_review");
                let dep_reason = input
                    .next_entry
                    .reason
                    .as_deref()
                    .unwrap_or("deprecated via cortex adr review");
                let outcome = execute_atomic_revoke_tx(
                    &mut conn,
                    &RevokeTxRequest {
                        namespace: &existing.namespace,
                        target_uid: &existing.uid,
                        superseded_by_uid: input.next_entry.superseded_by.as_deref(),
                        mut_id: &mut_id,
                        actor,
                        reason: dep_reason,
                        approvals: &approvals,
                        forbid_constitutional_target: true,
                        revocation_kind: input.next_entry.revocation_kind,
                    },
                )?;
                let _ = upsert_adr_epistemic_lifecycle(
                    &conn,
                    &existing.namespace,
                    &existing.uid,
                    input.next_entry.last_reviewed_at.as_deref(),
                    input.next_entry.contest_status.as_str(),
                    input.next_entry.contest_reason.as_deref(),
                    input.next_entry.revocation_kind.map(|k| k.as_str()),
                    &outcome.apply_ts,
                )
                .map_err(|e| usage_err(format!("epistemic meta update failed: {e}")))?;
                db_synced = true;
            } else if let Some(backing) = input.backing_opt {
                let stored_body = build_canonical_adr_stored_body(
                    &backing.parsed_body,
                    &backing.path_globs,
                    &backing.risk_tags,
                );
                let vf = backing
                    .valid_from
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(input.now_iso);
                let signers_set: BTreeSet<String> = if !input.verified_team_signers.is_empty() {
                    input
                        .verified_team_signers
                        .iter()
                        .map(|(id, _)| id.clone())
                        .collect()
                } else {
                    BTreeSet::from(["local_human_cli".to_string()])
                };
                let matched = VerifiedLifecycleMatch {
                    entry: input.next_entry.clone(),
                    verified_signers: signers_set,
                    channel: if input.is_team_mode {
                        "maintainer_lifecycle_sshsig"
                    } else {
                        "local_human_tty"
                    },
                };
                let _ = apply_verified_lifecycle_deprecation(
                    &mut conn,
                    None,
                    &ws_ns,
                    input.uid,
                    &backing.title,
                    &stored_body,
                    NodeType::Decision,
                    backing.reversibility,
                    Some(backing.sensitivity),
                    vf,
                    backing.review_horizon_days.unwrap_or(180).max(1),
                    &model_id,
                    &matched,
                    input.now_iso,
                    audit_events_db.as_deref(),
                )
                .map_err(|e| usage_err(format!("deprecation materialization failed: {e}")))?;
                db_synced = true;
            }
        } else if let Some(existing) = live_opt {
            if existing.epistemic_status != EpistemicStatus::HumanVerified
                || existing.stage_status != StageStatus::Active
            {
                return Err(usage_err(format!(
                    "cortex adr review: `{}` must be ACTIVE + HUMAN_VERIFIED",
                    input.uid
                )));
            }
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| {
                    (
                        CanonicalExitCode::SandboxUnavailable,
                        format!("DB tx failed: {e}"),
                    )
                })?;
            let _ = upsert_adr_epistemic_lifecycle(
                &tx,
                &existing.namespace,
                &existing.uid,
                input.next_entry.last_reviewed_at.as_deref(),
                input.next_entry.contest_status.as_str(),
                input.next_entry.contest_reason.as_deref(),
                None,
                input.now_iso,
            )
            .map_err(|e| usage_err(format!("epistemic meta upsert failed: {e}")))?;
            tx.commit().map_err(|e| {
                (
                    CanonicalExitCode::SandboxUnavailable,
                    format!("DB commit failed: {e}"),
                )
            })?;
            db_synced = true;
        } else if !input.eligible_for_git_ledger {
            return Err(usage_err(format!(
                "cortex adr review: `{}` not found in SQLite namespace `{ws_ns}`",
                input.uid
            )));
        }

        drop(conn);
        if db_synced {
            db_handle.checkpoint_and_notify_daemon(input.ws);
        }
    }

    let mut ledger_written = false;
    let mut solo_pin_written = false;
    if input.eligible_for_git_ledger {
        let (raw_bytes, _digest) =
            write_adr_lifecycle_ledger_atomic_nofollow(input.ws, &input.ledger).map_err(|e| {
                (
                    CanonicalExitCode::SandboxUnavailable,
                    format!(
                        "failed writing `{ADR_LIFECYCLE_LEDGER_REL_PATH}` ({e}); if SQLite was updated, re-run `cortex adr review` once filesystem permissions are restored"
                    ),
                )
            })?;
        ledger_written = true;
        if !input.is_team_mode
            && let Some(ch) = input.cortex_home
        {
            write_solo_lifecycle_pin(ch, input.ws, &raw_bytes, input.ledger.revision).map_err(
                |e| {
                    (
                        CanonicalExitCode::SandboxUnavailable,
                        format!(
                            "wrote `{ADR_LIFECYCLE_LEDGER_REL_PATH}`, but updating solo host pin failed ({e}); run `cortex adr review --import-ledger` once `$CORTEX_HOME` is writable"
                        ),
                    )
                },
            )?;
            solo_pin_written = true;
        }
    }

    if will_sync_db {
        append_governance_audit_entry(
            audit_events_db.as_deref(),
            input.signer.unwrap_or("local_human_tty"),
            input.mode.audit_action(),
            Some(input.uid),
            &ws_ns,
            json!({
                "mode": input.mode.as_str(),
                "status": input.next_entry.status.as_str(),
                "contest_status": input.next_entry.contest_status.as_str(),
                "revocation_kind": input.next_entry.revocation_kind.map(|k| k.as_str()),
                "superseded_by": input.next_entry.superseded_by,
                "db_synced": db_synced,
                "ledger_written": ledger_written,
                "solo_pin_written": solo_pin_written,
            }),
            input.now_iso,
        )
        .map_err(tamper_err)?;
    }

    emit_review_commit_output(&input, db_synced, ledger_written, solo_pin_written);
    Ok(())
}
