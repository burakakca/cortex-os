//! Atomic `cortex adr revoke [--superseded-by <UID>]` implementation preserving `ADR-0004`
//! RBAC/quorum conjunction and `ADR-0009` zero-DDL atomic `SUPERSEDES` edge semantics.

#![forbid(unsafe_code)]

use super::adr_cmd::{
    lookup_ws_node_or_bola, node_scope_for_adr_governance, resolve_uid_or_md_path, short_nonce_hex,
};
use super::common::{
    open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use super::governance::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    resolve_events_db_path_for_conn,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::verify_human_tty_presence_for_db;
use crate::tui::sanitize::sanitize_terminal_text;
use cortex_core::adr_lifecycle::AdrRevocationKind;
use cortex_core::db::adr_epistemic_ops::{
    set_adr_revocation_kind_if_unset_in_tx,
    soft_deprecate_conflicting_amendment_in_tx,
};
use cortex_core::db::edges_ops::{
    get_edge_by_id, insert_edge_for_namespace, log_pending_compaction_op,
};
use cortex_core::db::nodes::{
    approve_hitl_mutation, deprecate_node_in_namespace, get_node_by_namespace_and_uid,
    read_cortex_meta, request_hitl_mutation_for_namespace,
};
use cortex_core::db::record_hitl_approval;
use cortex_core::util::next_monotonic_iso;
use cortex_core::{
    CortexEngine, EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, MaintainersRegistry,
    NewEdge, NodeRecord, NodeType, StageStatus, effective_quorum_floor,
    verify_policy_lock_nofollow,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

type RevokeErr = (CanonicalExitCode, String);

fn usage_err(msg: impl Into<String>) -> RevokeErr {
    (CanonicalExitCode::ShallowRepoOrUsage, msg.into())
}

fn tamper_err(msg: impl Into<String>) -> RevokeErr {
    (CanonicalExitCode::PolicyTamperDetected, msg.into())
}

struct AdrRevokeParams {
    uid_or_path: String,
    reason: String,
    superseded_by: Option<String>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
}

pub(super) struct RevokeApproval<'a> {
    pub(super) reviewer_id: &'a str,
    pub(super) channel: &'a str,
    pub(super) signature: Option<&'a str>,
}

pub(super) struct RevokeTxRequest<'a> {
    pub(super) namespace: &'a str,
    pub(super) target_uid: &'a str,
    pub(super) superseded_by_uid: Option<&'a str>,
    pub(super) mut_id: &'a str,
    pub(super) actor: &'a str,
    pub(super) reason: &'a str,
    pub(super) approvals: &'a [RevokeApproval<'a>],
    pub(super) forbid_constitutional_target: bool,
    pub(super) revocation_kind: Option<AdrRevocationKind>,
}

pub(super) struct RevokeTxOutcome {
    pub(super) updated_node: NodeRecord,
    pub(super) superseded_by_uid: Option<String>,
    pub(super) supersedes_edge_id: Option<String>,
    pub(super) inserted_edge: Option<EdgeRecord>,
    pub(super) deprecated_amendments: Vec<cortex_core::AdrAmendmentRecord>,
    pub(super) deprecated_conflict_edges: Vec<EdgeRecord>,
    pub(super) updated_epistemic_meta: Option<cortex_core::AdrEpistemicMetaRecord>,
    pub(super) apply_ts: String,
    pub(super) already_deprecated: bool,
}

pub(super) fn apply_revoke_outcome_to_rcu(
    rcu: &cortex_core::RcuIndex,
    outcome: &RevokeTxOutcome,
    err_prefix: &str,
) -> Result<(), RevokeErr> {
    if !outcome.already_deprecated {
        rcu.mark_deprecated_in_namespace(
            None,
            &outcome.updated_node.namespace,
            &outcome.updated_node.uid,
            outcome.updated_node.rowid_id,
            outcome.updated_node.wal_seq.max(0) as u64,
            &outcome.apply_ts,
        )
        .map_err(|e| usage_err(format!("{err_prefix}: {e}")))?;
    }
    let mut edges = outcome.deprecated_conflict_edges.clone();
    if let Some(edge) = outcome.inserted_edge.as_ref() {
        edges.push(edge.clone());
    }
    let _ = rcu.apply_edge_mutations(&edges);
    for rec in &outcome.deprecated_amendments {
        rcu.apply_amendment_mutation(rec);
    }
    if let Some(meta) = outcome.updated_epistemic_meta.as_ref() {
        rcu.apply_epistemic_meta_mutation(meta);
    }
    Ok(())
}

fn validate_superseded_by_arg(raw: Option<&str>) -> Result<Option<String>, RevokeErr> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(usage_err(
            "SUPERSEDES_TARGET_INVALID: `--superseded-by` contains forbidden control characters",
        ));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(usage_err(
            "SUPERSEDES_TARGET_INVALID: `--superseded-by` must be a non-empty verified UID",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub(super) fn has_supersedes_path_in_namespace(
    conn: &Connection,
    namespace: &str,
    start_uid: &str,
    target_uid: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "WITH RECURSIVE reach(uid) AS (
             SELECT ?2
             UNION
             SELECT e.dst_uid
             FROM edges e
             JOIN reach r ON e.src_uid = r.uid
             WHERE e.namespace = ?1
               AND e.relation = 'SUPERSEDES'
               AND e.stage_status = 'ACTIVE'
         )
         SELECT EXISTS(SELECT 1 FROM reach WHERE uid = ?3)",
        params![namespace, start_uid, target_uid],
        |row| row.get::<_, bool>(0),
    )
}

fn validate_superseding_replacement_in_tx(
    conn: &Connection,
    namespace: &str,
    old_uid: &str,
    old_node_type: NodeType,
    by_uid: &str,
) -> Result<NodeRecord, RevokeErr> {
    if by_uid == old_uid {
        return Err(usage_err(format!(
            "SUPERSEDES_SELF_FORBIDDEN: '{old_uid}' cannot supersede itself"
        )));
    }
    let by_node = get_node_by_namespace_and_uid(conn, namespace, by_uid)
        .map_err(|e| usage_err(format!("failed reading replacement UID '{by_uid}': {e}")))?
        .ok_or_else(|| {
            usage_err(format!(
                "SUPERSEDES_TARGET_NOT_FOUND: replacement UID '{by_uid}' not found in namespace '{namespace}'"
            ))
        })?;
    if by_node.namespace != namespace {
        return Err(tamper_err(format!(
            "NAMESPACE_BOLA_DENIED: replacement UID '{by_uid}' belongs to a different namespace"
        )));
    }
    if by_node.stage_status != StageStatus::Active
        || !matches!(
            by_node.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        )
    {
        return Err(usage_err(format!(
            "SUPERSEDES_TARGET_INVALID: replacement UID '{by_uid}' must be ACTIVE and HUMAN_VERIFIED or CONSTITUTIONAL (got stage={}, epistemic={})",
            by_node.stage_status.as_str(),
            by_node.epistemic_status.as_str()
        )));
    }
    if old_node_type == NodeType::Decision
        && !matches!(by_node.node_type, NodeType::Decision | NodeType::Axiom)
    {
        return Err(usage_err(format!(
            "DECISION_SUPERSEDES_FORBIDDEN: non-DECISION/AXIOM node '{by_uid}' ({}) cannot supersede DECISION ADR '{old_uid}'",
            by_node.node_type.as_str()
        )));
    }
    let creates_cycle = has_supersedes_path_in_namespace(conn, namespace, old_uid, by_uid)
        .map_err(|e| usage_err(format!("failed checking SUPERSEDES graph acyclicity: {e}")))?;
    if creates_cycle {
        return Err(usage_err(format!(
            "SUPERSEDES_CYCLE_FORBIDDEN: linking '{by_uid}' -> '{old_uid}' would form a cycle"
        )));
    }
    Ok(by_node)
}

fn insert_supersedes_edge_in_tx(
    tx: &Connection,
    by_node: &NodeRecord,
    dst_uid: &str,
    apply_ts: &str,
    mut_id: &str,
) -> rusqlite::Result<(String, Option<EdgeRecord>)> {
    if let Some(existing_id) = tx
        .query_row(
            "SELECT edge_id FROM edges
             WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3
               AND relation = 'SUPERSEDES' AND stage_status = 'ACTIVE'
             ORDER BY wal_seq DESC, edge_id DESC LIMIT 1",
            params![&by_node.namespace, &by_node.uid, dst_uid],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok((existing_id, None));
    }

    let primary_id = format!("EDGE-SUPERSEDES-{}-{dst_uid}", by_node.uid);
    let edge_id = if get_edge_by_id(tx, &primary_id)?.is_none() {
        primary_id
    } else {
        let ns_hash = blake3::hash(by_node.namespace.as_bytes()).to_hex();
        let scoped_id = format!("EDGE-SUPERSEDES-{}-{}-{dst_uid}", &ns_hash[..8], by_node.uid);
        if get_edge_by_id(tx, &scoped_id)?.is_none() {
            scoped_id
        } else {
            let mut hasher = blake3::Hasher::new();
            for part in [by_node.namespace.as_str(), by_node.uid.as_str(), dst_uid, mut_id] {
                hasher.update(part.as_bytes());
                hasher.update(b"\0");
            }
            format!("EDGE-SUP-{}", &hasher.finalize().to_hex()[..16])
        }
    };

    let edge = insert_edge_for_namespace(
        tx,
        &by_node.namespace,
        &NewEdge {
            edge_id,
            src_uid: by_node.uid.clone(),
            dst_uid: dst_uid.to_string(),
            relation: EdgeRelation::Supersedes,
            weight: 1.0,
            stage_status: StageStatus::Active,
            valid_from: apply_ts.to_string(),
            updated_at: apply_ts.to_string(),
        },
    )?;
    Ok((edge.edge_id.clone(), Some(edge)))
}

pub(super) fn execute_atomic_revoke_tx(
    conn: &mut Connection,
    req: &RevokeTxRequest<'_>,
) -> Result<RevokeTxOutcome, RevokeErr> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| usage_err(format!("failed starting revoke transaction: {e}")))?;
    let old_live = get_node_by_namespace_and_uid(&tx, req.namespace, req.target_uid)
        .map_err(|e| usage_err(format!("failed reading target ADR '{}': {e}", req.target_uid)))?
        .ok_or_else(|| {
            usage_err(format!(
                "cortex adr revoke: target ADR '{}' not found in namespace '{}'",
                req.target_uid, req.namespace
            ))
        })?;

    if (req.forbid_constitutional_target || req.superseded_by_uid.is_some())
        && (old_live.epistemic_status == EpistemicStatus::Constitutional
            || old_live.node_type == NodeType::Axiom)
    {
        return Err(tamper_err(format!(
            "CONSTITUTIONAL_SUPERSEDES_FORBIDDEN: cannot supersede CONSTITUTIONAL or AXIOM node '{}'",
            old_live.uid
        )));
    }

    let by_live_opt = match req.superseded_by_uid {
        Some(by_uid) => Some(validate_superseding_replacement_in_tx(
            &tx,
            &old_live.namespace,
            &old_live.uid,
            old_live.node_type,
            by_uid,
        )?),
        None => None,
    };

    let ts_after_old = monotonic_iso8601_after(&old_live.valid_from);
    let apply_ts = match &by_live_opt {
        Some(by_live) => next_monotonic_iso(&by_live.valid_from, &ts_after_old),
        None => ts_after_old,
    };

    let (updated_node, already_deprecated) = if old_live.stage_status != StageStatus::Deprecated {
        if matches!(
            old_live.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) {
            if req.approvals.is_empty() {
                return Err(tamper_err(
                    "POLICY_TAMPER_DETECTED: missing verified HITL approval attestation for ADR deprecation",
                ));
            }
            request_hitl_mutation_for_namespace(
                &tx,
                req.mut_id,
                &old_live.namespace,
                &old_live.uid,
                old_live.rev_seq,
                HitlAction::Deprecate,
                req.actor,
                req.reason,
                &apply_ts,
            )
            .map_err(|e| usage_err(format!("cortex adr revoke failed staging HITL mutation: {e}")))?;
            for ap in req.approvals {
                record_hitl_approval(
                    &tx,
                    req.mut_id,
                    ap.reviewer_id,
                    ap.channel,
                    ap.signature,
                    &apply_ts,
                )
                .map_err(|e| {
                    usage_err(format!("cortex adr revoke failed recording HITL approval: {e}"))
                })?;
            }
            let approved = approve_hitl_mutation(&tx, req.mut_id, &apply_ts)
                .map_err(|e| usage_err(format!("cortex adr revoke failed approving HITL mutation: {e}")))?;
            if approved != 1 {
                return Err(usage_err(format!(
                    "cortex adr revoke expected 1 approved HITL mutation row, got {approved}"
                )));
            }
        }
        let updated = deprecate_node_in_namespace(
            &tx,
            &old_live.namespace,
            &old_live.uid,
            &apply_ts,
            req.reason,
        )
        .map_err(|e| usage_err(format!("cortex adr revoke failed: {e}")))?;
        let snapshot_epoch = read_cortex_meta(&tx).map(|m| m.snapshot_epoch).unwrap_or(0);
        log_pending_compaction_op(
            &tx,
            snapshot_epoch,
            "TOMBSTONE_DEPRECATED",
            updated.rowid_id,
            &updated.uid,
            updated.wal_seq.max(0) as u64,
            &apply_ts,
        )
        .map_err(|e| usage_err(format!("cortex adr revoke failed logging compaction tombstone: {e}")))?;
        (updated, false)
    } else {
        (old_live, true)
    };

    let (mut deprecated_amendments, mut deprecated_conflict_edges) = if already_deprecated {
        let retired = cortex_core::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
            &tx, &updated_node.namespace, &updated_node.uid, &apply_ts, req.reason,
        )
        .map_err(|e| usage_err(format!("cortex adr revoke failed soft-deprecating links: {e}")))?;
        (retired.deprecated_amendments, retired.deprecated_conflict_edges)
    } else {
        (Vec::new(), Vec::new())
    };

    let (superseded_by_uid, supersedes_edge_id, inserted_edge) = if let Some(by_live) = by_live_opt
    {
        let (edge_id, inserted) =
            insert_supersedes_edge_in_tx(&tx, &by_live, &updated_node.uid, &apply_ts, req.mut_id)
                .map_err(|e| usage_err(format!("cortex adr revoke failed writing SUPERSEDES edge: {e}")))?;
        let conflict_reason = format!("superseded_by:{}", by_live.uid);
        deprecated_amendments.extend(
            soft_deprecate_conflicting_amendment_in_tx(
                &tx, &by_live.namespace, &by_live.uid, &updated_node.uid, &apply_ts, &conflict_reason,
            )
            .map_err(|e| usage_err(format!("cortex adr revoke failed soft-deprecating conflicting amendment: {e}")))?,
        );
        deprecated_conflict_edges.extend(
            cortex_core::conflicts_ops::soft_deprecate_conflicts_with_between_in_tx(
                &tx, &by_live.namespace, &by_live.uid, &updated_node.uid, &apply_ts, &conflict_reason,
            )
            .map_err(|e| usage_err(format!("cortex adr revoke failed soft-deprecating conflicting CONFLICTS_WITH edge: {e}")))?,
        );
        (Some(by_live.uid), Some(edge_id), inserted)
    } else {
        (None, None, None)
    };

    let effective_revocation_kind = req.revocation_kind.unwrap_or_else(|| {
        if superseded_by_uid.is_some() {
            AdrRevocationKind::SupersededByEvolution
        } else {
            AdrRevocationKind::OutOfScope
        }
    });
    let updated_epistemic_meta = set_adr_revocation_kind_if_unset_in_tx(
        &tx,
        &updated_node.namespace,
        &updated_node.uid,
        effective_revocation_kind.as_str(),
        &apply_ts,
    )
    .map_err(|e| usage_err(format!("cortex adr revoke failed recording revocation_kind: {e}")))?;

    tx.commit()
        .map_err(|e| usage_err(format!("cortex adr revoke commit failed: {e}")))?;

    Ok(RevokeTxOutcome {
        updated_node,
        superseded_by_uid,
        supersedes_edge_id,
        inserted_edge,
        deprecated_amendments,
        deprecated_conflict_edges,
        updated_epistemic_meta,
        apply_ts,
        already_deprecated,
    })
}

/// Stage (never apply) a `PENDING` `DEPRECATE` HITL mutation for `cortex adr revoke` in a
/// workspace governed by `_genesis/maintainers.toml`; maintainers complete it via
/// `cortex approve --sig` until the M-of-N quorum is met.
fn stage_pending_adr_revoke(
    engine: &CortexEngine,
    existing: &NodeRecord,
    mut_id: &str,
    reason: &str,
    rev_ts: &str,
    required_quorum: usize,
    emit_json: bool,
) -> Result<(), RevokeErr> {
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| usage_err(format!("cortex adr revoke failed staging HITL mutation: {e}")))?;
    request_hitl_mutation_for_namespace(
        &conn,
        mut_id,
        &existing.namespace,
        &existing.uid,
        existing.rev_seq,
        HitlAction::Deprecate,
        "local_human_adr_revoke",
        reason,
        rev_ts,
    )
    .map_err(|e| usage_err(format!("cortex adr revoke failed staging HITL mutation: {e}")))?;
    let events_db = resolve_events_db_path_for_conn(&conn);
    append_governance_audit_entry(
        events_db.as_deref(),
        "local_human_adr_revoke",
        "ADR_REVOKE_STAGED",
        Some(&existing.uid),
        &existing.namespace,
        json!({ "mutation_id": mut_id, "reason": reason, "required_quorum": required_quorum }),
        rev_ts,
    )
    .map_err(tamper_err)?;
    if emit_json {
        println!(
            "{}",
            json!({
                "status": "quorum_pending",
                "uid": existing.uid,
                "stage_status": existing.stage_status.as_str(),
                "mutation_id": mut_id,
                "required_quorum": required_quorum,
            })
        );
    } else {
        println!(
            "cortex adr revoke: staged {} for {} (quorum_pending, required_quorum={}); approve with `cortex approve {} --sig` and sync `_cortex/adr_lifecycle.json` via `cortex adr review {} --deprecate --kind out_of_scope --signer <ID> --sign-key <KEY>`",
            mut_id, existing.uid, required_quorum, mut_id, existing.uid
        );
    }
    Ok(())
}

/// CLI entrypoint for `cortex adr revoke <UID_OR_PATH> --reason <STR> [--superseded-by <UID>]`.
pub fn run_adr_revoke_cli(
    uid_or_path: String,
    reason: String,
    superseded_by: Option<String>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let tty_target = match superseded_by.as_deref() {
        Some(by) => format!(
            "{} (superseded_by={})",
            sanitize_terminal_text(uid_or_path.trim()),
            sanitize_terminal_text(by.trim())
        ),
        None => sanitize_terminal_text(uid_or_path.trim()),
    };
    let db_for_tty = explicit_db.clone();
    run_adr_revoke_inner(
        AdrRevokeParams {
            uid_or_path,
            reason,
            superseded_by,
            workspace,
            explicit_db,
            emit_json,
        },
        move || {
            verify_human_tty_presence_for_db(
                "cortex adr revoke",
                &tty_target,
                db_for_tty.as_deref(),
                false,
            )
        },
    )
}

fn run_adr_revoke_inner<F>(params: AdrRevokeParams, verify_tty: F) -> ExitCode
where
    F: FnOnce() -> Result<String, String>,
{
    match run_adr_revoke_core(params, verify_tty) {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

fn run_adr_revoke_core<F>(params: AdrRevokeParams, verify_tty: F) -> Result<(), RevokeErr>
where
    F: FnOnce() -> Result<String, String>,
{
    let verified_channel = verify_tty().map_err(tamper_err)?;
    let superseded_by_uid = validate_superseded_by_arg(params.superseded_by.as_deref())?;
    let ws = resolve_workspace_or_cwd(params.workspace).map_err(usage_err)?;
    let policy_lock_opt = verify_policy_lock_nofollow(&ws).map_err(tamper_err)?;
    let reg_opt = MaintainersRegistry::load_from_workspace_nofollow(&ws)
        .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}")))?;
    let now_iso = monotonic_iso8601_utc();
    ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso).map_err(tamper_err)?;
    if reg_opt.is_some()
        && let Some(by_uid) = superseded_by_uid.as_deref()
    {
        let target_label = sanitize_terminal_text(params.uid_or_path.trim());
        let by_label = sanitize_terminal_text(by_uid);
        return Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: `cortex adr revoke --superseded-by` requires maintainer SSHSIG quorum under `_genesis/maintainers.toml`; run `cortex adr revoke {target_label} --reason ...` + `cortex approve <MUT_ID> --sig` and `cortex adr supersede {target_label} --by {by_label} --signer <ID> --sign-key <KEY>` (or `cortex approve <NEW_MUT_ID> --supersede {target_label} --sig`)"
        )));
    }
    let uses_explicit_db = params.explicit_db.is_some();
    let engine = open_local_cli_engine(params.explicit_db)
        .map_err(|e| (CanonicalExitCode::SandboxUnavailable, e))?;
    let ns = resolve_workspace_namespace(&ws, None);
    let target_uid = resolve_uid_or_md_path(&engine, &ws, &ns, &params.uid_or_path, &now_iso)
        .map_err(|e| usage_err(format!("cortex adr revoke failed: {e}")))?;

    let (existing, by_node_opt) = {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| tamper_err(format!("cortex adr revoke failed acquiring DB connection: {e}")))?;
        let existing = lookup_ws_node_or_bola(&conn, &ws, &ns, &target_uid)
            .map_err(tamper_err)?
            .ok_or_else(|| {
                usage_err(format!(
                    "cortex adr revoke: target ADR '{target_uid}' not found in namespace '{ns}'"
                ))
            })?;
        let by_node_opt = if let Some(by_uid) = superseded_by_uid.as_deref() {
            if existing.epistemic_status == EpistemicStatus::Constitutional
                || existing.node_type == NodeType::Axiom
            {
                return Err(tamper_err(format!(
                    "CONSTITUTIONAL_SUPERSEDES_FORBIDDEN: cannot supersede CONSTITUTIONAL or AXIOM node '{}'",
                    existing.uid
                )));
            }
            if by_uid == existing.uid {
                return Err(usage_err(format!(
                    "SUPERSEDES_SELF_FORBIDDEN: '{}' cannot supersede itself",
                    existing.uid
                )));
            }
            lookup_ws_node_or_bola(&conn, &ws, &existing.namespace, by_uid)
                .map_err(tamper_err)?
                .ok_or_else(|| {
                    usage_err(format!(
                        "SUPERSEDES_TARGET_NOT_FOUND: replacement UID '{by_uid}' not found in namespace '{}'",
                        existing.namespace
                    ))
                })?;
            Some(validate_superseding_replacement_in_tx(
                &conn,
                &existing.namespace,
                &existing.uid,
                existing.node_type,
                by_uid,
            )?)
        } else {
            None
        };
        (existing, by_node_opt)
    };

    let rev_ts = monotonic_iso8601_after(&existing.valid_from);
    let mut_id = format!("HITL-REV-{}", short_nonce_hex());
    let old_scope = node_scope_for_adr_governance(&existing);
    let old_floor = policy_lock_opt
        .as_ref()
        .map(|l| effective_quorum_floor(&l.effective_controls, old_scope.is_high_risk))
        .unwrap_or(1);
    let by_scope_and_floor = by_node_opt.as_ref().map(|by_node| {
        let sc = node_scope_for_adr_governance(by_node);
        let fl = policy_lock_opt
            .as_ref()
            .map(|l| effective_quorum_floor(&l.effective_controls, sc.is_high_risk))
            .unwrap_or(1);
        (sc, fl)
    });

    if let Some(reg) = reg_opt.as_ref() {
        let old_eff = reg.evaluate_effective_policy(&old_scope.as_target(), old_floor, &now_iso);
        if let Some(unsat) = old_eff.unsatisfiable_reason {
            return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: {unsat}")));
        }
        return stage_pending_adr_revoke(
            &engine,
            &existing,
            &mut_id,
            &params.reason,
            &rev_ts,
            old_eff.effective_min_quorum,
            params.emit_json,
        );
    }

    let required_floor = by_scope_and_floor
        .as_ref()
        .map_or(old_floor, |(_, by_floor)| old_floor.max(*by_floor));
    if required_floor > 1 {
        return Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {required_floor} > 1 but `_genesis/maintainers.toml` is absent"
        )));
    }
    super::adr_review_helpers::preflight_solo_deprecation_ledger_if_eligible(
        &ws,
        &existing.uid,
        existing.sensitivity == cortex_core::Sensitivity::LocalOnly,
        existing.epistemic_status == EpistemicStatus::Constitutional,
        &now_iso,
    )?;

    let (outcome, events_db) = {
        let mut conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| usage_err(format!("cortex adr revoke failed acquiring DB connection: {e}")))?;
        let approvals = [RevokeApproval {
            reviewer_id: "local_human_cli",
            channel: &verified_channel,
            signature: None,
        }];
        let tx_req = RevokeTxRequest {
            namespace: &existing.namespace,
            target_uid: &existing.uid,
            superseded_by_uid: superseded_by_uid.as_deref(),
            mut_id: &mut_id,
            actor: "local_human_adr_revoke",
            reason: &params.reason,
            approvals: &approvals,
            forbid_constitutional_target: superseded_by_uid.is_some(),
            revocation_kind: None,
        };
        let outcome = execute_atomic_revoke_tx(&mut conn, &tx_req)?;
        apply_revoke_outcome_to_rcu(engine.rcu(), &outcome, "cortex adr revoke failed updating RCU index")?;
        (outcome, resolve_events_db_path_for_conn(&conn))
    };

    let edges_inserted = usize::from(outcome.inserted_edge.is_some());
    let _ = engine.persist_snapshot();
    if !uses_explicit_db {
        super::adr_cmd::notify_running_daemon_wal_sync(&ws);
    }
    let rev_kind = if outcome.superseded_by_uid.is_some() {
        AdrRevocationKind::SupersededByEvolution
    } else {
        AdrRevocationKind::OutOfScope
    };
    let sup_is_local_only = by_node_opt
        .as_ref()
        .is_some_and(|n| n.sensitivity == cortex_core::Sensitivity::LocalOnly);
    let ledger_sync_res = super::adr_review_helpers::sync_solo_deprecation_to_ledger_if_eligible(
        &ws,
        &outcome.updated_node.uid,
        outcome.updated_node.sensitivity == cortex_core::Sensitivity::LocalOnly,
        outcome.updated_node.epistemic_status == EpistemicStatus::Constitutional,
        rev_kind,
        outcome.superseded_by_uid.as_deref(),
        sup_is_local_only,
        Some(&params.reason),
        &outcome.apply_ts,
    );
    append_governance_audit_entry(
        events_db.as_deref(),
        "local_human_adr_revoke",
        "ADR_REVOKE",
        Some(&outcome.updated_node.uid),
        &outcome.updated_node.namespace,
        json!({
            "mutation_id": mut_id,
            "stage_status": outcome.updated_node.stage_status.as_str(),
            "reason": params.reason,
            "verification_channel": verified_channel,
            "superseded_by": outcome.superseded_by_uid,
            "supersedes_edge_id": outcome.supersedes_edge_id,
            "edges_inserted": edges_inserted,
            "already_deprecated": outcome.already_deprecated,
        }),
        &outcome.apply_ts,
    )
    .map_err(tamper_err)?;
    let (_ledger_synced, ledger_note) = ledger_sync_res?;
    if !params.emit_json
        && let Some(note) = ledger_note
    {
        eprintln!("note: {note}");
    }

    emit_revoke_output(&outcome, &mut_id, edges_inserted, params.emit_json);
    Ok(())
}

fn emit_revoke_output(
    outcome: &RevokeTxOutcome,
    mut_id: &str,
    edges_inserted: usize,
    emit_json: bool,
) {
    if emit_json {
        println!(
            "{}",
            json!({
                "uid": outcome.updated_node.uid,
                "stage_status": outcome.updated_node.stage_status.as_str(),
                "mutation_id": mut_id,
                "superseded_by": outcome.superseded_by_uid,
                "supersedes_edge_id": outcome.supersedes_edge_id,
                "edges_inserted": edges_inserted,
                "idempotent": outcome.already_deprecated,
            })
        );
    } else if let Some(by_uid) = outcome.superseded_by_uid.as_deref() {
        println!(
            "cortex adr revoke: {} -> {} (superseded_by={}, edges_inserted={}, {})",
            outcome.updated_node.uid,
            outcome.updated_node.stage_status.as_str(),
            by_uid,
            edges_inserted,
            mut_id
        );
    } else {
        println!(
            "cortex adr revoke: {} -> {} ({})",
            outcome.updated_node.uid,
            outcome.updated_node.stage_status.as_str(),
            mut_id
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::edges_ops::list_active_edges;
    use cortex_core::db::nodes::list_pending_hitl_mutations;
    use cortex_core::db::revoked::resolve_superseded_by_map;
    use cortex_core::policy_ratchet::{
        PolicyControls, compute_policy_lock, write_policy_lock_nofollow,
    };
    use cortex_core::{
        ApprovalAttestation, AuditLedgerStore, NewNode, NodeType, RecallRequest, Reversibility,
        Sensitivity,
    };
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn fresh_dir(tag: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-revoke-sup-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        dir
    }

    struct SeedSpec<'a> {
        uid: &'a str,
        title: &'a str,
        body: &'a str,
        node_type: NodeType,
        reversibility: Reversibility,
        epistemic: EpistemicStatus,
        stage: StageStatus,
    }

    fn seed_node(engine: &CortexEngine, ns: &str, spec: SeedSpec<'_>) {
        let att = match spec.epistemic {
            EpistemicStatus::Provisional => ApprovalAttestation::Provisional,
            EpistemicStatus::Constitutional => ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: "test-const-digest".to_string(),
            },
            EpistemicStatus::HumanVerified => ApprovalAttestation::TestSynthetic {
                reviewer_id: "revoke-test".to_string(),
            },
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: spec.uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: spec.node_type,
                    title: spec.title.to_string(),
                    body: spec.body.to_string(),
                    reversibility: spec.reversibility,
                    epistemic_status: spec.epistemic,
                    stage_status: spec.stage,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed node");
    }

    fn run_ok_tty(
        ws: &Path,
        db: &Path,
        uid: &str,
        reason: &str,
        superseded_by: Option<&str>,
    ) -> ExitCode {
        run_adr_revoke_inner(
            AdrRevokeParams {
                uid_or_path: uid.to_string(),
                reason: reason.to_string(),
                superseded_by: superseded_by.map(ToOwned::to_owned),
                workspace: Some(ws.to_path_buf()),
                explicit_db: Some(db.to_path_buf()),
                emit_json: true,
            },
            || Ok("tty_pin_test".to_string()),
        )
    }

    #[test]
    fn revoke_with_superseded_by_atomically_deprecates_links_and_renders_in_recall_xml() {
        let dir = fresh_dir("happy");
        let db = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&dir, None);
        let engine = CortexEngine::open(&db, None, None, None, 2).expect("open engine");
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-OLD",
                title: "Legacy Zephyrine Governance Plane",
                body: "Legacy zephyrine governance enforcement model.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::OneWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-NEW",
                title: "Modern Zephyrine Governance Plane",
                body: "Updated zephyrine governance enforcement model.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::OneWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "AX-001",
                title: "Constitutional Axiom",
                body: "Zero unsafe memory.",
                node_type: NodeType::Axiom,
                reversibility: Reversibility::OneWayDoor,
                epistemic: EpistemicStatus::Constitutional,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-OLD-CONST",
                title: "Legacy Unsafe Allowance",
                body: "Superseded by AX-001.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        drop(engine);

        let code = run_ok_tty(&dir, &db, "ADR-OLD", "replaced by ADR-NEW", Some("ADR-NEW"));
        assert_eq!(code, ExitCode::from(EXIT_OK));

        // Replacement may also be CONSTITUTIONAL (e.g. an active axiom).
        let code_const =
            run_ok_tty(&dir, &db, "ADR-OLD-CONST", "replaced by AX-001", Some("AX-001"));
        assert_eq!(code_const, ExitCode::from(EXIT_OK));

        // Targets that are CONSTITUTIONAL or HumanVerified NodeType::Axiom must fail closed
        // under `cortex adr revoke --superseded-by` with EXIT 78 and remain ACTIVE.
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen for hv ax");
            seed_node(
                &engine,
                &ns,
                SeedSpec {
                    uid: "AX-HV-NO-SUP",
                    title: "HumanVerified Axiom",
                    body: "Cannot be superseded via revoke --superseded-by.",
                    node_type: NodeType::Axiom,
                    reversibility: Reversibility::OneWayDoor,
                    epistemic: EpistemicStatus::HumanVerified,
                    stage: StageStatus::Active,
                },
            );
        }
        assert_eq!(
            run_ok_tty(&dir, &db, "AX-001", "attempt supersede const", Some("ADR-NEW")),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "revoke --superseded-by on CONSTITUTIONAL target must exit 78"
        );
        assert_eq!(
            run_ok_tty(&dir, &db, "AX-HV-NO-SUP", "attempt supersede hv axiom", Some("ADR-NEW")),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "revoke --superseded-by on HumanVerified Axiom target must exit 78"
        );

        let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
        let conn = engine.cortex_pool().acquire().expect("conn");
        let old = get_node_by_namespace_and_uid(&conn, &ns, "ADR-OLD")
            .expect("query")
            .expect("present");
        assert_eq!(old.stage_status, StageStatus::Deprecated);

        let archived_reason: String = conn
            .query_row(
                "SELECT change_reason FROM node_revisions WHERE node_uid = 'ADR-OLD' ORDER BY rev_seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("revs");
        assert_eq!(archived_reason, "replaced by ADR-NEW");

        let tombstone_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_compaction_ops WHERE op_kind = 'TOMBSTONE_DEPRECATED' AND node_uid = 'ADR-OLD'",
                [],
                |r| r.get(0),
            )
            .expect("tombstone");
        assert!(tombstone_count >= 1, "deprecation must log TOMBSTONE_DEPRECATED");

        let edges = list_active_edges(&conn).expect("edges");
        assert!(edges.iter().any(|e| {
            e.namespace == ns
                && e.src_uid == "ADR-NEW"
                && e.dst_uid == "ADR-OLD"
                && e.relation == EdgeRelation::Supersedes
        }));
        let sup_map =
            resolve_superseded_by_map(&conn, &ns, &["ADR-OLD".to_string(), "ADR-OLD-CONST".to_string()])
                .expect("sup map");
        assert_eq!(sup_map.get("ADR-OLD").map(String::as_str), Some("ADR-NEW"));
        assert_eq!(sup_map.get("ADR-OLD-CONST").map(String::as_str), Some("AX-001"));
        drop(conn);

        let recall = engine
            .recall_context(&RecallRequest {
                query: "zephyrine governance enforcement",
                namespace: &ns,
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 2048,
                now_iso_opt: None,
            })
            .expect("recall");
        assert!(
            recall.revoked_decisions.iter().any(|r| {
                r.uid == "ADR-OLD" && r.superseded_by.as_deref() == Some("ADR-NEW")
            }),
            "recall must populate superseded_by: {:?}",
            recall.revoked_decisions
        );
        let xml = recall.to_xml_envelope("nonce1234");
        assert!(xml.contains("superseded_by=\"ADR-NEW\""), "xml missing superseded_by: {xml}");

        let ledger = AuditLedgerStore::open(&dir.join("events.sqlite")).expect("ledger");
        assert!(ledger.verify_chain().expect("verify").ok);
        let entries = ledger.list_entries(10).expect("entries");
        assert!(entries.iter().any(|e| {
            e.action == "ADR_REVOKE"
                && e.target_uid.as_deref() == Some("ADR-OLD")
                && e.detail_json.contains("\"superseded_by\":\"ADR-NEW\"")
                && e.detail_json.contains("\"edges_inserted\":1")
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_with_invalid_superseded_by_fails_closed_without_deprecating_target() {
        let dir = fresh_dir("failclosed");
        let db = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&dir, None);
        let engine = CortexEngine::open(&db, None, None, None, 2).expect("open");
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-TARGET",
                title: "Active Target",
                body: "Body.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-PROV",
                title: "Provisional Draft",
                body: "Draft.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::Provisional,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-DEP",
                title: "Deprecated Rule",
                body: "Old.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Deprecated,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-MID",
                title: "Mid Chain",
                body: "Mid.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-LEAF",
                title: "Leaf Chain",
                body: "Leaf.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            "ws:foreign000000000000000000000000",
            SeedSpec {
                uid: "ADR-FOREIGN",
                title: "Foreign ADR",
                body: "Other workspace.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        // Seed 2-hop chain `ADR-TARGET -> ADR-MID -> ADR-LEAF` so linking `ADR-LEAF -> ADR-TARGET` cycles.
        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            for (id, src, dst) in [
                ("EDGE-CHAIN-1", "ADR-TARGET", "ADR-MID"),
                ("EDGE-CHAIN-2", "ADR-MID", "ADR-LEAF"),
            ] {
                insert_edge_for_namespace(
                    &conn,
                    &ns,
                    &NewEdge {
                        edge_id: id.to_string(),
                        src_uid: src.to_string(),
                        dst_uid: dst.to_string(),
                        relation: EdgeRelation::Supersedes,
                        weight: 1.0,
                        stage_status: StageStatus::Active,
                        valid_from: "2026-01-02T00:00:00Z".to_string(),
                        updated_at: "2026-01-02T00:00:00Z".to_string(),
                    },
                )
                .expect("seed chain");
            }
        }
        drop(engine);

        for bad in ["", "   ", "ADR-NEW\n", "ADR-TARGET", "ADR-MISSING", "ADR-PROV", "ADR-DEP", "ADR-LEAF"] {
            let code = run_ok_tty(&dir, &db, "ADR-TARGET", "bad replace", Some(bad));
            assert_eq!(
                code,
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                "expected EXIT 64 for --superseded-by `{bad:?}`"
            );
        }

        // Cross-workspace replacement triggers BOLA denial (`EXIT 78`).
        let bola = run_ok_tty(&dir, &db, "ADR-TARGET", "cross ws", Some("ADR-FOREIGN"));
        assert_eq!(bola, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // Failed TTY verification fails closed (`EXIT 78`).
        let no_tty = run_adr_revoke_inner(
            AdrRevokeParams {
                uid_or_path: "ADR-TARGET".to_string(),
                reason: "no tty".to_string(),
                superseded_by: Some("ADR-MID".to_string()),
                workspace: Some(dir.clone()),
                explicit_db: Some(db.clone()),
                emit_json: false,
            },
            || Err("POLICY_TAMPER_DETECTED: headless".to_string()),
        );
        assert_eq!(no_tty, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // Verify target remained ACTIVE with zero new edges and zero pending HITL mutations.
        let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
        let conn = engine.cortex_pool().acquire().expect("conn");
        let target = get_node_by_namespace_and_uid(&conn, &ns, "ADR-TARGET")
            .expect("query")
            .expect("present");
        assert_eq!(target.stage_status, StageStatus::Active);
        assert!(list_pending_hitl_mutations(&conn, 50).expect("hitl").is_empty());
        assert_eq!(list_active_edges(&conn).expect("edges").len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_superseded_by_enforces_team_rbac_solo_quorum_floor_and_idempotency() {
        let dir = fresh_dir("rbac-idemp");
        let db = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&dir, None);
        let engine = CortexEngine::open(&db, None, None, None, 2).expect("open");
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-TWO-WAY",
                title: "Reversible Decision",
                body: "Body.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-ONE-WAY",
                title: "Irreversible Replacement",
                body: "Body.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::OneWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        seed_node(
            &engine,
            &ns,
            SeedSpec {
                uid: "ADR-TWO-WAY-2",
                title: "Second Reversible Decision",
                body: "Body.",
                node_type: NodeType::Decision,
                reversibility: Reversibility::TwoWayDoor,
                epistemic: EpistemicStatus::HumanVerified,
                stage: StageStatus::Active,
            },
        );
        drop(engine);

        // Solo quorum conjunction: policy.lock.json requires quorum 2 for one_way_door -> revoking
        // two_way_door ADR-TWO-WAY with one_way_door ADR-ONE-WAY must fail closed (`EXIT 78`).
        let controls = PolicyControls {
            quorum_one_way_door: 2,
            ..Default::default()
        };
        let lock = compute_policy_lock(&dir, &controls, &[]).expect("lock");
        write_policy_lock_nofollow(&dir, &lock).expect("write lock");

        let solo_blocked = run_ok_tty(&dir, &db, "ADR-TWO-WAY", "upgrade", Some("ADR-ONE-WAY"));
        assert_eq!(solo_blocked, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // Remove lockfile for idempotency & post-revoke attachment checks.
        fs::remove_file(dir.join("policy.lock.json")).expect("rm lock");

        // 1. Omitted `--superseded-by` deprecates with 0 edges, then re-running WITH `--superseded-by`
        //    idempotently attaches the edge without tripping SQLite HITL trigger.
        assert_eq!(run_ok_tty(&dir, &db, "ADR-TWO-WAY", "retire first", None), ExitCode::from(EXIT_OK));
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
            let conn = engine.cortex_pool().acquire().expect("conn");
            assert!(list_active_edges(&conn).expect("edges").is_empty());
        }
        assert_eq!(
            run_ok_tty(&dir, &db, "ADR-TWO-WAY", "attach link", Some("ADR-ONE-WAY")),
            ExitCode::from(EXIT_OK)
        );
        // 2. Re-running again with same `--superseded-by` is cleanly idempotent (still 1 edge).
        assert_eq!(
            run_ok_tty(&dir, &db, "ADR-TWO-WAY", "retry link", Some("ADR-ONE-WAY")),
            ExitCode::from(EXIT_OK)
        );
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
            let conn = engine.cortex_pool().acquire().expect("conn");
            assert_eq!(list_active_edges(&conn).expect("edges").len(), 1);
            let sup = resolve_superseded_by_map(&conn, &ns, &["ADR-TWO-WAY".to_string()]).expect("sup");
            assert_eq!(sup.get("ADR-TWO-WAY").map(String::as_str), Some("ADR-ONE-WAY"));
        }

        // 3. Team mode (`_genesis/maintainers.toml` present): `--superseded-by` fails closed `EXIT 78`
        //    with zero mutations, while omitted `--superseded-by` stages `PENDING` `DEPRECATE`.
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::write(
            dir.join("_genesis/maintainers.toml"),
            r#"version = 1
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = "alice"
role = "architect"
pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForRevokeTest0000000000000000000"
"#,
        )
        .expect("write maintainers");
        let team_blocked =
            run_ok_tty(&dir, &db, "ADR-TWO-WAY-2", "team link", Some("ADR-ONE-WAY"));
        assert_eq!(team_blocked, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
            let conn = engine.cortex_pool().acquire().expect("conn");
            let n = get_node_by_namespace_and_uid(&conn, &ns, "ADR-TWO-WAY-2")
                .expect("q")
                .expect("node");
            assert_eq!(n.stage_status, StageStatus::Active);
            assert!(list_pending_hitl_mutations(&conn, 50).expect("hitl").is_empty());
        }
        assert_eq!(
            run_ok_tty(&dir, &db, "ADR-TWO-WAY-2", "team revoke", None),
            ExitCode::from(EXIT_OK)
        );
        {
            let engine = CortexEngine::open(&db, None, None, None, 2).expect("reopen");
            let conn = engine.cortex_pool().acquire().expect("conn");
            assert_eq!(list_pending_hitl_mutations(&conn, 50).expect("hitl").len(), 1);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_atomic_revoke_tx_forbids_constitutional_target_and_records_multi_approvals() {
        use cortex_core::db::insert_node_attested;
        let pool = cortex_core::SqlitePool::open_cortex_in_memory(2).expect("pool");
        let mut conn = pool.acquire().expect("conn");
        let ns = "ws:atomic-sup-multi";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "seed".to_string(),
        };

        let ax = insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-IMMUTABLE".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Axiom,
                title: "Immutable Axiom".to_string(),
                body: "Constitutional rule.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Constitutional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed ax");
        let old_adr = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-OLD-M2".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Old Auth".to_string(),
                body: "Old auth policy.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed old");
        let new_adr = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-NEW-M2".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "New Auth".to_string(),
                body: "New auth policy.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-12-10T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-10T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed new");

        let approvals = [
            RevokeApproval {
                reviewer_id: "alice",
                channel: "maintainer_sshsig",
                signature: Some("sig-alice"),
            },
            RevokeApproval {
                reviewer_id: "bob",
                channel: "maintainer_sshsig",
                signature: Some("sig-bob"),
            },
        ];

        // 1. CONSTITUTIONAL target is rejected when forbid_constitutional_target is true.
        let ax_err = execute_atomic_revoke_tx(
            &mut conn,
            &RevokeTxRequest {
                namespace: ns,
                target_uid: &ax.uid,
                superseded_by_uid: Some(&new_adr.uid),
                mut_id: "HITL-SUP-AX-ERR",
                actor: "alice",
                reason: "attempt supersede axiom",
                approvals: &approvals,
                forbid_constitutional_target: true,
                revocation_kind: None,
            },
        )
        .err()
        .expect("constitutional target must fail closed");
        assert_eq!(ax_err.0, CanonicalExitCode::PolicyTamperDetected);
        assert!(ax_err.1.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"));

        // 2. Multi-maintainer approvals record ALL M rows and atomically deprecate + link.
        let outcome = execute_atomic_revoke_tx(
            &mut conn,
            &RevokeTxRequest {
                namespace: ns,
                target_uid: &old_adr.uid,
                superseded_by_uid: Some(&new_adr.uid),
                mut_id: "HITL-SUP-M2-OK",
                actor: "alice",
                reason: "superseded by ADR-NEW-M2",
                approvals: &approvals,
                forbid_constitutional_target: true,
                revocation_kind: None,
            },
        )
        .expect("atomic revoke+supersede");
        assert!(!outcome.already_deprecated);
        assert_eq!(outcome.updated_node.stage_status, StageStatus::Deprecated);
        assert!(outcome.inserted_edge.is_some());
        let approval_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM hitl_approvals WHERE mutation_id = ?1 AND channel = 'maintainer_sshsig'",
                params!["HITL-SUP-M2-OK"],
                |r| r.get(0),
            )
            .expect("count approvals");
        assert_eq!(approval_count, 2);

        // 3. HumanVerified NodeType::Axiom target is rejected under forbid_constitutional_target,
        //    and non-Decision Rule cannot supersede a Decision ADR.
        let hv_ax = insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-HV-LOCKED".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Axiom,
                title: "HumanVerified Axiom".to_string(),
                body: "Immutable axiom node.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-01-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(365),
                created_at: "2026-01-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed hv axiom");
        let hv_ax_err = execute_atomic_revoke_tx(
            &mut conn,
            &RevokeTxRequest {
                namespace: ns,
                target_uid: &hv_ax.uid,
                superseded_by_uid: Some(&new_adr.uid),
                mut_id: "HITL-SUP-HV-AX",
                actor: "alice",
                reason: "attempt supersede hv axiom",
                approvals: &approvals,
                forbid_constitutional_target: true,
                revocation_kind: None,
            },
        )
        .err()
        .expect("HumanVerified Axiom target must fail closed");
        assert_eq!(hv_ax_err.0, CanonicalExitCode::PolicyTamperDetected);
        assert!(hv_ax_err.1.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"));

        let rule_node = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-NO-SUP-DEC".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Standing Rule".to_string(),
                body: "Must not supersede a Decision ADR.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-01-02T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-01-02T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed rule");
        let dec_target = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-PROTECTED-DEC".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Protected Decision".to_string(),
                body: "## Decision\n\nProtected.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-01-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-01-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed protected decision");
        let rule_err = execute_atomic_revoke_tx(
            &mut conn,
            &RevokeTxRequest {
                namespace: ns,
                target_uid: &dec_target.uid,
                superseded_by_uid: Some(&rule_node.uid),
                mut_id: "HITL-SUP-RULE-DEC",
                actor: "alice",
                reason: "rule superseding decision",
                approvals: &approvals,
                forbid_constitutional_target: true,
                revocation_kind: None,
            },
        )
        .err()
        .expect("Rule superseding Decision must fail closed");
        assert_eq!(rule_err.0, CanonicalExitCode::ShallowRepoOrUsage);
        assert!(rule_err.1.contains("DECISION_SUPERSEDES_FORBIDDEN"));
    }
}
