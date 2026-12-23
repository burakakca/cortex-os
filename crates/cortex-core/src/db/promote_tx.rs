//! Unified atomic `PROMOTE_TEACH_RULE` + `SUPERSEDES` transaction contract (`ADR-0009` §3).
//!
//! Shared across all four promotion pathways (CLI `approve [--supersede]`, TUI/Web UI daemon
//! admin RPC, core `execute_approve_teach_rule`, and legacy `outbox resolve` /
//! `promote_provisional_teach_rule_in_namespace`). Enforces fail-closed namespace BOLA isolation,
//! strict `CONSTITUTIONAL` immunity, monotonic `apply_ts > MAX(new.valid_from, old.valid_from)`,
//! `trg_nodes_archive_revision`, `SUPERSEDES` edge insertion, `pending_compaction_ops` journaling,
//! and live `RcuIndex` upsert + tombstone application.

#![forbid(unsafe_code)]

use crate::db::edges_ops::{insert_edge_for_namespace, log_pending_compaction_op};
use crate::db::migrations::record_hitl_approval;
use crate::db::nodes::{
    ApprovalAttestation, attestation_err, get_hitl_mutation_row, get_node_by_namespace_and_uid,
    read_cortex_meta, resolve_attestation_approval_rows,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::schema::{
    EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NodeRecord, Sensitivity,
    StageStatus,
};
use crate::tensor::Embedder;
use crate::util::next_monotonic_iso;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// Input contract for unified atomic `PROMOTE_TEACH_RULE` promotion (`ADR-0009` §3.3).
#[derive(Debug, Clone)]
pub struct PromoteTeachRuleRequest<'a> {
    pub namespace: &'a str,
    pub mutation_id: &'a str,
    /// Optional explicit override taking precedence over `pending_hitl_mutations.supersedes_uid`.
    pub supersedes_override: Option<&'a str>,
    /// Optional sensitivity to assign to the promoted node (preserves existing when `None`).
    pub target_sensitivity: Option<Sensitivity>,
    pub reason: &'a str,
    pub now_iso: &'a str,
    /// Optional verified human approval attestation persisted to `hitl_approvals` in the same tx.
    pub attestation: Option<&'a ApprovalAttestation>,
    /// Permit executing promotion when the caller has already marked `pending_hitl_mutations`
    /// `'APPROVED'` inside the same transaction (e.g. quorum-verified flows / `outbox resolve`).
    pub allow_pre_approved: bool,
}

/// Structured result of an atomic `PROMOTE_TEACH_RULE` transaction so callers can update live
/// `RcuIndex` and append `AuditLedgerStore` entries deterministically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromoteTeachRuleOutcome {
    pub mutation_id: String,
    pub promoted_node: NodeRecord,
    pub superseded_node: Option<NodeRecord>,
    pub supersedes_edge: Option<EdgeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deprecated_conflict_edges: Vec<EdgeRecord>,
    pub apply_ts: String,
    pub idempotent_replay: bool,
}

fn normalize_optional_uid(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

fn deterministic_supersedes_edge_id(
    namespace: &str,
    new_uid: &str,
    old_uid: &str,
    mutation_id: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    for part in ["cortex-supersedes-edge-v5", namespace, new_uid, old_uid, mutation_id] {
        hasher.update(part.as_bytes());
        hasher.update(b"\0");
    }
    format!("EDGE-SUP-{}", &hasher.finalize().to_hex()[..16])
}

/// Fail-closed validation of a `supersedes_uid` target within verified `namespace`:
/// rejects self-supersession, missing/cross-namespace UIDs, `CONSTITUTIONAL` targets, and any
/// non-`ACTIVE` or non-`HUMAN_VERIFIED` node.
pub fn validate_supersedes_target_in_namespace(
    conn: &Connection,
    namespace: &str,
    target_uid: &str,
    supersedes_uid: &str,
) -> rusqlite::Result<NodeRecord> {
    let (ns, sup) = (namespace.trim(), supersedes_uid.trim());
    if ns.is_empty() {
        return Err(attestation_err("NAMESPACE_BOLA_DENIED: supersedes target validation requires verified non-empty namespace"));
    }
    if sup.is_empty() || sup.contains('\0') {
        return Err(attestation_err("SUPERSEDES_TARGET_INVALID: supersedes_uid must be non-empty without NUL bytes"));
    }
    if sup == target_uid {
        return Err(attestation_err(format!("SUPERSEDES_SELF_FORBIDDEN: node '{target_uid}' cannot supersede itself")));
    }
    let old_node = get_node_by_namespace_and_uid(conn, ns, sup)?.ok_or_else(|| {
        attestation_err(format!("SUPERSEDES_TARGET_NOT_FOUND: target '{sup}' does not exist in namespace '{ns}'"))
    })?;
    if old_node.namespace != ns {
        return Err(attestation_err(format!("NAMESPACE_BOLA_DENIED: target '{sup}' does not belong to namespace '{ns}'")));
    }
    if old_node.epistemic_status == EpistemicStatus::Constitutional {
        return Err(attestation_err(format!(
            "CONSTITUTIONAL_SUPERSEDES_FORBIDDEN: PROMOTE_TEACH_RULE cannot supersede CONSTITUTIONAL node '{sup}'"
        )));
    }
    if old_node.epistemic_status != EpistemicStatus::HumanVerified {
        return Err(attestation_err(format!(
            "SUPERSEDES_TARGET_INVALID: superseded node '{sup}' must be HUMAN_VERIFIED (got {})",
            old_node.epistemic_status.as_str()
        )));
    }
    if old_node.stage_status != StageStatus::Active {
        return Err(attestation_err(format!(
            "SUPERSEDES_TARGET_INVALID: superseded node '{sup}' must be ACTIVE (got {})",
            old_node.stage_status.as_str()
        )));
    }
    Ok(old_node)
}

/// Execute unified atomic `PROMOTE_TEACH_RULE` (+ optional `SUPERSEDES`) inside a caller-owned
/// active `BEGIN IMMEDIATE` transaction (`ADR-0009` §3.3).
pub fn promote_teach_rule_in_tx(
    tx: &Connection,
    req: &PromoteTeachRuleRequest<'_>,
) -> rusqlite::Result<PromoteTeachRuleOutcome> {
    let ns = req.namespace.trim();
    if ns.is_empty() {
        return Err(attestation_err("NAMESPACE_BOLA_DENIED: promote_teach_rule requires verified non-empty namespace"));
    }
    let row = get_hitl_mutation_row(tx, req.mutation_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    if row.target_namespace != ns {
        return Err(attestation_err(format!(
            "NAMESPACE_BOLA_DENIED: mutation '{}' targets namespace '{}', caller bound to '{ns}'",
            req.mutation_id, row.target_namespace
        )));
    }
    if row.requested_action != HitlAction::PromoteTeachRule.as_str() {
        return Err(attestation_err(format!(
            "INVALID_HITL_ACTION: mutation '{}' has action '{}', expected PROMOTE_TEACH_RULE",
            req.mutation_id, row.requested_action
        )));
    }

    let target_node = get_node_by_namespace_and_uid(tx, ns, &row.target_uid)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    let override_sup = normalize_optional_uid(req.supersedes_override);
    let stored_sup = normalize_optional_uid(row.supersedes_uid.as_deref());
    let effective_supersedes = override_sup.or(stored_sup);

    if row.status == "APPROVED" && target_node.epistemic_status == EpistemicStatus::HumanVerified {
        if let Some(ov) = override_sup && stored_sup != Some(ov) {
            return Err(attestation_err(format!(
                "SUPERSEDES_IMMUTABLE_ON_REPLAY: mutation '{}' already approved with supersedes_uid={stored_sup:?}, cannot override to '{ov}'",
                req.mutation_id
            )));
        }
        let superseded_node = match stored_sup {
            Some(old_uid) => get_node_by_namespace_and_uid(tx, ns, old_uid)?,
            None => None,
        };
        return Ok(PromoteTeachRuleOutcome {
            mutation_id: row.mutation_id,
            apply_ts: target_node.valid_from.clone(),
            promoted_node: target_node,
            superseded_node,
            supersedes_edge: None,
            deprecated_conflict_edges: Vec::new(),
            idempotent_replay: true,
        });
    }

    if row.status != "PENDING" && !(req.allow_pre_approved && row.status == "APPROVED") {
        return Err(attestation_err(format!("MUTATION_NOT_PENDING: mutation '{}' has status '{}'", req.mutation_id, row.status)));
    }
    if target_node.epistemic_status != EpistemicStatus::Provisional {
        return Err(attestation_err(format!(
            "TARGET_NOT_PROVISIONAL: node '{}' has epistemic_status '{}'",
            target_node.uid, target_node.epistemic_status.as_str()
        )));
    }
    if target_node.stage_status != StageStatus::Active {
        return Err(attestation_err(format!(
            "TARGET_NOT_ACTIVE: node '{}' has stage_status '{}'",
            target_node.uid, target_node.stage_status.as_str()
        )));
    }
    if target_node.rev_seq != row.target_rev_seq {
        return Err(attestation_err(format!(
            "TARGET_REV_SEQ_MISMATCH: mutation '{}' targets rev_seq {}, live node has {}",
            req.mutation_id, row.target_rev_seq, target_node.rev_seq
        )));
    }

    let old_node_opt = match effective_supersedes {
        Some(old_uid) => Some(validate_supersedes_target_in_namespace(tx, ns, &target_node.uid, old_uid)?),
        None => None,
    };

    let ts_after_new = next_monotonic_iso(&target_node.valid_from, req.now_iso);
    let apply_ts = match &old_node_opt {
        Some(old_node) => next_monotonic_iso(&old_node.valid_from, &ts_after_new),
        None => ts_after_new,
    };

    if let Some(att) = req.attestation {
        for (reviewer_id, channel, sig_digest) in
            resolve_attestation_approval_rows(EpistemicStatus::HumanVerified, att)?
        {
            let _ = record_hitl_approval(tx, req.mutation_id, &reviewer_id, channel, Some(&sig_digest), &apply_ts)?;
        }
    }

    if row.status == "PENDING" {
        let updated_mut = tx.execute(
            "UPDATE pending_hitl_mutations SET status = 'APPROVED', resolved_at = ?2, supersedes_uid = ?3
             WHERE mutation_id = ?1 AND target_namespace = ?4 AND status = 'PENDING'",
            params![req.mutation_id, apply_ts, effective_supersedes, ns],
        )?;
        if updated_mut != 1 {
            return Err(attestation_err(format!("CONCURRENT_HITL_TRANSITION: expected 1 row updated for '{}', got {updated_mut}", req.mutation_id)));
        }
    } else if override_sup.is_some() && stored_sup != effective_supersedes {
        let updated_mut = tx.execute(
            "UPDATE pending_hitl_mutations SET supersedes_uid = ?2
             WHERE mutation_id = ?1 AND target_namespace = ?3 AND status = 'APPROVED'",
            params![req.mutation_id, effective_supersedes, ns],
        )?;
        if updated_mut != 1 {
            return Err(attestation_err(format!("CONCURRENT_HITL_TRANSITION: failed updating supersedes_uid for '{}'", req.mutation_id)));
        }
    }

    let effective_sens = req.target_sensitivity.unwrap_or(target_node.sensitivity);
    let promoted_rows = tx.execute(
        "UPDATE nodes
         SET epistemic_status = 'HUMAN_VERIFIED', sensitivity = ?3, valid_from = ?4, change_reason = ?5, updated_at = ?4
         WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?6 AND epistemic_status = 'PROVISIONAL' AND stage_status = 'ACTIVE'",
        params![ns, target_node.uid, effective_sens.as_str(), apply_ts, req.reason, target_node.rev_seq],
    )?;
    if promoted_rows != 1 {
        return Err(attestation_err(format!("PROMOTE_NODE_FAILED: expected 1 promoted row for '{}', got {promoted_rows}", target_node.uid)));
    }
    let promoted_node = get_node_by_namespace_and_uid(tx, ns, &target_node.uid)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;

    let snapshot_epoch = read_cortex_meta(tx).map(|m| m.snapshot_epoch).unwrap_or(0);
    let _ = log_pending_compaction_op(
        tx, snapshot_epoch, "UPSERT_ACTIVE", promoted_node.rowid_id, &promoted_node.uid,
        promoted_node.wal_seq.max(0) as u64, &apply_ts,
    )?;

    let (superseded_node, supersedes_edge, deprecated_conflict_edges) = if let Some(old_node) = old_node_opt {
        let dep_reason = format!("superseded by {} ({})", promoted_node.uid, req.mutation_id);
        let dep_rows = tx.execute(
            "UPDATE nodes SET stage_status = 'DEPRECATED', valid_from = ?3, change_reason = ?4, updated_at = ?3
             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5 AND stage_status = 'ACTIVE' AND epistemic_status = 'HUMAN_VERIFIED'",
            params![ns, old_node.uid, apply_ts, dep_reason, old_node.rev_seq],
        )?;
        if dep_rows != 1 {
            return Err(attestation_err(format!("SUPERSEDES_DEPRECATE_FAILED: expected 1 deprecated row for '{}', got {dep_rows}", old_node.uid)));
        }
        let mut dep_conflicts =
            crate::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
                tx,
                ns,
                &old_node.uid,
                &apply_ts,
                &dep_reason,
            )?
            .deprecated_conflict_edges;
        let _ = crate::db::adr_epistemic_ops::soft_deprecate_conflicting_amendment_in_tx(
            tx,
            ns,
            &promoted_node.uid,
            &old_node.uid,
            &apply_ts,
            &dep_reason,
        )?;
        dep_conflicts.extend(
            crate::db::conflicts_ops::soft_deprecate_conflicts_with_between_in_tx(
                tx,
                ns,
                &promoted_node.uid,
                &old_node.uid,
                &apply_ts,
                &dep_reason,
            )?,
        );
        let _ = crate::db::adr_epistemic_ops::set_adr_revocation_kind_if_unset_in_tx(
            tx,
            ns,
            &old_node.uid,
            "superseded_by_evolution",
            &apply_ts,
        )?;
        let deprecated_node = get_node_by_namespace_and_uid(tx, ns, &old_node.uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        let edge_id = deterministic_supersedes_edge_id(ns, &promoted_node.uid, &deprecated_node.uid, req.mutation_id);
        let edge = insert_edge_for_namespace(
            tx,
            ns,
            &NewEdge {
                edge_id,
                src_uid: promoted_node.uid.clone(),
                dst_uid: deprecated_node.uid.clone(),
                relation: EdgeRelation::Supersedes,
                weight: 1.0,
                stage_status: StageStatus::Active,
                valid_from: apply_ts.clone(),
                updated_at: apply_ts.clone(),
            },
        )?;
        let _ = log_pending_compaction_op(
            tx, snapshot_epoch, "TOMBSTONE_DEPRECATED", deprecated_node.rowid_id, &deprecated_node.uid,
            deprecated_node.wal_seq.max(0) as u64, &apply_ts,
        )?;
        (Some(deprecated_node), Some(edge), dep_conflicts)
    } else {
        (None, None, Vec::new())
    };

    Ok(PromoteTeachRuleOutcome {
        mutation_id: row.mutation_id,
        promoted_node,
        superseded_node,
        supersedes_edge,
        deprecated_conflict_edges,
        apply_ts,
        idempotent_replay: false,
    })
}

/// Execute unified atomic `PROMOTE_TEACH_RULE` promotion wrapped in a single `BEGIN IMMEDIATE`
/// transaction (or nested `SAVEPOINT` if `conn` is already inside an open transaction).
pub fn promote_teach_rule_atomic(
    conn: &Connection,
    req: &PromoteTeachRuleRequest<'_>,
) -> rusqlite::Result<PromoteTeachRuleOutcome> {
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_promote_teach_rule;" } else { "BEGIN IMMEDIATE;" })?;
    match promote_teach_rule_in_tx(conn, req) {
        Ok(outcome) => {
            conn.execute_batch(if use_savepoint { "RELEASE SAVEPOINT cortex_promote_teach_rule;" } else { "COMMIT;" })?;
            Ok(outcome)
        }
        Err(err) => {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT cortex_promote_teach_rule; RELEASE SAVEPOINT cortex_promote_teach_rule;"
            } else { "ROLLBACK;" });
            Err(err)
        }
    }
}

/// Apply a committed [`PromoteTeachRuleOutcome`] to the live in-memory [`RcuIndex`], returning
/// `true` iff any edge mutation was barrier-clamped by an in-flight compaction.
pub fn apply_promotion_outcome_to_rcu_checked(
    conn_opt: Option<&Connection>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    outcome: &PromoteTeachRuleOutcome,
) -> rusqlite::Result<bool> {
    let vec = embedder.embed_passage(&outcome.promoted_node.title, &outcome.promoted_node.body);
    rcu.upsert_node(conn_opt, IndexedNode::from_record(&outcome.promoted_node), vec, &outcome.apply_ts)?;
    if let Some(old) = &outcome.superseded_node {
        rcu.mark_deprecated_in_namespace(
            conn_opt, &old.namespace, &old.uid, old.rowid_id, old.wal_seq.max(0) as u64, &outcome.apply_ts,
        )?;
    }
    let mut edges: Vec<EdgeRecord> = outcome.deprecated_conflict_edges.clone();
    if let Some(edge) = &outcome.supersedes_edge {
        edges.push(edge.clone());
    }
    let edge_clamped = rcu.apply_edge_mutations(&edges);
    let mut max_wal = outcome.promoted_node.wal_seq.max(0) as u64;
    if let Some(old) = &outcome.superseded_node {
        max_wal = max_wal.max(old.wal_seq.max(0) as u64);
    }
    for e in &edges {
        max_wal = max_wal.max(e.wal_seq.max(0) as u64);
    }
    Ok(edge_clamped || rcu.advance_wal_seq_checked(max_wal))
}

/// Apply a committed [`PromoteTeachRuleOutcome`] to the live in-memory [`RcuIndex`]:
/// upserts the promoted node, tombstones any superseded node, and applies the `SUPERSEDES` edge.
pub fn apply_promotion_outcome_to_rcu(
    conn_opt: Option<&Connection>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    outcome: &PromoteTeachRuleOutcome,
) -> rusqlite::Result<()> {
    let _ = apply_promotion_outcome_to_rcu_checked(conn_opt, rcu, embedder, outcome)?;
    Ok(())
}
