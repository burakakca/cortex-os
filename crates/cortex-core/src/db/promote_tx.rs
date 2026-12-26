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
    EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NodeRecord, NodeType,
    Sensitivity, StageStatus,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_epistemic_meta: Option<crate::schema_v6::AdrEpistemicMetaRecord>,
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

/// Fail-closed validation of a `supersedes_uid` target within verified `namespace` enforcing
/// caller `target_node_type`: rejects self-supersession, missing/cross-namespace UIDs,
/// `CONSTITUTIONAL` or `NodeType::Axiom` targets (`CONSTITUTIONAL_SUPERSEDES_FORBIDDEN`),
/// non-`Decision` proposals superseding a `NodeType::Decision` ADR (`DECISION_SUPERSEDES_FORBIDDEN`),
/// and any non-`ACTIVE` or non-`HUMAN_VERIFIED` target.
pub fn validate_supersedes_target_for_node_type_in_namespace(
    conn: &Connection,
    namespace: &str,
    target_uid: &str,
    target_node_type: NodeType,
    supersedes_uid: &str,
) -> rusqlite::Result<NodeRecord> {
    let (ns, tid, sup) = (namespace.trim(), target_uid.trim(), supersedes_uid.trim());
    if ns.is_empty() {
        return Err(attestation_err("NAMESPACE_BOLA_DENIED: supersedes target validation requires verified non-empty namespace"));
    }
    if sup.is_empty() || sup.contains('\0') {
        return Err(attestation_err("SUPERSEDES_TARGET_INVALID: supersedes_uid must be non-empty without NUL bytes"));
    }
    if sup == tid {
        return Err(attestation_err(format!("SUPERSEDES_SELF_FORBIDDEN: node '{tid}' cannot supersede itself")));
    }
    let old_node = get_node_by_namespace_and_uid(conn, ns, sup)?.ok_or_else(|| {
        attestation_err(format!("SUPERSEDES_TARGET_NOT_FOUND: target '{sup}' does not exist in namespace '{ns}'"))
    })?;
    if old_node.namespace != ns {
        return Err(attestation_err(format!("NAMESPACE_BOLA_DENIED: target '{sup}' does not belong to namespace '{ns}'")));
    }
    if old_node.epistemic_status == EpistemicStatus::Constitutional
        || old_node.node_type == NodeType::Axiom
    {
        return Err(attestation_err(format!(
            "CONSTITUTIONAL_SUPERSEDES_FORBIDDEN: PROMOTE_TEACH_RULE cannot supersede CONSTITUTIONAL or AXIOM node '{sup}'"
        )));
    }
    if old_node.node_type == NodeType::Decision && target_node_type != NodeType::Decision {
        return Err(attestation_err(format!(
            "DECISION_SUPERSEDES_FORBIDDEN: non-DECISION node '{tid}' ({}) cannot supersede DECISION ADR '{sup}'; use the Git ADR supersession workflow instead",
            target_node_type.as_str()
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

/// Backward-compatible fail-closed wrapper resolving `target_uid`'s [`NodeType`] in `namespace`
/// (defaulting absent targets fail-closed to [`NodeType::Rule`]) before delegating to
/// [`validate_supersedes_target_for_node_type_in_namespace`].
pub fn validate_supersedes_target_in_namespace(
    conn: &Connection,
    namespace: &str,
    target_uid: &str,
    supersedes_uid: &str,
) -> rusqlite::Result<NodeRecord> {
    let (ns, tid, sup) = (namespace.trim(), target_uid.trim(), supersedes_uid.trim());
    let target_node_type =
        if !ns.is_empty() && !tid.is_empty() && !sup.is_empty() && !sup.contains('\0') && sup != tid
        {
            get_node_by_namespace_and_uid(conn, ns, tid)?
                .map(|n| n.node_type)
                .unwrap_or(NodeType::Rule)
        } else {
            NodeType::Rule
        };
    validate_supersedes_target_for_node_type_in_namespace(conn, ns, tid, target_node_type, sup)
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
        let superseded_epistemic_meta = match &superseded_node {
            Some(old) => crate::db::adr_epistemic_ops::get_adr_epistemic_meta(tx, ns, &old.uid)?,
            None => None,
        };
        return Ok(PromoteTeachRuleOutcome {
            mutation_id: row.mutation_id,
            apply_ts: target_node.valid_from.clone(),
            promoted_node: target_node,
            superseded_node,
            supersedes_edge: None,
            deprecated_conflict_edges: Vec::new(),
            superseded_epistemic_meta,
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
        Some(old_uid) => Some(validate_supersedes_target_for_node_type_in_namespace(
            tx,
            ns,
            &target_node.uid,
            target_node.node_type,
            old_uid,
        )?),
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

    let (superseded_node, supersedes_edge, deprecated_conflict_edges, superseded_epistemic_meta) = if let Some(old_node) = old_node_opt {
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
        let superseded_meta = crate::db::adr_epistemic_ops::set_adr_revocation_kind_if_unset_in_tx(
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
        (Some(deprecated_node), Some(edge), dep_conflicts, superseded_meta)
    } else {
        (None, None, Vec::new(), None)
    };

    Ok(PromoteTeachRuleOutcome {
        mutation_id: row.mutation_id,
        promoted_node,
        superseded_node,
        supersedes_edge,
        deprecated_conflict_edges,
        superseded_epistemic_meta,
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
    let vec = crate::bpe_budget::embed_node_passage(
        embedder,
        outcome.promoted_node.node_type,
        &outcome.promoted_node.title,
        &outcome.promoted_node.body,
    );
    rcu.upsert_node(conn_opt, IndexedNode::from_record(&outcome.promoted_node), vec, &outcome.apply_ts)?;
    if let Some(old) = &outcome.superseded_node {
        rcu.mark_deprecated_in_namespace(
            conn_opt, &old.namespace, &old.uid, old.rowid_id, old.wal_seq.max(0) as u64, &outcome.apply_ts,
        )?;
    }
    if let Some(meta) = &outcome.superseded_epistemic_meta {
        rcu.apply_epistemic_meta_mutation(meta);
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
    if let Some(meta) = &outcome.superseded_epistemic_meta {
        max_wal = max_wal.max(meta.wal_seq.max(0) as u64);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        SqlitePool, insert_node, insert_node_attested, request_hitl_mutation_for_namespace_v5,
    };
    use crate::schema::{NewNode, Reversibility};

    #[test]
    fn promote_tx_enforces_trimmed_self_guard_legacy_rule_block_and_decision_to_decision_success() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:promote-tx-guard";
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "ab".repeat(32),
        };
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-OLD-1".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Legacy ADR".to_string(),
                body: "## Decision\n\nOld decision.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed old adr");

        // 1. Untrimmed whitespace-padded target_uid must still trip SUPERSEDES_SELF_FORBIDDEN.
        let self_err = validate_supersedes_target_in_namespace(&conn, ns, " ADR-OLD-1 ", "ADR-OLD-1")
            .expect_err("whitespace-padded self-supersession must fail");
        assert!(
            self_err.to_string().contains("SUPERSEDES_SELF_FORBIDDEN"),
            "{self_err}"
        );

        // 2. Legacy pre-upgrade PENDING Rule mutation carrying supersedes_uid = ADR-OLD-1 fails
        //    closed inside promote_teach_rule_atomic with DECISION_SUPERSEDES_FORBIDDEN.
        let prov_rule = insert_node(
            &conn,
            &NewNode {
                uid: "PROV-LEGACY-RULE".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Legacy Rule".to_string(),
                body: "Body".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-12-02T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-02T00:00:00Z".to_string(),
            },
        )
        .expect("seed prov rule");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "MUT-LEGACY-RULE",
            ns,
            &prov_rule.uid,
            prov_rule.rev_seq,
            HitlAction::PromoteTeachRule,
            "ugate_v2_escalate_conflict",
            "legacy escalation",
            "2026-12-02T00:00:00Z",
            Some("ADR-OLD-1"),
            None,
        )
        .expect("seed legacy mut");
        let legacy_err = promote_teach_rule_atomic(
            &conn,
            &PromoteTeachRuleRequest {
                namespace: ns,
                mutation_id: "MUT-LEGACY-RULE",
                supersedes_override: None,
                target_sensitivity: None,
                reason: "approve legacy",
                now_iso: "2026-12-25T12:00:00Z",
                attestation: Some(&att),
                allow_pre_approved: false,
            },
        )
        .expect_err("legacy Rule -> Decision mutation must fail closed");
        assert!(
            legacy_err.to_string().contains("DECISION_SUPERSEDES_FORBIDDEN"),
            "{legacy_err}"
        );

        // 3. Decision -> Decision promotion via promote_teach_rule_atomic succeeds cleanly.
        let prov_dec = insert_node(
            &conn,
            &NewNode {
                uid: "ADR-NEW-2".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Replacement ADR".to_string(),
                body: "## Decision\n\nReplacement decision.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-03T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-03T00:00:00Z".to_string(),
            },
        )
        .expect("seed prov dec");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "MUT-DEC-SUP",
            ns,
            &prov_dec.uid,
            prov_dec.rev_seq,
            HitlAction::PromoteTeachRule,
            "human",
            "decision replacement",
            "2026-12-03T00:00:00Z",
            Some("ADR-OLD-1"),
            None,
        )
        .expect("seed dec mut");
        let ok = promote_teach_rule_atomic(
            &conn,
            &PromoteTeachRuleRequest {
                namespace: ns,
                mutation_id: "MUT-DEC-SUP",
                supersedes_override: None,
                target_sensitivity: None,
                reason: "approve decision replacement",
                now_iso: "2026-12-25T12:01:00Z",
                attestation: Some(&att),
                allow_pre_approved: false,
            },
        )
        .expect("Decision -> Decision promotion must succeed");
        assert_eq!(ok.promoted_node.uid, "ADR-NEW-2");
        assert_eq!(
            ok.superseded_node.as_ref().map(|n| (n.uid.as_str(), n.stage_status)),
            Some(("ADR-OLD-1", StageStatus::Deprecated))
        );
        let meta = ok
            .superseded_epistemic_meta
            .as_ref()
            .expect("superseded_epistemic_meta must be captured");
        assert_eq!(
            meta.revocation_kind.as_deref(),
            Some("superseded_by_evolution")
        );
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        // Seed old node + cached epistemic meta before applying promotion outcome to verify both
        // stale-meta eviction and `last_wal_seq` advancement for `QueryLruCache` invalidation.
        let mut pre_old = ok.superseded_node.clone().unwrap();
        pre_old.stage_status = StageStatus::Active;
        let old_vec = embedder.embed_passage(&pre_old.title, &pre_old.body);
        rcu.upsert_node(Some(&conn), IndexedNode::from_record(&pre_old), old_vec, &pre_old.valid_from)
            .expect("seed old node in RCU");
        rcu.apply_epistemic_meta_mutation(meta);
        assert!(
            rcu.load_snapshot()
                .epistemic
                .epistemic_meta
                .contains_key(&(ns.to_string(), "ADR-OLD-1".to_string()))
        );
        apply_promotion_outcome_to_rcu(Some(&conn), &rcu, &embedder, &ok)
            .expect("apply promotion outcome to RCU");
        let snap = rcu.load_snapshot();
        assert!(
            !snap
                .epistemic
                .epistemic_meta
                .contains_key(&(ns.to_string(), "ADR-OLD-1".to_string())),
            "deprecated superseded node must evict stale cached epistemic_meta"
        );
        assert!(
            snap.last_wal_seq >= meta.wal_seq.max(0) as u64,
            "apply_promotion_outcome_to_rcu must advance last_wal_seq past superseded_epistemic_meta.wal_seq"
        );
    }
}
