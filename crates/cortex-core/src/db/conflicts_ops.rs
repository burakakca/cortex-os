//! Canonical symmetric `EdgeRelation::ConflictsWith` SQLite operations, cross-relation
//! precedence checks (`SUPERSEDES > AMENDS > CONFLICTS_WITH`), and unified verified-node
//! retirement link cascades (`ADR-20261223-63CB25`).

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::db::adr_epistemic_ops::{
    has_active_amendment_between, has_active_supersedes_edge_between,
    soft_deprecate_amendments_for_node_in_tx,
};
use crate::db::edges_ops::{get_edge_by_id, map_edge_row};
use crate::db::migrations::sqlite_table_exists;
use crate::db::nodes::{get_node_by_namespace_and_uid, list_nodes_by_namespace_and_uid_ci};
use crate::schema::{EdgeRecord, EpistemicStatus, NodeRecord, NodeType, StageStatus};
use crate::schema_v6::AdrAmendmentRecord;
use crate::util::next_monotonic_iso;
use rusqlite::{Connection, params};

pub const CONFLICTS_WITH_SUPERSEDES_COLLISION: &str = "CONFLICTS_WITH_SUPERSEDES_COLLISION";
pub const CONFLICTS_WITH_AMENDS_COLLISION: &str = "CONFLICTS_WITH_AMENDS_COLLISION";
pub const AMENDS_CONFLICTS_WITH_COLLISION: &str = "AMENDS_CONFLICTS_WITH_COLLISION";
pub const NO_ACTIVE_CONFLICT_EDGE: &str = "NO_ACTIVE_CONFLICT_EDGE";

/// Outcome of declaring or resolving a symmetric `CONFLICTS_WITH` edge.
#[derive(Debug, Clone, PartialEq)]
pub struct ConflictMutationOutcome {
    pub edge: EdgeRecord,
    pub changed: bool,
}

/// Combined epistemic links soft-deprecated when a verified node retires or downgrades.
#[derive(Debug, Clone, Default)]
pub struct RetiredEpistemicLinks {
    pub deprecated_amendments: Vec<AdrAmendmentRecord>,
    pub deprecated_conflict_edges: Vec<EdgeRecord>,
}

/// Result of resolving a node case-insensitively inside `namespace` with cross-namespace BOLA
/// detection.
#[derive(Debug, Clone)]
pub enum NodeLookupCiResult {
    Found(Box<NodeRecord>),
    NotFound,
    AmbiguousCaseVariants(Vec<String>),
    ForeignNamespaceBola(Vec<String>),
}

/// Order two exact stored UIDs canonically by `(uid.to_ascii_uppercase(), uid)` so symmetric
/// `CONFLICTS_WITH` pairs map deterministically to `(canon_src, canon_dst)` while preserving
/// exact stored casing for SQLite endpoint foreign-key triggers.
pub fn canonical_conflict_pair<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    let ka = a.to_ascii_uppercase();
    let kb = b.to_ascii_uppercase();
    if (ka.as_str(), a) <= (kb.as_str(), b) {
        (a, b)
    } else {
        (b, a)
    }
}

/// Derive a deterministic 64-bit namespace-scoped primary key for a canonical symmetric
/// `CONFLICTS_WITH` pair.
pub fn canonical_conflict_edge_id(
    namespace: &str,
    canon_src_uid: &str,
    canon_dst_uid: &str,
) -> String {
    let ns_hash = blake3::hash(namespace.as_bytes()).to_hex();
    let ns_prefix = &ns_hash[..16];
    let (s, d) = canonical_conflict_pair(canon_src_uid, canon_dst_uid);
    format!(
        "EDGE-CONFLICTS-{ns_prefix}-{}-{}",
        s.to_ascii_uppercase(),
        d.to_ascii_uppercase()
    )
}

fn resolve_tenant_safe_conflict_edge_id(
    conn: &Connection,
    namespace: &str,
    canon_src_uid: &str,
    canon_dst_uid: &str,
) -> rusqlite::Result<String> {
    let base = canonical_conflict_edge_id(namespace, canon_src_uid, canon_dst_uid);
    let existing: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT namespace, relation, src_uid, dst_uid FROM edges WHERE edge_id = ?1",
            params![base],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    match existing {
        Some((ns, rel, src, dst))
            if ns != namespace
                || rel != "CONFLICTS_WITH"
                || src != canon_src_uid
                || dst != canon_dst_uid =>
        {
            for attempt in 0u64..8 {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"cortex-conflict-edge-disambig-v1\0");
                hasher.update(&attempt.to_le_bytes());
                hasher.update(&(namespace.len() as u64).to_le_bytes());
                hasher.update(namespace.as_bytes());
                hasher.update(&(canon_src_uid.len() as u64).to_le_bytes());
                hasher.update(canon_src_uid.as_bytes());
                hasher.update(&(canon_dst_uid.len() as u64).to_le_bytes());
                hasher.update(canon_dst_uid.as_bytes());
                let suffix = &hasher.finalize().to_hex()[..16];
                let cand = format!("{base}-{suffix}");
                let taken: Option<(String, String, String, String)> = conn
                    .query_row(
                        "SELECT namespace, relation, src_uid, dst_uid FROM edges WHERE edge_id = ?1",
                        params![cand],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .ok();
                if taken.is_none()
                    || taken.as_ref().is_some_and(|(n, r, s, d)| {
                        n == namespace
                            && r == "CONFLICTS_WITH"
                            && s == canon_src_uid
                            && d == canon_dst_uid
                    })
                {
                    return Ok(cand);
                }
            }
            Ok(base)
        }
        _ => Ok(base),
    }
}

/// Resolve `raw_uid` case-insensitively inside `namespace`, failing closed on multiple case
/// variants or cross-namespace BOLA matches.
pub fn resolve_node_ci_or_bola(
    conn: &Connection,
    namespace: &str,
    raw_uid: &str,
) -> rusqlite::Result<NodeLookupCiResult> {
    let local = list_nodes_by_namespace_and_uid_ci(conn, namespace, raw_uid)?;
    if local.len() > 1 {
        let variants: Vec<String> = local.into_iter().map(|n| n.uid).collect();
        return Ok(NodeLookupCiResult::AmbiguousCaseVariants(variants));
    }
    if let Some(node) = local.into_iter().next() {
        return Ok(NodeLookupCiResult::Found(Box::new(node)));
    }
    let mut stmt = conn.prepare(
        "SELECT DISTINCT namespace
         FROM nodes
         WHERE lower(uid) = lower(?1) AND namespace != ?2
         ORDER BY namespace ASC",
    )?;
    let foreign: Vec<String> = stmt
        .query_map(params![raw_uid, namespace], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if !foreign.is_empty() {
        return Ok(NodeLookupCiResult::ForeignNamespaceBola(foreign));
    }
    Ok(NodeLookupCiResult::NotFound)
}

/// Enforce fail-closed endpoint eligibility for declaring a new `CONFLICTS_WITH` edge.
pub fn validate_conflict_declare_endpoint(node: &NodeRecord) -> Result<(), String> {
    if node.stage_status != StageStatus::Active {
        return Err(format!(
            "cannot declare CONFLICTS_WITH on non-ACTIVE node `{}` (stage_status={})",
            node.uid,
            node.stage_status.as_str()
        ));
    }
    if node.epistemic_status != EpistemicStatus::HumanVerified {
        return Err(format!(
            "cannot declare CONFLICTS_WITH on `{}` (epistemic_status={}; only HUMAN_VERIFIED Decision ADRs are eligible)",
            node.uid,
            node.epistemic_status.as_str()
        ));
    }
    if node.node_type != NodeType::Decision {
        return Err(format!(
            "cannot declare CONFLICTS_WITH on `{}` (node_type={}; only DECISION ADRs are eligible)",
            node.uid,
            node.node_type.as_str()
        ));
    }
    Ok(())
}

/// Return `true` iff an `ACTIVE` `CONFLICTS_WITH` edge exists between `uid_a` and `uid_b`
/// (in either direction, case-insensitively) inside `namespace`.
pub fn has_active_conflicts_with_edge_between(
    conn: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
) -> rusqlite::Result<bool> {
    if !sqlite_table_exists(conn, "edges")? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM edges
             WHERE namespace = ?1
               AND relation = 'CONFLICTS_WITH'
               AND stage_status = 'ACTIVE'
               AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
                 OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         )",
        params![namespace, uid_a, uid_b],
        |r| r.get(0),
    )
}

/// Compact guard for interactive DB-syncing `cortex adr amend` rejecting active `CONFLICTS_WITH`
/// edges with a deterministic `AMENDS_CONFLICTS_WITH_COLLISION` error message.
pub fn ensure_no_active_conflict_between(
    conn: &Connection,
    namespace: &str,
    by_uid: &str,
    old_uid: &str,
) -> Result<(), String> {
    if has_active_conflicts_with_edge_between(conn, namespace, by_uid, old_uid)
        .map_err(|e| format!("failed checking active conflicts: {e}"))?
    {
        return Err(format!(
            "{AMENDS_CONFLICTS_WITH_COLLISION}: active CONFLICTS_WITH edge exists between `{by_uid}` and `{old_uid}`; resolve it first with `cortex adr conflict {by_uid} {old_uid} --resolve --reason '<REASON>'`"
        ));
    }
    Ok(())
}

/// List all `ACTIVE` `SUPERSEDES` and `CONFLICTS_WITH` edge endpoint pairs in `namespace`.
pub fn list_active_supersedes_and_conflict_pairs_for_namespace(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Vec<(String, String)>> {
    if !sqlite_table_exists(conn, "edges")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT src_uid, dst_uid
         FROM edges
         WHERE namespace = ?1
           AND stage_status = 'ACTIVE'
           AND relation IN ('SUPERSEDES', 'CONFLICTS_WITH')
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    let rows = stmt
        .query_map(params![namespace], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

fn list_conflict_edges_between(
    conn: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    let mut stmt = conn.prepare(
        "SELECT edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
                rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at
         FROM edges
         WHERE namespace = ?1
           AND relation = 'CONFLICTS_WITH'
           AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
             OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         ORDER BY wal_seq DESC, edge_id ASC",
    )?;
    let rows = stmt.query_map(params![namespace, uid_a, uid_b], map_edge_row)?;
    rows.collect()
}

/// Declare or reactivate a canonical symmetric `ACTIVE` `CONFLICTS_WITH` edge inside an open
/// transaction, enforcing endpoint eligibility, cross-relation precedence
/// (`SUPERSEDES > AMENDS > CONFLICTS_WITH`), exact-case canonical ordering, and zero WAL churn
/// on already-active no-ops.
pub fn upsert_conflict_edge_active_in_tx(
    tx: &Connection,
    namespace: &str,
    node_a: &NodeRecord,
    node_b: &NodeRecord,
    now_iso: &str,
    reason: &str,
) -> Result<ConflictMutationOutcome, String> {
    if !is_valid_adr_uid(&node_a.uid) || !is_valid_adr_uid(&node_b.uid) {
        return Err("invalid ADR UID format for CONFLICTS_WITH edge".to_string());
    }
    if node_a.namespace != namespace || node_b.namespace != namespace {
        return Err("NAMESPACE_BOLA_DENIED: conflict endpoints must belong to workspace namespace".to_string());
    }
    if node_a.uid.eq_ignore_ascii_case(&node_b.uid) {
        return Err(format!(
            "self-conflict forbidden: `{}` cannot conflict with itself",
            node_a.uid
        ));
    }
    validate_conflict_declare_endpoint(node_a)?;
    validate_conflict_declare_endpoint(node_b)?;

    // Re-query both endpoints live inside `tx` so a concurrent deprecation, archival, downgrade,
    // or sensitivity edit between pre-tx read and `BEGIN IMMEDIATE` can never leave an ACTIVE
    // `CONFLICTS_WITH` edge dangling on a retired/provisional node.
    let live_a = get_node_by_namespace_and_uid(tx, namespace, &node_a.uid)
        .map_err(|e| format!("failed reading live conflict endpoint `{}`: {e}", node_a.uid))?
        .ok_or_else(|| {
            format!(
                "CONFLICT_ENDPOINT_NOT_FOUND: `{}` not found in namespace `{namespace}`",
                node_a.uid
            )
        })?;
    let live_b = get_node_by_namespace_and_uid(tx, namespace, &node_b.uid)
        .map_err(|e| format!("failed reading live conflict endpoint `{}`: {e}", node_b.uid))?
        .ok_or_else(|| {
            format!(
                "CONFLICT_ENDPOINT_NOT_FOUND: `{}` not found in namespace `{namespace}`",
                node_b.uid
            )
        })?;
    if live_a.rev_seq != node_a.rev_seq || live_b.rev_seq != node_b.rev_seq {
        return Err(format!(
            "CONFLICT_ENDPOINT_CHANGED_CONCURRENTLY: `{}` or `{}` changed before transaction lock was acquired",
            live_a.uid, live_b.uid
        ));
    }
    validate_conflict_declare_endpoint(&live_a)?;
    validate_conflict_declare_endpoint(&live_b)?;

    let (canon_src, canon_dst) = canonical_conflict_pair(&live_a.uid, &live_b.uid);
    if has_active_supersedes_edge_between(tx, namespace, canon_src, canon_dst)
        .map_err(|e| format!("failed checking active SUPERSEDES edges: {e}"))?
    {
        return Err(format!(
            "{CONFLICTS_WITH_SUPERSEDES_COLLISION}: `{canon_src}` and `{canon_dst}` already have an active SUPERSEDES edge"
        ));
    }
    if has_active_amendment_between(tx, namespace, canon_src, canon_dst)
        .map_err(|e| format!("failed checking active adr_amendments: {e}"))?
    {
        return Err(format!(
            "{CONFLICTS_WITH_AMENDS_COLLISION}: `{canon_src}` and `{canon_dst}` already have an active AMENDS link"
        ));
    }

    let existing = list_conflict_edges_between(tx, namespace, canon_src, canon_dst)
        .map_err(|e| format!("failed reading existing CONFLICTS_WITH edges: {e}"))?;
    if let Some(active) = existing
        .iter()
        .find(|e| e.stage_status == StageStatus::Active)
    {
        return Ok(ConflictMutationOutcome {
            edge: active.clone(),
            changed: false,
        });
    }

    let target_edge_id = resolve_tenant_safe_conflict_edge_id(tx, namespace, canon_src, canon_dst)
        .map_err(|e| format!("failed computing canonical conflict edge_id: {e}"))?;

    if let Some(prev) = existing.iter().find(|e| {
        e.edge_id == target_edge_id
            && e.namespace == namespace
            && e.src_uid == canon_src
            && e.dst_uid == canon_dst
    }) {
        let next_vf = next_monotonic_iso(&prev.valid_from, now_iso);
        let updated = tx
            .execute(
                "UPDATE edges
                 SET stage_status = 'ACTIVE',
                     valid_from = ?2,
                     valid_until = NULL,
                     change_reason = ?3,
                     updated_at = ?4
                 WHERE edge_id = ?1 AND namespace = ?5 AND stage_status = 'DEPRECATED'",
                params![target_edge_id, next_vf, reason, now_iso, namespace],
            )
            .map_err(|e| format!("failed reactivating CONFLICTS_WITH edge: {e}"))?;
        if updated == 0 {
            return Err(format!(
                "failed reactivating CONFLICTS_WITH edge `{target_edge_id}` in namespace `{namespace}`"
            ));
        }
        let edge = get_edge_by_id(tx, &target_edge_id)
            .map_err(|e| format!("failed reading reactivated conflict edge: {e}"))?
            .ok_or_else(|| format!("missing reactivated conflict edge `{target_edge_id}`"))?;
        return Ok(ConflictMutationOutcome {
            edge,
            changed: true,
        });
    }

    tx.execute(
        "INSERT INTO edges (
             edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
             valid_from, change_reason, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 'CONFLICTS_WITH', 1.0, 'ACTIVE', ?5, ?6, ?5)",
        params![target_edge_id, namespace, canon_src, canon_dst, now_iso, reason],
    )
    .map_err(|e| format!("failed inserting CONFLICTS_WITH edge: {e}"))?;
    let edge = get_edge_by_id(tx, &target_edge_id)
        .map_err(|e| format!("failed reading inserted conflict edge: {e}"))?
        .ok_or_else(|| format!("missing inserted conflict edge `{target_edge_id}`"))?;
    Ok(ConflictMutationOutcome {
        edge,
        changed: true,
    })
}

/// Soft-deprecate every `ACTIVE` `CONFLICTS_WITH` edge between `uid_a` and `uid_b` (either
/// direction, case-insensitively) inside `namespace`, failing with `NO_ACTIVE_CONFLICT_EDGE`
/// if none exists.
pub fn resolve_conflict_edge_in_tx(
    tx: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
    now_iso: &str,
    reason: &str,
) -> Result<Vec<EdgeRecord>, String> {
    if uid_a.eq_ignore_ascii_case(uid_b) {
        return Err(format!(
            "self-conflict invalid: `{uid_a}` cannot conflict with itself"
        ));
    }
    let resolved = soft_deprecate_conflicts_with_between_in_tx(
        tx, namespace, uid_a, uid_b, now_iso, reason,
    )
    .map_err(|e| format!("failed resolving CONFLICTS_WITH edge: {e}"))?;
    if resolved.is_empty() {
        return Err(format!(
            "{NO_ACTIVE_CONFLICT_EDGE}: no active CONFLICTS_WITH edge between `{uid_a}` and `{uid_b}` in namespace `{namespace}`"
        ));
    }
    Ok(resolved)
}

/// Soft-deprecate any `ACTIVE` `CONFLICTS_WITH` edge between `uid_a` and `uid_b` (either
/// direction, case-insensitively) inside `namespace`, honoring monotonic `valid_from` and
/// namespace-scoped `UPDATE edges`.
pub fn soft_deprecate_conflicts_with_between_in_tx(
    tx: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    if !sqlite_table_exists(tx, "edges")? {
        return Ok(Vec::new());
    }
    let mut stmt = tx.prepare(
        "SELECT edge_id, valid_from
         FROM edges
         WHERE namespace = ?1
           AND relation = 'CONFLICTS_WITH'
           AND stage_status = 'ACTIVE'
           AND ((lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
             OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2)))
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    let targets: Vec<(String, String)> = stmt
        .query_map(params![namespace, uid_a, uid_b], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut deprecated = Vec::with_capacity(targets.len());
    for (edge_id, old_vf) in targets {
        let next_vf = next_monotonic_iso(&old_vf, now_iso);
        let updated = tx.execute(
            "UPDATE edges
             SET stage_status = 'DEPRECATED',
                 valid_from = ?2,
                 valid_until = ?2,
                 change_reason = ?3,
                 updated_at = ?4
             WHERE edge_id = ?1 AND namespace = ?5 AND stage_status = 'ACTIVE'",
            params![edge_id, next_vf, reason, now_iso, namespace],
        )?;
        if updated > 0
            && let Some(rec) = get_edge_by_id(tx, &edge_id)?
        {
            deprecated.push(rec);
        }
    }
    Ok(deprecated)
}

/// Soft-deprecate EVERY `ACTIVE` `DEPENDS_ON` edge between `uid_a` and `uid_b` (either
/// direction, case-insensitively) inside `namespace` to preserve `SUPERSEDES` precedence.
pub fn soft_deprecate_depends_on_between_in_tx(
    tx: &Connection,
    namespace: &str,
    uid_a: &str,
    uid_b: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    if !sqlite_table_exists(tx, "edges")? {
        return Ok(Vec::new());
    }
    let mut stmt = tx.prepare(
        "SELECT edge_id, valid_from
         FROM edges
         WHERE namespace = ?1
           AND relation = 'DEPENDS_ON'
           AND stage_status = 'ACTIVE'
           AND (
               (lower(src_uid) = lower(?2) AND lower(dst_uid) = lower(?3))
               OR (lower(src_uid) = lower(?3) AND lower(dst_uid) = lower(?2))
           )
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    let targets: Vec<(String, String)> = stmt
        .query_map(params![namespace, uid_a, uid_b], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut deprecated = Vec::with_capacity(targets.len());
    for (edge_id, old_vf) in targets {
        let next_vf = next_monotonic_iso(&old_vf, now_iso);
        let updated = tx.execute(
            "UPDATE edges
             SET stage_status = 'DEPRECATED',
                 valid_from = ?2,
                 valid_until = ?2,
                 change_reason = ?3,
                 updated_at = ?4
             WHERE edge_id = ?1 AND namespace = ?5 AND stage_status = 'ACTIVE'",
            params![edge_id, next_vf, reason, now_iso, namespace],
        )?;
        if updated > 0
            && let Some(rec) = get_edge_by_id(tx, &edge_id)?
        {
            deprecated.push(rec);
        }
    }
    Ok(deprecated)
}

/// Soft-deprecate EVERY `ACTIVE` `CONFLICTS_WITH` or `DEPENDS_ON` edge incident to `node_uid`
/// (as either `src_uid` or `dst_uid`, case-insensitively) inside `namespace`.
pub fn soft_deprecate_conflicts_with_for_node_in_tx(
    tx: &Connection,
    namespace: &str,
    node_uid: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    if !sqlite_table_exists(tx, "edges")? {
        return Ok(Vec::new());
    }
    let mut stmt = tx.prepare(
        "SELECT edge_id, valid_from
         FROM edges
         WHERE namespace = ?1
           AND relation IN ('CONFLICTS_WITH', 'DEPENDS_ON')
           AND stage_status = 'ACTIVE'
           AND (lower(src_uid) = lower(?2) OR lower(dst_uid) = lower(?2))
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    let targets: Vec<(String, String)> = stmt
        .query_map(params![namespace, node_uid], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut deprecated = Vec::with_capacity(targets.len());
    for (edge_id, old_vf) in targets {
        let next_vf = next_monotonic_iso(&old_vf, now_iso);
        let updated = tx.execute(
            "UPDATE edges
             SET stage_status = 'DEPRECATED',
                 valid_from = ?2,
                 valid_until = ?2,
                 change_reason = ?3,
                 updated_at = ?4
             WHERE edge_id = ?1 AND namespace = ?5 AND stage_status = 'ACTIVE'",
            params![edge_id, next_vf, reason, now_iso, namespace],
        )?;
        if updated > 0
            && let Some(rec) = get_edge_by_id(tx, &edge_id)?
        {
            deprecated.push(rec);
        }
    }
    Ok(deprecated)
}

/// Unified retirement cascade helper: soft-deprecates incident `adr_amendments`,
/// `CONFLICTS_WITH`, AND `DEPENDS_ON` edges touching `node_uid` inside `namespace`.
pub fn soft_deprecate_incident_epistemic_links_for_node_in_tx(
    tx: &Connection,
    namespace: &str,
    node_uid: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<RetiredEpistemicLinks> {
    let deprecated_amendments =
        soft_deprecate_amendments_for_node_in_tx(tx, namespace, node_uid, now_iso, reason)?;
    let deprecated_conflict_edges =
        soft_deprecate_conflicts_with_for_node_in_tx(tx, namespace, node_uid, now_iso, reason)?;
    Ok(RetiredEpistemicLinks {
        deprecated_amendments,
        deprecated_conflict_edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ApprovalAttestation;
    use crate::CortexEngine;
    use crate::db::edges_ops::insert_edge_for_namespace;
    use crate::db::nodes::{
        approve_hitl_mutation, deprecate_node_in_namespace, insert_node_attested,
        request_hitl_mutation_for_namespace,
    };
    use crate::db::record_hitl_approval;
    use crate::schema::{EdgeRelation, HitlAction, NewEdge, NewNode, Reversibility, Sensitivity};

    #[test]
    fn upsert_conflict_rejects_stale_rev_seq_and_disambiguates_same_ns_colliding_edge_id() {
        let eng = CortexEngine::open_in_memory().unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let ns = "ws:conflicts-ops-unit";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "unit".into(),
        };
        let a = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-A".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "A".into(),
                body: "Body A".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
        let b = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-B".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "B".into(),
                body: "Body B".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();

        // 1. Pre-occupy canonical base `edge_id` with a same-namespace `DEPENDS_ON` edge ->
        //    `upsert_conflict_edge_active_in_tx` disambiguates cleanly without UNIQUE collision.
        let base_id = canonical_conflict_edge_id(ns, "ADR-A", "ADR-B");
        let _ = insert_edge_for_namespace(
            &conn,
            ns,
            &NewEdge {
                edge_id: base_id.clone(),
                src_uid: "ADR-B".into(),
                dst_uid: "ADR-A".into(),
                relation: EdgeRelation::DependsOn,
                weight: 1.0,
                stage_status: StageStatus::Deprecated,
                valid_from: "2026-06-02T00:00:00Z".into(),
                updated_at: "2026-06-02T00:00:00Z".into(),
            },
        )
        .unwrap();
        let out = upsert_conflict_edge_active_in_tx(
            &conn,
            ns,
            &a,
            &b,
            "2026-06-03T00:00:00Z",
            "disambiguate colliding edge_id",
        )
        .expect("should disambiguate same-namespace colliding edge_id");
        assert_ne!(out.edge.edge_id, base_id);
        assert_eq!(out.edge.src_uid, "ADR-A");
        assert_eq!(out.edge.dst_uid, "ADR-B");

        // 2. Resolve, then deprecate `ADR-B` in DB while caller still holds stale `NodeRecord` `b`
        //    -> `upsert_conflict_edge_active_in_tx` MUST reject stale rev_seq / deprecated row.
        let _ = resolve_conflict_edge_in_tx(&conn, ns, "ADR-A", "ADR-B", "2026-06-04T00:00:00Z", "done").unwrap();
        request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-B",
            ns,
            "ADR-B",
            b.rev_seq,
            HitlAction::Deprecate,
            "human",
            "retire B",
            "2026-06-05T00:00:00Z",
        )
        .unwrap();
        record_hitl_approval(
            &conn,
            "HITL-DEP-B",
            "human",
            "tty_pin_verified",
            None,
            "2026-06-05T00:00:00Z",
        )
        .unwrap();
        approve_hitl_mutation(&conn, "HITL-DEP-B", "2026-06-05T00:00:00Z").unwrap();
        let _ = deprecate_node_in_namespace(&conn, ns, "ADR-B", "2026-06-05T00:00:00Z", "retired")
            .unwrap();

        let err = upsert_conflict_edge_active_in_tx(
            &conn,
            ns,
            &a,
            &b,
            "2026-06-06T00:00:00Z",
            "stale declare must fail",
        )
        .expect_err("stale NodeRecord must be rejected inside tx");
        assert!(err.contains("CONFLICT_ENDPOINT_CHANGED_CONCURRENTLY"), "got {err}");
    }
}
