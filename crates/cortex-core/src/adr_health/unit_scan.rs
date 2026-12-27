//! Deterministic, zero-model active-ADR physical-unit (`ms`/`B`) contradiction scanners
//! shared by `cortex_teach_rule`, passive U-Gate v2 Tier-1 HITL staging, and operator
//! `cortex consolidate --stage-shadow`.

#![forbid(unsafe_code)]

use super::conflicts::{extract_unit_bearing_clauses_for_node, find_unit_conflicts_for_clauses};
use crate::db::ShadowRelatedEvidence;
use crate::exocortex_teach::TeachAdrUnitConflict;
use crate::rcu::{ActiveSnapshot, IndexedNode, RcuIndex};
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::{EpistemicStatus, NodeType};
use rusqlite::{Connection, params};
use std::collections::HashSet;

const MAX_TEACH_ADR_UNIT_CONFLICTS: usize = 4;
const MAX_TEACH_UNIT_CLAUSES_PER_NODE: usize = 32;

/// Collect live recallable `Active` + `HumanVerified` + `NodeType::Decision` nodes in `namespace`
/// directly from `snap.decision_protected_slots` + `snap.delta` in `O(#decisions + #delta)`,
/// respecting delta masking and returning deterministic `uid ASC` order.
fn collect_live_verified_decisions_in_namespace(
    snap: &ActiveSnapshot,
    namespace: &str,
) -> Vec<IndexedNode> {
    let delta_entries = snap.delta.iter_active();
    let mut seen_delta_uids = HashSet::with_capacity(delta_entries.len());
    let mut live_decisions = Vec::new();
    for entry in delta_entries.iter().rev() {
        let node = &entry.node;
        if node.namespace != namespace {
            continue;
        }
        if !seen_delta_uids.insert(node.uid.as_str()) {
            continue;
        }
        if node.is_live_recallable()
            && node.node_type == NodeType::Decision
            && node.epistemic_status == EpistemicStatus::HumanVerified
        {
            live_decisions.push(node.clone());
        }
    }
    for &slot in snap.decision_protected_slots.iter() {
        if !snap.is_slot_active(slot) {
            continue;
        }
        let node = &snap.nodes[slot];
        if node.namespace == namespace
            && node.is_live_recallable()
            && node.node_type == NodeType::Decision
            && node.epistemic_status == EpistemicStatus::HumanVerified
            && !seen_delta_uids.contains(node.uid.as_str())
        {
            live_decisions.push(node.clone());
        }
    }
    live_decisions.sort_by(|a, b| a.uid.cmp(&b.uid));
    live_decisions
}

/// Scan live recallable `Active` + `HumanVerified` + `NodeType::Decision` ADRs across
/// `snap.decision_protected_slots` and `snap.delta` for deterministic physical-unit (`ms`/`B`)
/// conflicts against a taught rule (skipping `exclude_uid` and `supersedes_uid`), returning
/// `(persisted_local_matches, egress_visible_matches)`.
pub(crate) fn scan_active_adr_unit_conflicts(
    rcu: &RcuIndex,
    namespace: &str,
    exclude_uid: &str,
    supersedes_uid: Option<&str>,
    title: &str,
    body: &str,
    egress_mode: &str,
) -> (Vec<TeachAdrUnitConflict>, Vec<TeachAdrUnitConflict>) {
    let taught_clauses = extract_unit_bearing_clauses_for_node(
        NodeType::Rule,
        title,
        body,
        MAX_TEACH_UNIT_CLAUSES_PER_NODE,
    );
    if taught_clauses.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let snap = rcu.load_snapshot();
    let live_decisions = collect_live_verified_decisions_in_namespace(&snap, namespace);

    let mut persisted = Vec::new();
    let mut returned = Vec::new();
    for node in live_decisions {
        if node.uid.eq_ignore_ascii_case(exclude_uid)
            || supersedes_uid.is_some_and(|s| s.eq_ignore_ascii_case(&node.uid))
        {
            continue;
        }
        let adr_clauses = extract_unit_bearing_clauses_for_node(
            node.node_type,
            &node.title,
            &node.body,
            MAX_TEACH_UNIT_CLAUSES_PER_NODE,
        );
        let conflicts = find_unit_conflicts_for_clauses(&taught_clauses, &adr_clauses);
        if let Some((dim, detail)) = conflicts.into_iter().next() {
            let item = TeachAdrUnitConflict {
                uid: node.uid.clone(),
                title: node.title.clone(),
                dimension: dim.to_string(),
                detail,
            };
            if persisted.len() < MAX_TEACH_ADR_UNIT_CONFLICTS {
                persisted.push(item.clone());
            }
            if node.sensitivity.is_allowed_for_egress(effective_egress)
                && returned.len() < MAX_TEACH_ADR_UNIT_CONFLICTS
            {
                returned.push(item);
            }
            if persisted.len() >= MAX_TEACH_ADR_UNIT_CONFLICTS
                && returned.len() >= MAX_TEACH_ADR_UNIT_CONFLICTS
            {
                break;
            }
        }
    }
    (persisted, returned)
}

/// Scan live recallable `Active` + `HumanVerified` + `NodeType::Decision` ADRs in `rcu` for
/// deterministic physical-unit (`ms`/`B`) conflicts against one or more candidate rule texts,
/// returning up to `MAX_TEACH_ADR_UNIT_CONFLICTS` cap-exempt `kind: "adr_unit_conflict"` entries.
pub(crate) fn scan_active_adr_unit_conflicts_for_texts(
    rcu: &RcuIndex,
    namespace: &str,
    texts: &[&str],
) -> Vec<ShadowRelatedEvidence> {
    let mut combined_clauses = Vec::new();
    for text in texts.iter().take(2) {
        if text.trim().is_empty() {
            continue;
        }
        combined_clauses.extend(extract_unit_bearing_clauses_for_node(
            NodeType::Rule,
            "",
            text,
            MAX_TEACH_UNIT_CLAUSES_PER_NODE,
        ));
    }
    if combined_clauses.is_empty() {
        return Vec::new();
    }
    let snap = rcu.load_snapshot();
    let live_decisions = collect_live_verified_decisions_in_namespace(&snap, namespace);
    let mut out = Vec::new();
    for node in live_decisions {
        let adr_clauses = extract_unit_bearing_clauses_for_node(
            node.node_type,
            &node.title,
            &node.body,
            MAX_TEACH_UNIT_CLAUSES_PER_NODE,
        );
        let conflicts = find_unit_conflicts_for_clauses(&combined_clauses, &adr_clauses);
        if let Some((dim, detail)) = conflicts.into_iter().next() {
            out.push(ShadowRelatedEvidence {
                uid: node.uid,
                title: format!("[unit {dim}: {detail}] {}", node.title),
                cosine: 0.0,
                kind: Some("adr_unit_conflict".to_string()),
                mutation_id: None,
            });
            if out.len() >= MAX_TEACH_ADR_UNIT_CONFLICTS {
                break;
            }
        }
    }
    out
}

/// Zero-model SQLite equivalent of [`scan_active_adr_unit_conflicts_for_texts`] for operator
/// `cortex consolidate --stage-shadow` staging without ML model initialization.
pub fn scan_active_adr_unit_conflicts_in_sqlite(
    conn: &Connection,
    namespace: &str,
    text: &str,
) -> rusqlite::Result<Vec<ShadowRelatedEvidence>> {
    scan_active_adr_unit_conflicts_for_texts_in_sqlite(conn, namespace, &[text])
}

/// Zero-model single-query SQLite active-ADR physical-unit contradiction scan across multiple
/// candidate texts (for example a staged shadow candidate plus its top corroborating variant
/// siblings), enforcing the unified [`MAX_TEACH_ADR_UNIT_CONFLICTS`] (`4`) ceiling across the
/// combined text set (`ADR-20261227-E037AA`).
pub fn scan_active_adr_unit_conflicts_for_texts_in_sqlite(
    conn: &Connection,
    namespace: &str,
    texts: &[&str],
) -> rusqlite::Result<Vec<ShadowRelatedEvidence>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(crate::db::nodes::attestation_err(
            "NAMESPACE_BOLA_DENIED: scan_active_adr_unit_conflicts_in_sqlite requires verified non-empty namespace",
        ));
    }
    let mut clauses = Vec::new();
    let mut seen_texts: HashSet<&str> = HashSet::with_capacity(texts.len());
    for raw in texts {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !seen_texts.insert(trimmed) {
            continue;
        }
        clauses.extend(extract_unit_bearing_clauses_for_node(
            NodeType::Rule,
            "",
            trimmed,
            MAX_TEACH_UNIT_CLAUSES_PER_NODE,
        ));
    }
    if clauses.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare_cached(
        "SELECT uid, title, body
         FROM nodes
         WHERE namespace = ?1
           AND node_type = 'DECISION'
           AND epistemic_status = 'HUMAN_VERIFIED'
           AND stage_status = 'ACTIVE'
         ORDER BY uid ASC",
    )?;
    let rows = stmt.query_map(params![ns], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row_res in rows {
        let (uid, title, body) = row_res?;
        let adr_clauses = extract_unit_bearing_clauses_for_node(
            NodeType::Decision,
            &title,
            &body,
            MAX_TEACH_UNIT_CLAUSES_PER_NODE,
        );
        let conflicts = find_unit_conflicts_for_clauses(&clauses, &adr_clauses);
        if let Some((dim, detail)) = conflicts.into_iter().next() {
            out.push(ShadowRelatedEvidence {
                uid,
                title: format!("[unit {dim}: {detail}] {title}"),
                cosine: 0.0,
                kind: Some("adr_unit_conflict".to_string()),
                mutation_id: None,
            });
            if out.len() >= MAX_TEACH_ADR_UNIT_CONFLICTS {
                break;
            }
        }
    }
    Ok(out)
}
