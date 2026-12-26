//! Frontmatter-managed `DEPENDS_ON` edge synchronization, cycle refusal, monotonic
//! reactivation, and solo tamper/stamp diff helpers (`ADR-20261226-BA394F`).

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::db;
use crate::db::adr_epistemic_ops::{
    get_adr_epistemic_meta, has_active_supersedes_edge_between,
    list_active_frontmatter_amendments_by_src,
};
use crate::db::edges_ops::{get_edge_by_id, insert_edge_for_namespace};
use crate::md_sync::MarkdownFrontmatter;
use crate::md_sync_edges::{
    SupersedesAuthorizationContext, epistemic_meta_matches_frontmatter,
    eval_single_node_edge_authority, frontmatter_amends_match_records,
    sync_adr_amendments_authorized, sync_adr_epistemic_meta_for_node,
    sync_supersedes_edges_authorized,
};
use crate::rcu::RcuIndex;
use crate::schema::{
    EdgeRecord, EdgeRelation, EpistemicStatus, NewEdge, NodeRecord, NodeType, StageStatus,
};
use crate::util::next_monotonic_iso;
use rusqlite::{Connection, params};
use std::collections::{BTreeSet, HashSet, VecDeque};

/// Prefix scoping frontmatter-managed `DEPENDS_ON` rows inside `edges` (`edges` carries no
/// separate `origin` column, so reconciliation strictly targets `EDGE-FM-DEPENDS-ON-%` rows).
pub const EDGE_FM_DEPENDS_ON_PREFIX: &str = "EDGE-FM-DEPENDS-ON-";

const MAX_DEPENDS_ON_CYCLE_BFS_NODES: usize = 512;

fn sqlite_edges_table_exists(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'edges')",
        [],
        |r| r.get(0),
    )
}

/// Compute the deterministic namespace-scoped edge ID `EDGE-FM-DEPENDS-ON-<ns16>-<SRC>-<DST>`.
pub fn canonical_fm_depends_on_edge_id(namespace: &str, src_uid: &str, dst_uid: &str) -> String {
    let ns_hash = blake3::hash(namespace.as_bytes()).to_hex();
    format!(
        "{EDGE_FM_DEPENDS_ON_PREFIX}{}-{}-{}",
        &ns_hash.as_str()[..16],
        src_uid.trim().to_ascii_uppercase(),
        dst_uid.trim().to_ascii_uppercase()
    )
}

fn resolve_fm_depends_on_edge_id(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    dst_uid: &str,
) -> rusqlite::Result<String> {
    let base = canonical_fm_depends_on_edge_id(namespace, src_uid, dst_uid);
    for attempt in 0u32..16 {
        let candidate = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let owner_opt: Option<String> = conn
            .query_row(
                "SELECT namespace FROM edges WHERE edge_id = ?1",
                params![candidate],
                |r| r.get(0),
            )
            .ok();
        match owner_opt {
            None => return Ok(candidate),
            Some(owner) if owner == namespace => return Ok(candidate),
            Some(_) => continue,
        }
    }
    let full_hash = blake3::hash(format!("{namespace}\0{src_uid}\0{dst_uid}").as_bytes()).to_hex();
    Ok(format!("{EDGE_FM_DEPENDS_ON_PREFIX}{}", &full_hash.as_str()[..32]))
}

/// Return `true` iff `edges` already contains an active directed `DEPENDS_ON` path from
/// `start_uid` to `goal_uid` within `namespace` (bounded BFS preventing cycles).
pub fn has_active_depends_on_path(
    conn: &Connection,
    namespace: &str,
    start_uid: &str,
    goal_uid: &str,
) -> rusqlite::Result<bool> {
    if start_uid.eq_ignore_ascii_case(goal_uid) {
        return Ok(true);
    }
    if !sqlite_edges_table_exists(conn)? {
        return Ok(false);
    }
    let goal_low = goal_uid.trim().to_ascii_lowercase();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    visited.insert(start_uid.trim().to_ascii_lowercase());
    queue.push_back(start_uid.trim().to_string());

    let mut stmt = conn.prepare(
        "SELECT dst_uid
         FROM edges
         WHERE namespace = ?1
           AND relation = 'DEPENDS_ON'
           AND stage_status = 'ACTIVE'
           AND lower(src_uid) = lower(?2)
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    while let Some(curr) = queue.pop_front() {
        let nexts: Vec<String> = stmt
            .query_map(params![namespace, curr], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for nxt in nexts {
            let nxt_low = nxt.trim().to_ascii_lowercase();
            if nxt_low == goal_low {
                return Ok(true);
            }
            if !visited.contains(&nxt_low) {
                if visited.len() >= MAX_DEPENDS_ON_CYCLE_BFS_NODES {
                    // Fail-closed (`AX-001`): refuse linking if graph depth exceeds BFS cap.
                    return Ok(true);
                }
                visited.insert(nxt_low);
                queue.push_back(nxt);
            }
        }
    }
    Ok(false)
}

/// List all `ACTIVE` frontmatter-managed `DEPENDS_ON` edges originating from `src_uid`.
pub fn list_active_frontmatter_depends_on_by_src(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    if !sqlite_edges_table_exists(conn)? {
        return Ok(Vec::new());
    }
    let prefix_like = format!("{EDGE_FM_DEPENDS_ON_PREFIX}%");
    let mut stmt = conn.prepare(
        "SELECT edge_id
         FROM edges
         WHERE namespace = ?1
           AND relation = 'DEPENDS_ON'
           AND stage_status = 'ACTIVE'
           AND lower(src_uid) = lower(?2)
           AND edge_id LIKE ?3
         ORDER BY wal_seq ASC, edge_id ASC",
    )?;
    let ids: Vec<String> = stmt
        .query_map(params![namespace, src_uid, prefix_like], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut out = Vec::with_capacity(ids.len());
    for edge_id in ids {
        if let Some(rec) = get_edge_by_id(conn, &edge_id)? {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Return `true` iff the cleaned case-insensitive set of `fm_depends_on` matches active
/// frontmatter-managed `DEPENDS_ON` edges already stored in SQLite.
pub fn frontmatter_depends_on_match_edges(
    fm_depends_on: &[String],
    existing_edges: &[EdgeRecord],
) -> bool {
    let incoming_set: BTreeSet<String> = fm_depends_on
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let existing_set: BTreeSet<String> = existing_edges
        .iter()
        .map(|e| e.dst_uid.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    incoming_set == existing_set
}

/// Stamp collision helper for `depends_on:` (`ADR-20261226-BA394F`):
/// - Treats `[] -> [UID]` as changed (zero pre-v6 backfill legacy).
/// - Ignores incoming `depends_on:` entries whose target node is already `DEPRECATED`/`ARCHIVED`
///   so co-signing an unmodified ADR after an upstream dependency retires never false-collides.
pub fn frontmatter_depends_on_differs_for_stamp_guard(
    conn: &Connection,
    namespace: &str,
    src_uid: &str,
    incoming_depends_on: &[String],
) -> rusqlite::Result<bool> {
    let existing = list_active_frontmatter_depends_on_by_src(conn, namespace, src_uid)?;
    let existing_set: BTreeSet<String> = existing
        .iter()
        .map(|e| e.dst_uid.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut incoming_live_set: BTreeSet<String> = BTreeSet::new();
    for raw in incoming_depends_on {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        let target_low = target.to_ascii_lowercase();
        let is_retired = db::get_node_by_namespace_and_uid(conn, namespace, target)?
            .is_some_and(|n| n.stage_status != StageStatus::Active);
        if !is_retired {
            incoming_live_set.insert(target_low);
        }
    }
    Ok(incoming_live_set != existing_set)
}

/// Unified solo tamper diff check across `adr_epistemic_meta`, frontmatter `amends:`, and
/// frontmatter `depends_on:` (`md_sync` and `adr_sync`).
pub fn existing_frontmatter_epistemic_differs(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    fm: &MarkdownFrontmatter,
) -> rusqlite::Result<bool> {
    if get_adr_epistemic_meta(conn, namespace, uid)?
        .is_some_and(|m| !epistemic_meta_matches_frontmatter(&m, fm))
    {
        return Ok(true);
    }
    let existing_amends = list_active_frontmatter_amendments_by_src(conn, namespace, uid)?;
    if !existing_amends.is_empty() && !frontmatter_amends_match_records(&fm.amends, &existing_amends)
    {
        return Ok(true);
    }
    let existing_depends = list_active_frontmatter_depends_on_by_src(conn, namespace, uid)?;
    Ok(!existing_depends.is_empty()
        && !frontmatter_depends_on_match_edges(&fm.depends_on, &existing_depends))
}

fn is_depends_on_target_eligible(dst_node: &NodeRecord) -> bool {
    dst_node.stage_status == StageStatus::Active
        && matches!(
            dst_node.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        )
        && matches!(dst_node.node_type, NodeType::Decision | NodeType::Axiom)
}

fn upsert_or_reactivate_fm_depends_on(
    conn: &Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    dst_node: &NodeRecord,
    edge_ts: &str,
) -> rusqlite::Result<bool> {
    let prefix_like = format!("{EDGE_FM_DEPENDS_ON_PREFIX}%");
    let existing_row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT edge_id, stage_status, valid_from
             FROM edges
             WHERE namespace = ?1
               AND relation = 'DEPENDS_ON'
               AND lower(src_uid) = lower(?2)
               AND lower(dst_uid) = lower(?3)
               AND edge_id LIKE ?4
             ORDER BY wal_seq DESC, edge_id ASC
             LIMIT 1",
            params![src_node.namespace, src_node.uid, dst_node.uid, prefix_like],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();

    if let Some((edge_id, status, old_vf)) = existing_row {
        if status == StageStatus::Active.as_str() {
            return Ok(false);
        }
        let next_vf = next_monotonic_iso(&old_vf, edge_ts);
        let updated = conn.execute(
            "UPDATE edges
             SET stage_status = 'ACTIVE',
                 valid_from = ?2,
                 valid_until = NULL,
                 change_reason = 'md_sync_frontmatter_depends_on_reactivated',
                 updated_at = ?3
             WHERE edge_id = ?1 AND namespace = ?4 AND stage_status != 'ACTIVE'",
            params![edge_id, next_vf, edge_ts, src_node.namespace],
        )?;
        if updated > 0
            && let Some(rec) = get_edge_by_id(conn, &edge_id)?
        {
            rcu.apply_edge_mutation(&rec);
            return Ok(true);
        }
        return Ok(false);
    }

    let edge_id = resolve_fm_depends_on_edge_id(conn, &src_node.namespace, &src_node.uid, &dst_node.uid)?;
    let rec = insert_edge_for_namespace(
        conn,
        &src_node.namespace,
        &NewEdge {
            edge_id,
            src_uid: src_node.uid.clone(),
            dst_uid: dst_node.uid.clone(),
            relation: EdgeRelation::DependsOn,
            weight: 1.0,
            stage_status: StageStatus::Active,
            valid_from: edge_ts.to_string(),
            updated_at: edge_ts.to_string(),
        },
    )?;
    rcu.apply_edge_mutation(&rec);
    Ok(true)
}

/// Synchronize frontmatter `depends_on:` edges for an authorized verified active `src_node`
/// (`ADR-20261226-BA394F`):
/// - Enforces `src`-only RBAC (safe because `expand_2hop_neighbors` restricts `DependsOn` to
///   outbound 1-hop `adj_out` only).
/// - Requires active same-namespace `Decision | Axiom` (`HUMAN_VERIFIED | CONSTITUTIONAL`)
///   targets, zero self/supersedes overlap, and zero `DEPENDS_ON` cycles.
/// - Reactivates previously soft-deprecated `EDGE-FM-DEPENDS-ON-...` rows monotonically via
///   `UPDATE` and soft-deprecates removed frontmatter-managed rows (never physical `DELETE` and
///   never touching non-frontmatter `DEPENDS_ON` rows).
pub fn sync_adr_depends_on_authorized(
    conn: &Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    depends_on: &[String],
    supersedes: &[String],
    auth: &SupersedesAuthorizationContext<'_>,
) -> rusqlite::Result<usize> {
    if !matches!(
        src_node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) || src_node.stage_status != StageStatus::Active
    {
        return Ok(0);
    }
    if !eval_single_node_edge_authority(src_node, auth.src_path_globs, auth.src_risk_tags, auth) {
        return Ok(0);
    }
    let sup_lower: BTreeSet<String> = supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let targets: BTreeSet<String> = depends_on
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && is_valid_adr_uid(s)
                && !s.eq_ignore_ascii_case(&src_node.uid)
                && !sup_lower.contains(&s.to_ascii_lowercase())
        })
        .map(ToOwned::to_owned)
        .collect();
    let targets_lower: BTreeSet<String> = targets.iter().map(|s| s.to_ascii_lowercase()).collect();

    let edge_ts = if auth.now_iso.trim().is_empty() {
        src_node.valid_from.as_str()
    } else {
        auth.now_iso.trim()
    };

    let mut synced_count = 0usize;
    for dst_uid in &targets {
        let Some(dst_node) = db::get_node_by_namespace_and_uid(conn, &src_node.namespace, dst_uid)?
        else {
            continue;
        };
        if !is_depends_on_target_eligible(&dst_node) {
            continue;
        }
        if has_active_supersedes_edge_between(conn, &src_node.namespace, &src_node.uid, &dst_node.uid)?
            || has_active_supersedes_edge_between(conn, &src_node.namespace, &dst_node.uid, &src_node.uid)?
        {
            continue;
        }
        if has_active_depends_on_path(conn, &src_node.namespace, &dst_node.uid, &src_node.uid)? {
            continue;
        }
        if upsert_or_reactivate_fm_depends_on(conn, rcu, src_node, &dst_node, edge_ts)? {
            synced_count += 1;
        }
    }

    // Reconcile removals strictly for `EDGE-FM-DEPENDS-ON-%` rows.
    for existing in list_active_frontmatter_depends_on_by_src(conn, &src_node.namespace, &src_node.uid)?
    {
        if !targets_lower.contains(&existing.dst_uid.to_ascii_lowercase()) {
            let next_vf = next_monotonic_iso(&existing.valid_from, edge_ts);
            let updated = conn.execute(
                "UPDATE edges
                 SET stage_status = 'DEPRECATED',
                     valid_from = ?2,
                     valid_until = ?2,
                     change_reason = 'md_sync_frontmatter_depends_on_removed',
                     updated_at = ?3
                 WHERE edge_id = ?1 AND namespace = ?4 AND stage_status = 'ACTIVE'",
                params![existing.edge_id, next_vf, edge_ts, src_node.namespace],
            )?;
            if updated > 0
                && let Some(dep) = get_edge_by_id(conn, &existing.edge_id)?
            {
                rcu.apply_edge_mutation(&dep);
            }
        }
    }

    Ok(synced_count)
}

/// Combined helper propagating `supersedes:`, `amends:`, `depends_on:`, and `adr_epistemic_meta`
/// in one call so `md_sync` and `adr_sync_guard` remain modular and consistent.
pub fn sync_all_adr_frontmatter_links_and_meta(
    conn: &Connection,
    rcu: &RcuIndex,
    node: &NodeRecord,
    fm: &MarkdownFrontmatter,
    auth: &SupersedesAuthorizationContext<'_>,
) -> rusqlite::Result<()> {
    if !fm.supersedes.is_empty() {
        let _ = sync_supersedes_edges_authorized(conn, rcu, node, &fm.supersedes, auth)?;
    }
    let _ = sync_adr_amendments_authorized(conn, rcu, node, &fm.amends, &fm.supersedes, auth)?;
    let _ = sync_adr_depends_on_authorized(conn, rcu, node, &fm.depends_on, &fm.supersedes, auth)?;
    let _ = sync_adr_epistemic_meta_for_node(conn, rcu, node, fm, auth.now_iso)?;
    Ok(())
}
