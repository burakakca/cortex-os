//! Revoked (`DEPRECATED`) decision search, relevance gating, and `SUPERSEDES` lineage lookup
//! split from `db/nodes.rs` (`D4`, `Wave 1 / DF-A`, `P1.2`).

#![forbid(unsafe_code)]

use super::nodes::{NODE_SELECT_COLS, map_node_row};
use crate::schema::NodeRecord;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

pub fn list_revoked_decisions(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {NODE_SELECT_COLS}
         FROM nodes
         WHERE namespace = ?1
           AND stage_status = 'DEPRECATED'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
         ORDER BY wal_seq DESC
         LIMIT ?3"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![namespace, egress_mode, limit as i64], map_node_row)?;
    rows.collect()
}

/// Search `DEPRECATED` verified decisions matching `query` via `nodes_fts` first,
/// backfilling up to `limit` with the most recent `DEPRECATED` decisions (`wal_seq DESC`)
/// so older revoked decisions (`#9+`) remain recallable when relevant to the active prompt.
pub fn search_revoked_decisions_relevant(
    conn: &Connection,
    namespace: &str,
    query: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut hits = Vec::with_capacity(limit);
    let mut seen_uids = HashSet::with_capacity(limit);

    if let Some(sanitized_match) = crate::retrieval::sanitize_fts5_query(query) {
        let sql = "SELECT
                n.rowid_id, n.uid, n.namespace, n.node_type, n.title, n.body,
                n.reversibility, n.epistemic_status, n.stage_status, n.sensitivity,
                n.model_id, n.rev_seq, n.wal_seq, n.valid_from, n.valid_until,
                n.origin_trace_id, n.review_horizon_days, n.change_reason,
                n.created_at, n.updated_at
            FROM nodes_fts f
            JOIN nodes n ON n.rowid_id = f.rowid
            WHERE f.nodes_fts MATCH ?2
              AND n.namespace = ?1
              AND n.stage_status = 'DEPRECATED'
              AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
              AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
            ORDER BY bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) ASC, n.wal_seq DESC
            LIMIT ?4";
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(
            params![namespace, sanitized_match, egress_mode, limit as i64],
            map_node_row,
        )?;
        for row in rows {
            let rec = row?;
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    return Ok(hits);
                }
            }
        }
    }

    if hits.len() < limit {
        let backfill_cap = limit.saturating_add(hits.len());
        let recent = list_revoked_decisions(conn, namespace, egress_mode, backfill_cap)?;
        for rec in recent {
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}

/// Strictly relevance-gated lookup of `DEPRECATED` verified decisions via `nodes_fts`.
///
/// Unlike [`search_revoked_decisions_relevant`], this function NEVER backfills unrelated recent
/// revoked decisions when `query` is non-empty and matches zero rows (`Wave 1 / DF-A`). Falls back
/// to [`list_revoked_decisions`] strictly when `query.trim().is_empty()`.
pub fn search_revoked_decisions_strict(
    conn: &Connection,
    namespace: &str,
    query: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    if query.trim().is_empty() {
        return list_revoked_decisions(conn, namespace, egress_mode, limit);
    }

    let Some(sanitized_match) = crate::retrieval::sanitize_fts5_query(query) else {
        return Ok(Vec::new());
    };

    let sql = "SELECT
            n.rowid_id, n.uid, n.namespace, n.node_type, n.title, n.body,
            n.reversibility, n.epistemic_status, n.stage_status, n.sensitivity,
            n.model_id, n.rev_seq, n.wal_seq, n.valid_from, n.valid_until,
            n.origin_trace_id, n.review_horizon_days, n.change_reason,
            n.created_at, n.updated_at
        FROM nodes_fts f
        JOIN nodes n ON n.rowid_id = f.rowid
        WHERE f.nodes_fts MATCH ?2
          AND n.namespace = ?1
          AND n.stage_status = 'DEPRECATED'
          AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
          AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
        ORDER BY bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) ASC, n.wal_seq DESC
        LIMIT ?4";
    let mut stmt = conn.prepare(sql)?;
    let fetch_cap = limit.saturating_mul(3).max(limit) as i64;
    let rows = stmt.query_map(
        params![namespace, sanitized_match, egress_mode, fetch_cap],
        map_node_row,
    )?;

    let mut all_tokens: Vec<(String, bool)> = Vec::new();
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let low = raw.to_lowercase();
        let len = low.chars().count();
        let is_all_caps_acronym = len == 3
            && raw.chars().any(|c| c.is_ascii_uppercase())
            && raw
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        if len >= 3 && !all_tokens.iter().any(|(t, _)| t == &low) {
            all_tokens.push((low, is_all_caps_acronym));
        }
    }
    let strong_tokens: Vec<&str> = all_tokens
        .iter()
        .filter(|(t, is_acronym)| t.chars().count() >= 4 || *is_acronym)
        .map(|(t, _)| t.as_str())
        .collect();
    // Ignore lowercase 3-char filler tokens (`for`, `and`, `the`, `bir`) when >= 2 stronger
    // tokens exist, while preserving ALL_CAPS technical acronyms (`SQL`, `JWT`, `TLS`, `RCU`).
    let eval_tokens: Vec<&str> = if strong_tokens.len() >= 2 {
        strong_tokens
    } else {
        all_tokens.iter().map(|(t, _)| t.as_str()).collect()
    };
    let min_distinct_matches = if all_tokens.len() >= 4 { 2usize } else { 1usize };

    let mut hits = Vec::with_capacity(limit);
    let mut seen_uids = HashSet::with_capacity(limit);
    for row in rows {
        let rec = row?;
        let explicit_uid =
            crate::retrieval::fts_filter::query_explicitly_mentions_uid(query, &rec.uid);
        if min_distinct_matches > 1 && !explicit_uid {
            let title_lower = rec.title.to_lowercase();
            let title_tokens: HashSet<&str> = title_lower
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|s| !s.is_empty())
                .collect();
            let title_matched = eval_tokens
                .iter()
                .filter(|&&qt| title_tokens.contains(qt))
                .count();
            if title_matched == 0 {
                let body_lower = rec.body.to_lowercase();
                let body_tokens: HashSet<&str> = body_lower
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|s| !s.is_empty())
                    .collect();
                let body_matched = eval_tokens
                    .iter()
                    .filter(|&&qt| body_tokens.contains(qt))
                    .count();
                if body_matched < min_distinct_matches {
                    continue;
                }
            }
        }
        if seen_uids.insert(rec.uid.clone()) {
            hits.push(rec);
            if hits.len() >= limit {
                break;
            }
        }
    }
    Ok(hits)
}

/// Resolve `dst_uid -> src_uid` (`SUPERSEDES`) replacement UIDs for revoked decisions within
/// `namespace` using strictly static SQL (`security-stride #3`, `P1.2`).
pub fn resolve_superseded_by_map(
    conn: &Connection,
    namespace: &str,
    revoked_uids: &[String],
) -> rusqlite::Result<HashMap<String, String>> {
    if revoked_uids.is_empty() {
        return Ok(HashMap::new());
    }
    let want: HashSet<&str> = revoked_uids.iter().map(String::as_str).collect();
    let mut stmt = conn.prepare(
        "SELECT e.dst_uid, e.src_uid
         FROM edges e
         JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid
         WHERE e.namespace = ?1
           AND e.relation = 'SUPERSEDES'
           AND e.stage_status = 'ACTIVE'
           AND s.stage_status = 'ACTIVE'
         ORDER BY e.wal_seq DESC, e.edge_id DESC",
    )?;
    let mut map: HashMap<String, String> = HashMap::new();
    let rows = stmt.query_map(params![namespace], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (dst_uid, src_uid) = row?;
        if want.contains(dst_uid.as_str()) {
            map.entry(dst_uid).or_insert(src_uid);
        }
    }
    Ok(map)
}
