//! Bounded `1..=3`-hop SCIP BFS traversal over `cortex_code.sqlite` for Chess Critic and
//! `cortex_steelman_challenge` blast-radius enrichment.

#![forbid(unsafe_code)]

use crate::db::code_search_store::{
    SqliteDeadlineGuard, is_sqlite_busy_or_locked, is_sqlite_interrupted,
};
use crate::ipc_auth::validate_scip_relative_path;
use crate::scip_ingest::{SCIP_EXTERNAL_FILE_SENTINEL, ScipNeighborHit};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Maximum total SCIP neighbor nodes explored across bounded 3-hop BFS.
pub const MAX_CRITIC_SCIP_BFS_NODES: usize = 64;

/// Maximum hop depth for bounded Chess Critic SCIP BFS (`1..=3`).
pub const MAX_CRITIC_SCIP_BFS_HOPS: u8 = 3;

/// Default SCIP enrichment deadline (`150 ms`) for live steelman responses.
pub const DEFAULT_STEELMAN_SCIP_DEADLINE: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipThreeHopSummary {
    pub hop_1: Vec<ScipNeighborHit>,
    pub hop_2: Vec<ScipNeighborHit>,
    pub hop_3: Vec<ScipNeighborHit>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_cause: Option<String>,
}

impl ScipThreeHopSummary {
    pub fn all_hits(&self) -> Vec<ScipNeighborHit> {
        let mut all =
            Vec::with_capacity(self.hop_1.len() + self.hop_2.len() + self.hop_3.len());
        all.extend(self.hop_1.iter().cloned());
        all.extend(self.hop_2.iter().cloned());
        all.extend(self.hop_3.iter().cloned());
        all
    }

    pub fn total_len(&self) -> usize {
        self.hop_1.len() + self.hop_2.len() + self.hop_3.len()
    }
}

#[inline]
fn classify_three_hop_transient(err: &rusqlite::Error) -> Option<&'static str> {
    if is_sqlite_interrupted(err) {
        Some("steelman_three_hop_timeout")
    } else if is_sqlite_busy_or_locked(err) {
        Some("steelman_three_hop_busy")
    } else {
        None
    }
}

const SQL_HOP1_OUTGOING: &str = "SELECT r.src_file_path, r.src_symbol, r.dst_file_path, r.dst_symbol,
        COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
 FROM scip_relationships r
 JOIN scip_symbols src
   ON src.namespace = r.namespace
  AND src.file_path = r.src_file_path
  AND src.symbol = r.src_symbol
 LEFT JOIN scip_symbols dst
   ON dst.namespace = r.namespace
  AND dst.file_path = r.dst_file_path
  AND dst.symbol = r.dst_symbol
 WHERE r.namespace = ?1
   AND r.src_file_path = ?2
   AND (?3 = 'strictly_local' OR (
       src.sensitivity IN ('public', 'shareable')
       AND ((r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
            OR dst.sensitivity IN ('public', 'shareable'))
   ))
 ORDER BY CASE WHEN r.dst_file_path = '<external>' THEN 1 ELSE 0 END,
          r.dst_file_path, r.dst_symbol
 LIMIT ?4";

const SQL_HOP1_INCOMING: &str = "SELECT r.dst_file_path, r.dst_symbol, r.src_file_path, r.src_symbol,
        COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
 FROM scip_relationships r
 JOIN scip_symbols src
   ON src.namespace = r.namespace
  AND src.file_path = r.src_file_path
  AND src.symbol = r.src_symbol
 LEFT JOIN scip_symbols dst
   ON dst.namespace = r.namespace
  AND dst.file_path = r.dst_file_path
  AND dst.symbol = r.dst_symbol
 WHERE r.namespace = ?1
   AND r.dst_file_path = ?2
   AND (?3 = 'strictly_local' OR (
       src.sensitivity IN ('public', 'shareable')
       AND dst.sensitivity IN ('public', 'shareable')
   ))
 LIMIT ?4";

const SQL_HOP1_DEFINED: &str = "SELECT file_path, symbol, display_name, kind
 FROM scip_symbols
 WHERE namespace = ?1
   AND file_path = ?2
   AND (?3 = 'strictly_local' OR sensitivity != 'local_only')
   AND kind != 'Reference'
   AND symbol NOT LIKE 'local %'
 LIMIT ?4";

/// Single-file 1-hop SCIP neighbor query that preserves already-fetched outgoing/incoming/defined
/// hits when a mid-file deadline interrupt or busy error occurs.
fn query_one_hop_neighbors_for_file_partial(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    changed_file: &str,
    limit: usize,
    deadline: Option<Instant>,
) -> rusqlite::Result<(Vec<ScipNeighborHit>, Option<&'static str>)> {
    if limit == 0 {
        return Ok((Vec::new(), None));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok((Vec::new(), Some("steelman_three_hop_timeout")));
    }

    let rem = limit as i64;
    let mut out_batch = Vec::new();
    let mut in_batch = Vec::new();
    let mut degraded: Option<&'static str> = None;

    match conn.prepare_cached(SQL_HOP1_OUTGOING) {
        Ok(mut out_stmt) => match out_stmt
            .query_map(params![namespace, changed_file, effective_egress, rem], |r| {
                Ok(ScipNeighborHit {
                    changed_file: r.get(0)?,
                    changed_symbol: r.get(1)?,
                    neighbor_file: r.get(2)?,
                    neighbor_symbol: r.get(3)?,
                    neighbor_display_name: r.get(4)?,
                    rel_kind: r.get(5)?,
                    direction: "outgoing".to_string(),
                })
            }) {
            Ok(rows) => {
                for row in rows {
                    match row {
                        Ok(hit) => out_batch.push(hit),
                        Err(err) => {
                            if let Some(cause) = classify_three_hop_transient(&err) {
                                degraded = Some(cause);
                                break;
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Err(err) => {
                if let Some(cause) = classify_three_hop_transient(&err) {
                    degraded = Some(cause);
                } else {
                    return Err(err);
                }
            }
        },
        Err(err) => {
            if let Some(cause) = classify_three_hop_transient(&err) {
                degraded = Some(cause);
            } else {
                return Err(err);
            }
        }
    }

    if degraded.is_none() {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            degraded = Some("steelman_three_hop_timeout");
        } else {
            match conn.prepare_cached(SQL_HOP1_INCOMING) {
                Ok(mut in_stmt) => match in_stmt.query_map(
                    params![namespace, changed_file, effective_egress, rem],
                    |r| {
                        Ok(ScipNeighborHit {
                            changed_file: r.get(0)?,
                            changed_symbol: r.get(1)?,
                            neighbor_file: r.get(2)?,
                            neighbor_symbol: r.get(3)?,
                            neighbor_display_name: r.get(4)?,
                            rel_kind: r.get(5)?,
                            direction: "incoming".to_string(),
                        })
                    },
                ) {
                    Ok(rows) => {
                        for row in rows {
                            match row {
                                Ok(hit) => in_batch.push(hit),
                                Err(err) => {
                                    if let Some(cause) = classify_three_hop_transient(&err) {
                                        degraded = Some(cause);
                                        break;
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if let Some(cause) = classify_three_hop_transient(&err) {
                            degraded = Some(cause);
                        } else {
                            return Err(err);
                        }
                    }
                },
                Err(err) => {
                    if let Some(cause) = classify_three_hop_transient(&err) {
                        degraded = Some(cause);
                    } else {
                        return Err(err);
                    }
                }
            }
        }
    }

    let mut hits = Vec::new();
    let mut seen = HashSet::new();
    let in_reserved = in_batch.len().min(limit / 2);
    let out_quota = limit.saturating_sub(in_reserved);
    let mut out_iter = out_batch.into_iter();
    let mut out_added = 0usize;
    for hit in out_iter.by_ref() {
        if hits.len() >= limit || out_added >= out_quota {
            break;
        }
        let key = (
            hit.changed_file.clone(),
            hit.neighbor_file.clone(),
            hit.neighbor_symbol.clone(),
            hit.direction.clone(),
        );
        if seen.insert(key) {
            hits.push(hit);
            out_added += 1;
        }
    }
    for hit in in_batch {
        if hits.len() >= limit {
            break;
        }
        let key = (
            hit.changed_file.clone(),
            hit.neighbor_file.clone(),
            hit.neighbor_symbol.clone(),
            hit.direction.clone(),
        );
        if seen.insert(key) {
            hits.push(hit);
        }
    }
    for hit in out_iter {
        if hits.len() >= limit {
            break;
        }
        let key = (
            hit.changed_file.clone(),
            hit.neighbor_file.clone(),
            hit.neighbor_symbol.clone(),
            hit.direction.clone(),
        );
        if seen.insert(key) {
            hits.push(hit);
        }
    }

    if degraded.is_some() || hits.len() >= limit {
        return Ok((hits, degraded));
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok((hits, Some("steelman_three_hop_timeout")));
    }

    let rem_def = (limit - hits.len()) as i64;
    let mut def_stmt = match conn.prepare_cached(SQL_HOP1_DEFINED) {
        Ok(s) => s,
        Err(err) => {
            if let Some(cause) = classify_three_hop_transient(&err) {
                return Ok((hits, Some(cause)));
            }
            return Err(err);
        }
    };
    let def_rows = match def_stmt.query_map(
        params![namespace, changed_file, effective_egress, rem_def],
        |r| {
            Ok(ScipNeighborHit {
                changed_file: r.get(0)?,
                changed_symbol: r.get(1)?,
                neighbor_file: r.get(0)?,
                neighbor_symbol: r.get(1)?,
                neighbor_display_name: r.get(2)?,
                rel_kind: r.get(3)?,
                direction: "defined".to_string(),
            })
        },
    ) {
        Ok(rows) => rows,
        Err(err) => {
            if let Some(cause) = classify_three_hop_transient(&err) {
                return Ok((hits, Some(cause)));
            }
            return Err(err);
        }
    };
    for row in def_rows {
        let hit = match row {
            Ok(h) => h,
            Err(err) => {
                if let Some(cause) = classify_three_hop_transient(&err) {
                    return Ok((hits, Some(cause)));
                }
                return Err(err);
            }
        };
        let key = (
            hit.changed_file.clone(),
            hit.neighbor_file.clone(),
            hit.neighbor_symbol.clone(),
            hit.direction.clone(),
        );
        if seen.insert(key) {
            hits.push(hit);
            if hits.len() >= limit {
                break;
            }
        }
    }

    Ok((hits, None))
}

/// Bounded `1..=3`-hop SCIP BFS traversal over `cortex_code.sqlite` (`MAX_NODES = 64`),
/// installing a [`SqliteDeadlineGuard`] for direct callers while enforcing `namespace`,
/// normalized `egress_mode`, and an optional wall-clock deadline.
pub fn query_three_hop_scip_neighbors_scoped(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    max_nodes: usize,
    deadline: Option<Instant>,
) -> rusqlite::Result<ScipThreeHopSummary> {
    let cap = max_nodes.min(MAX_CRITIC_SCIP_BFS_NODES);
    if changed_files.is_empty() || cap == 0 {
        return Ok(ScipThreeHopSummary::default());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ScipThreeHopSummary {
            timed_out: true,
            timeout_cause: Some("steelman_three_hop_timeout".to_string()),
            ..ScipThreeHopSummary::default()
        });
    }
    let _guard = SqliteDeadlineGuard::install(conn, deadline);
    query_three_hop_scip_neighbors_scoped_guarded(
        conn,
        namespace,
        egress_mode,
        changed_files,
        cap,
        deadline,
    )
}

/// Internal `1..=3`-hop SCIP BFS traversal for callers that already hold an active outer
/// [`SqliteDeadlineGuard`] on `conn`.
pub(crate) fn query_three_hop_scip_neighbors_scoped_guarded(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    max_nodes: usize,
    deadline: Option<Instant>,
) -> rusqlite::Result<ScipThreeHopSummary> {
    let cap = max_nodes.min(MAX_CRITIC_SCIP_BFS_NODES);
    if changed_files.is_empty() || cap == 0 {
        return Ok(ScipThreeHopSummary::default());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ScipThreeHopSummary {
            timed_out: true,
            timeout_cause: Some("steelman_three_hop_timeout".to_string()),
            ..ScipThreeHopSummary::default()
        });
    }

    let effective_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);

    let mut unique_files: Vec<String> = Vec::with_capacity(changed_files.len());
    let mut seen_files: HashSet<&str> = HashSet::with_capacity(changed_files.len());
    for raw in changed_files {
        let clean = raw.trim().trim_start_matches("./");
        if !clean.is_empty()
            && validate_scip_relative_path(clean).is_ok()
            && seen_files.insert(clean)
        {
            unique_files.push(clean.to_string());
        }
    }
    if unique_files.is_empty() {
        return Ok(ScipThreeHopSummary::default());
    }

    let mut summary = ScipThreeHopSummary::default();
    let mut visited_nodes: HashSet<(String, String)> = HashSet::with_capacity(cap);
    let mut frontier: Vec<(String, String)> = Vec::new();
    let mut frontier_queued: HashSet<(String, String)> = HashSet::new();
    let mut total_discovered = 0usize;

    // Hop 1 (`depth = 1`): query file-level 1-hop neighbors preserving partial hits on timeout/busy.
    for cf in &unique_files {
        if total_discovered >= cap {
            break;
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            summary.timed_out = true;
            summary.timeout_cause = Some("steelman_three_hop_timeout".to_string());
            return Ok(summary);
        }
        let rem = cap - total_discovered;
        let (file_hits, file_degraded) = query_one_hop_neighbors_for_file_partial(
            conn,
            namespace,
            effective_egress,
            cf,
            rem,
            deadline,
        )?;
        for hit in file_hits {
            visited_nodes.insert((hit.changed_file.clone(), hit.changed_symbol.clone()));
            let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
            if hit.direction == "defined" {
                if total_discovered < cap {
                    summary.hop_1.push(hit);
                    total_discovered += 1;
                }
                continue;
            }
            if visited_nodes.insert(target_key.clone()) {
                if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                    && frontier_queued.insert(target_key.clone())
                {
                    frontier.push(target_key);
                }
                summary.hop_1.push(hit);
                total_discovered += 1;
                if total_discovered >= cap {
                    break;
                }
            }
        }
        if let Some(cause) = file_degraded {
            summary.timed_out = true;
            summary.timeout_cause = Some(cause.to_string());
            return Ok(summary);
        }
    }

    if total_discovered >= cap || frontier.is_empty() {
        return Ok(summary);
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        summary.timed_out = true;
        summary.timeout_cause = Some("steelman_three_hop_timeout".to_string());
        return Ok(summary);
    }

    let mut out_stmt = match conn.prepare_cached(
        "SELECT r.src_file_path, r.src_symbol, r.dst_file_path, r.dst_symbol,
                COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.src_file_path = ?2
           AND r.src_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND ((r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
                    OR dst.sensitivity IN ('public', 'shareable'))
           ))
         LIMIT ?5",
    ) {
        Ok(s) => s,
        Err(err) => {
            if let Some(cause) = classify_three_hop_transient(&err) {
                summary.timed_out = true;
                summary.timeout_cause = Some(cause.to_string());
                return Ok(summary);
            }
            return Err(err);
        }
    };

    let mut in_stmt = match conn.prepare_cached(
        "SELECT r.dst_file_path, r.dst_symbol, r.src_file_path, r.src_symbol,
                COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.dst_file_path = ?2
           AND r.dst_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND dst.sensitivity IN ('public', 'shareable')
           ))
         LIMIT ?5",
    ) {
        Ok(s) => s,
        Err(err) => {
            if let Some(cause) = classify_three_hop_transient(&err) {
                summary.timed_out = true;
                summary.timeout_cause = Some(cause.to_string());
                return Ok(summary);
            }
            return Err(err);
        }
    };

    for depth in 2..=MAX_CRITIC_SCIP_BFS_HOPS {
        if total_discovered >= cap || frontier.is_empty() {
            break;
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            summary.timed_out = true;
            summary.timeout_cause = Some("steelman_three_hop_timeout".to_string());
            return Ok(summary);
        }
        let mut next_frontier: Vec<(String, String)> = Vec::new();
        let hop_bucket = if depth == 2 {
            &mut summary.hop_2
        } else {
            &mut summary.hop_3
        };

        for (src_file, src_sym) in &frontier {
            if total_discovered >= cap {
                break;
            }
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                summary.timed_out = true;
                summary.timeout_cause = Some("steelman_three_hop_timeout".to_string());
                return Ok(summary);
            }
            let rem = (cap - total_discovered) as i64;
            let out_rows = match out_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "outgoing".to_string(),
                    })
                },
            ) {
                Ok(rows) => rows,
                Err(err) => {
                    if let Some(cause) = classify_three_hop_transient(&err) {
                        summary.timed_out = true;
                        summary.timeout_cause = Some(cause.to_string());
                        return Ok(summary);
                    }
                    return Err(err);
                }
            };
            for row in out_rows {
                let hit = match row {
                    Ok(h) => h,
                    Err(err) => {
                        if let Some(cause) = classify_three_hop_transient(&err) {
                            summary.timed_out = true;
                            summary.timeout_cause = Some(cause.to_string());
                            return Ok(summary);
                        }
                        return Err(err);
                    }
                };
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }

            if total_discovered >= cap {
                break;
            }
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                summary.timed_out = true;
                summary.timeout_cause = Some("steelman_three_hop_timeout".to_string());
                return Ok(summary);
            }
            let rem_in = (cap - total_discovered) as i64;
            let in_rows = match in_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem_in],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "incoming".to_string(),
                    })
                },
            ) {
                Ok(rows) => rows,
                Err(err) => {
                    if let Some(cause) = classify_three_hop_transient(&err) {
                        summary.timed_out = true;
                        summary.timeout_cause = Some(cause.to_string());
                        return Ok(summary);
                    }
                    return Err(err);
                }
            };
            for row in in_rows {
                let hit = match row {
                    Ok(h) => h,
                    Err(err) => {
                        if let Some(cause) = classify_three_hop_transient(&err) {
                            summary.timed_out = true;
                            summary.timeout_cause = Some(cause.to_string());
                            return Ok(summary);
                        }
                        return Err(err);
                    }
                };
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }
        }

        frontier = next_frontier;
    }

    Ok(summary)
}
