//! `active_paths` normalization, workspace path DF stats, polyglot direct file-scoped SCIP
//! definition lookup (`DF-Q5b`, `DF-317-04`), and exact-symbol lookup (`cortex_socratic_explain`).

#![forbid(unsafe_code)]

use super::code_search::{
    CodeContextSymbolHit, is_synthetic_rust_crate_placeholder, search_code_symbols,
};
use super::code_search_rank::{
    CandidateCollector, SELECT_OUTGOING_RELS_SQL, TargetGroup, collect_outgoing_rels,
};
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet, VecDeque};

pub(super) type RawSymbolRow = (String, String, String, String, Option<String>);

#[derive(Debug)]
pub(crate) struct WorkspacePathStats {
    pub(crate) ubiquitous_path_tokens: HashSet<String>,
    pub(crate) indexed_paths_lower: Vec<String>,
    pub(crate) indexed_paths_raw_by_lower: HashMap<String, Vec<String>>,
}

const SELECT_EXPLICIT_FILE_SYMBOLS_SQL: &str =
    "SELECT file_path, symbol, kind, display_name, doc_summary
     FROM scip_symbols
     WHERE namespace = ?1
       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
       AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND symbol NOT LIKE 'local %'
       AND symbol NOT LIKE '%/impl#[%]'
       AND NOT (lower(display_name) = 'crate'
         AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
       AND file_path = ?3
     ORDER BY
       CASE kind
         WHEN 'Function' THEN 0
         WHEN 'Struct' THEN 1
         WHEN 'Class' THEN 1
         WHEN 'Trait' THEN 2
         WHEN 'Interface' THEN 2
         WHEN 'Enum' THEN 3
         WHEN 'Method' THEN 4
         WHEN 'Constructor' THEN 4
         WHEN 'Type' THEN 5
         WHEN 'TypeAlias' THEN 5
         WHEN 'Macro' THEN 5
         WHEN 'EnumMember' THEN 6
         WHEN 'Property' THEN 6
         WHEN 'Symbol' THEN 6
         ELSE 7
       END ASC,
       rowid ASC
     LIMIT ?4";

pub(super) fn read_symbol_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSymbolRow> {
    Ok((
        row.get::<_, String>(0)?,
        row.get::<_, String>(1)?,
        row.get::<_, String>(2)?,
        row.get::<_, String>(3)?,
        row.get::<_, Option<String>>(4)?,
    ))
}

/// Loose index skip-scan over PK `(namespace, file_path, symbol)` for `strictly_local` egress
/// (`O(F log R)` covering index seek per distinct file, avoiding full 100k+ row scans).
const SELECT_DISTINCT_PATHS_STRICTLY_LOCAL_SQL: &str = "WITH RECURSIVE distinct_files(fp) AS (
     SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1
     UNION ALL
     SELECT (SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND file_path > fp)
     FROM distinct_files WHERE fp IS NOT NULL
 )
 SELECT fp FROM distinct_files WHERE fp IS NOT NULL
 ORDER BY fp ASC";

/// Loose index skip-scan over `idx_scip_sym_ns_sens(namespace, sensitivity, file_path)` for
/// non-`strictly_local` (`cloud_llm`) egress (`public` union `shareable`, excluding `local_only`
/// strictly in covering-index order with zero main-table row lookups).
const SELECT_DISTINCT_PATHS_CLOUD_LLM_SQL: &str = "WITH RECURSIVE
 pub_files(fp) AS (
     SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'public'
     UNION ALL
     SELECT (SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'public' AND file_path > fp)
     FROM pub_files WHERE fp IS NOT NULL
 ),
 shr_files(fp) AS (
     SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'shareable'
     UNION ALL
     SELECT (SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'shareable' AND file_path > fp)
     FROM shr_files WHERE fp IS NOT NULL
 )
 SELECT fp FROM pub_files WHERE fp IS NOT NULL
 UNION
 SELECT fp FROM shr_files WHERE fp IS NOT NULL
 ORDER BY fp ASC";

fn load_distinct_indexed_file_paths(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
) -> rusqlite::Result<Vec<String>> {
    let sql = if effective_egress == "strictly_local" {
        SELECT_DISTINCT_PATHS_STRICTLY_LOCAL_SQL
    } else {
        SELECT_DISTINCT_PATHS_CLOUD_LLM_SQL
    };
    let mut stmt = conn.prepare(sql)?;
    stmt.query_map(params![namespace], |row| row.get::<_, String>(0))?
        .collect()
}

/// Deterministically scan all egress-allowed distinct indexed file paths in `namespace` and
/// identify path segments appearing in `>= 50%` of files (when `>= 4` distinct files exist) so
/// workspace/crate-prefix tokens never flood SCIP FTS (`ADR-0008`).
pub(crate) fn compute_workspace_path_stats(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
) -> rusqlite::Result<WorkspacePathStats> {
    let effective_egress = normalize_retrieval_egress(effective_egress);
    let paths = load_distinct_indexed_file_paths(conn, namespace, effective_egress)?;
    let mut indexed_paths_lower = Vec::with_capacity(paths.len());
    let mut indexed_paths_raw_by_lower: HashMap<String, Vec<String>> =
        HashMap::with_capacity(paths.len());
    for path in &paths {
        let lower = path.trim().replace('\\', "/").to_ascii_lowercase();
        indexed_paths_raw_by_lower
            .entry(lower.clone())
            .or_default()
            .push(path.clone());
        indexed_paths_lower.push(lower);
    }
    let total = paths.len();
    if total < 4 {
        return Ok(WorkspacePathStats {
            ubiquitous_path_tokens: HashSet::new(),
            indexed_paths_lower,
            indexed_paths_raw_by_lower,
        });
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for path in &paths {
        for seg in crate::scip_prune::extract_path_segments_for_df(path) {
            *counts.entry(seg).or_insert(0) += 1;
        }
    }
    let ubiquitous_path_tokens = counts
        .into_iter()
        .filter(|(_, count)| count * 2 >= total)
        .map(|(seg, _)| seg)
        .collect();
    Ok(WorkspacePathStats {
        ubiquitous_path_tokens,
        indexed_paths_lower,
        indexed_paths_raw_by_lower,
    })
}

/// Pool-cached variant of [`compute_workspace_path_stats`] keyed by `(conn_id, namespace,
/// effective_egress, PRAGMA data_version, PRAGMA schema_version, pool_write_epoch)`. Including
/// `conn_id` ensures per-connection `PRAGMA data_version` counters can never alias across pooled
/// connections; shared-memory pools and in-flight writes on the current checkout bypass the cache.
pub(crate) fn compute_workspace_path_stats_for_pool(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<std::sync::Arc<WorkspacePathStats>> {
    let effective_egress = normalize_retrieval_egress(egress_mode);
    if !conn.tracks_write_epoch() || conn.is_in_memory() {
        return Ok(std::sync::Arc::new(compute_workspace_path_stats(
            conn,
            namespace,
            effective_egress,
        )?));
    }
    let data_version: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let schema_version: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    let cur_tc: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    let write_epoch = conn.pool_write_epoch();
    if cur_tc != conn.checkout_total_changes() || schema_version != conn.checkout_schema_version() {
        return Ok(std::sync::Arc::new(compute_workspace_path_stats(
            conn,
            namespace,
            effective_egress,
        )?));
    }
    let key = crate::db::code_search_store::PathStatsCacheKey {
        conn_id: conn.conn_id(),
        namespace: namespace.to_string(),
        effective_egress,
        data_version,
        schema_version,
        write_epoch,
    };
    if let Some(hit) = conn.path_stats_cache().get(&key) {
        return Ok(hit);
    }
    let stats = std::sync::Arc::new(compute_workspace_path_stats(
        conn,
        namespace,
        effective_egress,
    )?);
    let dv_after: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let sv_after: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    let tc_after: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    if dv_after == data_version
        && sv_after == schema_version
        && tc_after == cur_tc
        && conn.pool_write_epoch() == write_epoch
    {
        conn.path_stats_cache()
            .insert(key, std::sync::Arc::clone(&stats));
    }
    Ok(stats)
}

pub(crate) fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized.trim_start_matches('/').to_string()
}

#[inline]
fn exact_or_suffix_path_matches_lower(a_lower: &str, b_lower: &str) -> bool {
    let mut a = a_lower;
    while let Some(rest) = a.strip_prefix("./") {
        a = rest;
    }
    let a = a.trim_start_matches('/');
    let mut b = b_lower;
    while let Some(rest) = b.strip_prefix("./") {
        b = rest;
    }
    let b = b.trim_start_matches('/');
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b
        || a.strip_suffix(b).is_some_and(|prefix| prefix.ends_with('/'))
        || b.strip_suffix(a).is_some_and(|prefix| prefix.ends_with('/'))
}

pub(crate) fn active_path_boost_rank(hit_path: &str, active_paths: &[String]) -> u8 {
    let norm_hit = normalize_rel_path(hit_path).to_ascii_lowercase();
    let hit_dir = norm_hit.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let mut best = 2u8;
    for active_path in active_paths {
        let norm_active = normalize_rel_path(active_path).to_ascii_lowercase();
        if norm_active.is_empty() {
            continue;
        }
        if exact_or_suffix_path_matches_lower(&norm_hit, &norm_active) {
            return 0;
        }
        let active_dir = norm_active
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("");
        if !hit_dir.is_empty()
            && !active_dir.is_empty()
            && (hit_dir == active_dir
                || hit_dir
                    .strip_prefix(active_dir)
                    .is_some_and(|rest| rest.starts_with('/'))
                || active_dir
                    .strip_prefix(hit_dir)
                    .is_some_and(|rest| rest.starts_with('/')))
        {
            best = best.min(1);
        }
    }
    best
}

fn filter_file_scoped_rows(
    rows: Vec<RawSymbolRow>,
    allow_test_symbols: bool,
    collector: &CandidateCollector,
) -> VecDeque<RawSymbolRow> {
    let mut filtered = VecDeque::new();
    for (file_path, symbol, kind, display_name, doc_summary) in rows {
        if display_name.trim().is_empty()
            || is_synthetic_rust_crate_placeholder(&symbol, &display_name)
            || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(&symbol, &display_name, &kind)
            || (!allow_test_symbols && crate::scip_prune::is_test_scip_symbol(&file_path, &symbol))
            || collector.contains_symbol(&file_path, &symbol)
        {
            continue;
        }
        filtered.push_back((file_path, symbol, kind, display_name, doc_summary));
    }
    filtered
}

fn distribute_file_buckets_capped(
    mut buckets: Vec<(TargetGroup, VecDeque<RawSymbolRow>)>,
    max_total: usize,
    max_per_bucket: Option<usize>,
    collector: &mut CandidateCollector,
) -> usize {
    let mut added = 0usize;
    let mut per_bucket_added = vec![0usize; buckets.len()];
    while added < max_total {
        let mut progressed = false;
        for (b_idx, (group, queue)) in buckets.iter_mut().enumerate() {
            if max_per_bucket.is_some_and(|cap| per_bucket_added[b_idx] >= cap) {
                continue;
            }
            while let Some((file_path, symbol, kind, display_name, doc_summary)) = queue.pop_front()
            {
                if collector.push_unique(file_path, symbol, kind, display_name, doc_summary, *group)
                {
                    added += 1;
                    per_bucket_added[b_idx] += 1;
                    progressed = true;
                    break;
                }
            }
            if added >= max_total {
                break;
            }
        }
        if !progressed {
            break;
        }
    }
    added
}

fn distribute_file_buckets(
    buckets: Vec<(TargetGroup, VecDeque<RawSymbolRow>)>,
    max_total: usize,
    collector: &mut CandidateCollector,
) -> usize {
    distribute_file_buckets_capped(buckets, max_total, None, collector)
}

/// Directly query primary polyglot definitions inside uncovered `(path_idx, active_path)` files
/// by resolving exact/suffix matches against `path_stats` (case-insensitive, absolute-path-safe,
/// zero unescaped SQLite `LIKE` `_` wildcards) and querying `SELECT_EXPLICIT_FILE_SYMBOLS_SQL`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_symbols_for_indexed_active_paths(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    indexed_active: &[(usize, &str)],
    path_stats: &WorkspacePathStats,
    allow_test_symbols: bool,
    collector: &mut CandidateCollector,
    max_total: usize,
    max_per_file: Option<usize>,
) -> rusqlite::Result<usize> {
    if indexed_active.is_empty() || max_total == 0 {
        return Ok(0);
    }
    let mut stmt = conn.prepare(SELECT_EXPLICIT_FILE_SYMBOLS_SQL)?;
    let sql_limit = if allow_test_symbols {
        max_total.clamp(2, 8) as i64
    } else {
        max_total.saturating_mul(4).clamp(8, 24) as i64
    };
    let mut buckets: Vec<(TargetGroup, VecDeque<RawSymbolRow>)> =
        Vec::with_capacity(indexed_active.len().min(6));
    let mut queried_raw_paths: HashSet<&str> = HashSet::new();
    for &(path_idx, active_path) in indexed_active.iter().take(6) {
        let active_lower = normalize_rel_path(active_path).to_ascii_lowercase();
        if active_lower.is_empty() {
            continue;
        }
        let mut matched_raws: Vec<&str> = Vec::new();
        for lower_path in &path_stats.indexed_paths_lower {
            if exact_or_suffix_path_matches_lower(lower_path, &active_lower)
                && let Some(raws) = path_stats.indexed_paths_raw_by_lower.get(lower_path)
            {
                for raw in raws {
                    if queried_raw_paths.insert(raw.as_str()) {
                        matched_raws.push(raw.as_str());
                        if matched_raws.len() >= 3 {
                            break;
                        }
                    }
                }
                if matched_raws.len() >= 3 {
                    break;
                }
            }
        }
        let mut combined = VecDeque::new();
        for exact_path in matched_raws {
            let rows = stmt
                .query_map(
                    params![namespace, effective_egress, exact_path, sql_limit],
                    read_symbol_row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            combined.extend(filter_file_scoped_rows(rows, allow_test_symbols, collector));
        }
        if !combined.is_empty() {
            buckets.push((TargetGroup::ActivePath(path_idx), combined));
        }
    }
    Ok(distribute_file_buckets_capped(
        buckets,
        max_total,
        max_per_file,
        collector,
    ))
}

/// Directly query primary polyglot definitions for an unambiguous indexed file target named in
/// `raw_query` (`DF-317-04`), using the primary key index and polyglot `CASE kind` ordering.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_symbols_for_explicit_path_files(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    exact_file_paths: &[String],
    allow_test_symbols: bool,
    group: TargetGroup,
    per_target_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<usize> {
    if exact_file_paths.is_empty() || per_target_cap == 0 {
        return Ok(0);
    }
    let mut stmt = conn.prepare(SELECT_EXPLICIT_FILE_SYMBOLS_SQL)?;
    let sql_limit = if allow_test_symbols {
        per_target_cap.clamp(4, 16) as i64
    } else {
        per_target_cap.saturating_mul(4).clamp(12, 32) as i64
    };
    let mut buckets: Vec<(TargetGroup, VecDeque<RawSymbolRow>)> =
        Vec::with_capacity(exact_file_paths.len());
    for exact_path in exact_file_paths {
        let rows = stmt
            .query_map(
                params![namespace, effective_egress, exact_path, sql_limit],
                read_symbol_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let filtered = filter_file_scoped_rows(rows, allow_test_symbols, collector);
        if !filtered.is_empty() {
            buckets.push((group, filtered));
        }
    }
    Ok(distribute_file_buckets(buckets, per_target_cap, collector))
}

/// Phase 2 helper: load primary polyglot definitions for up to 6 uncovered unambiguous indexed
/// file targets named in `spec` (`DF-317-04`).
pub(crate) fn collect_explicit_path_candidates(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    spec: &crate::scip_prune::CodeSearchQuerySpec,
    path_stats: &WorkspacePathStats,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<usize> {
    let explicit_path_targets =
        spec.unambiguous_indexed_path_targets(&path_stats.indexed_paths_lower);
    if explicit_path_targets.is_empty() {
        return Ok(0);
    }
    let covered_files_lower = collector.covered_files_lower();
    let uncovered_targets: Vec<Vec<String>> = explicit_path_targets
        .into_iter()
        .filter(|(_, matched_paths)| {
            !matched_paths
                .iter()
                .any(|path| covered_files_lower.contains(path.as_str()))
        })
        .take(6)
        .map(|(_, matched_paths)| matched_paths)
        .collect();
    if uncovered_targets.is_empty() {
        return Ok(0);
    }
    let per_target_cap = (collect_cap / uncovered_targets.len()).clamp(4, 12);
    let mut added_total = 0usize;
    for (idx, matched_lower_paths) in uncovered_targets.into_iter().enumerate() {
        let mut exact_files = Vec::new();
        for lower_path in matched_lower_paths {
            if let Some(raw_paths) = path_stats.indexed_paths_raw_by_lower.get(&lower_path) {
                exact_files.extend(raw_paths.iter().cloned());
            }
        }
        added_total += query_symbols_for_explicit_path_files(
            conn,
            namespace,
            effective_egress,
            &exact_files,
            spec.allow_test_symbols,
            TargetGroup::ExplicitPath(idx),
            per_target_cap,
            collector,
        )?;
    }
    Ok(added_total)
}

/// Look up an exact SCIP symbol (`symbol` or `display_name`) within `namespace` + `egress_mode`
/// if provided, supplemented up to `limit` by token search on `concept` (`cortex_socratic_explain`,
/// `AC-03.3`, `#11`).
pub fn lookup_scip_symbol_exact_or_query(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    scip_symbol_opt: Option<&str>,
    concept: &str,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    if let Some(exact_sym) = scip_symbol_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let mut exact_stmt = conn.prepare(
            "SELECT file_path, symbol, kind, display_name, doc_summary
             FROM scip_symbols
             WHERE namespace = ?1
               AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
               AND kind != 'Reference'
               AND symbol NOT LIKE '%/impl#[%]'
               AND NOT (lower(display_name) = 'crate'
                 AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
               AND (symbol = ?3 OR display_name = ?3)
             LIMIT ?4",
        )?;
        let mut rel_stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL)?;
        let rows = exact_stmt.query_map(
            params![namespace, effective_egress, exact_sym, limit as i64],
            read_symbol_row,
        )?;
        for row in rows {
            let (file_path, symbol, kind, display_name, doc_summary) = row?;
            if is_synthetic_rust_crate_placeholder(&symbol, &display_name)
                || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                    &symbol,
                    &display_name,
                    &kind,
                )
                || !seen.insert((file_path.clone(), symbol.clone()))
            {
                continue;
            }
            let rels = collect_outgoing_rels(
                &mut rel_stmt,
                namespace,
                &file_path,
                &symbol,
                effective_egress,
            )?;
            hits.push(CodeContextSymbolHit {
                file_path,
                symbol,
                kind,
                display_name,
                doc_summary,
                outgoing_relations: rels,
            });
        }
    }

    if hits.len() < limit {
        let extra = search_code_symbols(
            conn,
            namespace,
            effective_egress,
            concept,
            limit - hits.len(),
        )?;
        for item in extra {
            if seen.insert((item.file_path.clone(), item.symbol.clone())) {
                hits.push(item);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}

fn resolve_unambiguous_scip_paths_from_stats(
    stats: &WorkspacePathStats,
    spec: &crate::scip_prune::CodeSearchQuerySpec,
    max_paths: usize,
) -> Vec<String> {
    if stats.indexed_paths_lower.is_empty() {
        return Vec::new();
    }
    let targets = spec.unambiguous_indexed_file_leaf_targets(&stats.indexed_paths_lower);
    let mut out = Vec::with_capacity(max_paths.min(16));
    let mut seen = HashSet::new();
    for (_, matched_lowers) in targets {
        for lower in matched_lowers {
            if let Some(raws) = stats.indexed_paths_raw_by_lower.get(&lower) {
                for raw in raws {
                    let norm = normalize_rel_path(raw);
                    if !norm.is_empty() && seen.insert(norm.clone()) {
                        out.push(norm);
                        if out.len() >= max_paths {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

/// Resolve unambiguous indexed workspace file paths referenced as basenames or suffixes in
/// `raw_query` (e.g. `serve.rs`, `revoked.rs`, `rpc_admin/mod.rs`) strictly against egress-allowed
/// `scip_symbols` rows in `namespace` (`strictly_local` vs `cloud_llm` `sensitivity != 'local_only'`).
/// Ambiguous basenames matching `> 3` indexed files (e.g. bare `mod.rs`) are skipped automatically.
pub fn resolve_unambiguous_scip_paths_for_query(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    max_paths: usize,
) -> rusqlite::Result<Vec<String>> {
    if max_paths == 0 || raw_query.trim().is_empty() {
        return Ok(Vec::new());
    }
    let spec = crate::scip_prune::analyze_code_search_query(raw_query, &[]);
    if spec.path_cores.is_empty() {
        return Ok(Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let stats = compute_workspace_path_stats(conn, namespace, effective_egress)?;
    Ok(resolve_unambiguous_scip_paths_from_stats(&stats, &spec, max_paths))
}

/// Pool-cached variant of [`resolve_unambiguous_scip_paths_for_query`], sharing the pool's
/// `Arc<WorkspacePathStats>` cache with SCIP symbol search so consecutive lookups perform zero
/// duplicate `scip_symbols` path scans.
pub fn resolve_unambiguous_scip_paths_for_pool(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    max_paths: usize,
) -> rusqlite::Result<Vec<String>> {
    if max_paths == 0 || raw_query.trim().is_empty() {
        return Ok(Vec::new());
    }
    let spec = crate::scip_prune::analyze_code_search_query(raw_query, &[]);
    if spec.path_cores.is_empty() {
        return Ok(Vec::new());
    }
    let stats = compute_workspace_path_stats_for_pool(conn, namespace, egress_mode)?;
    Ok(resolve_unambiguous_scip_paths_from_stats(&stats, &spec, max_paths))
}
