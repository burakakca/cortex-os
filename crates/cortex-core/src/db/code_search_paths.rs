//! `active_paths` normalization, workspace path DF stats, polyglot direct file-scoped SCIP
//! definition lookup (`DF-Q5b`, `DF-317-04`), and exact-symbol lookup (`cortex_socratic_explain`).

#![forbid(unsafe_code)]

use super::code_search::is_synthetic_rust_crate_placeholder;
use super::code_search_rank::{CandidateCollector, TargetGroup};
pub use super::code_search_exact::lookup_scip_symbol_exact_or_query;
pub(crate) use super::code_search_stats::{
    WorkspacePathStats, compute_workspace_path_index_for_pool, compute_workspace_path_index_only,
    compute_workspace_path_stats,
};
#[cfg(test)]
pub(crate) use super::code_search_stats::compute_workspace_path_stats_for_pool;
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::{HashSet, VecDeque};

pub(super) type RawSymbolRow = (String, String, String, String, Option<String>);

const SELECT_EXPLICIT_FILE_SYMBOLS_SQL: &str =
    "SELECT file_path, symbol, kind, display_name, doc_summary
     FROM scip_symbols
     WHERE namespace = ?1
       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
       AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND symbol NOT LIKE 'local %'
       AND symbol NOT LIKE '%/impl#[%]'
       AND symbol NOT LIKE '% impl#[%]'
       AND symbol NOT LIKE 'impl#[%]'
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
         WHEN 'Protocol' THEN 2
         WHEN 'TypeClass' THEN 2
         WHEN 'Enum' THEN 3
         WHEN 'Union' THEN 3
         WHEN 'Method' THEN 4
         WHEN 'Constructor' THEN 4
         WHEN 'Type' THEN 5
         WHEN 'TypeAlias' THEN 5
         WHEN 'AssociatedType' THEN 5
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
    let norm_hit = crate::util::lower_token(&normalize_rel_path(hit_path));
    let hit_dir = norm_hit.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let mut best = 2u8;
    for active_path in active_paths {
        let norm_active = crate::util::lower_token(&normalize_rel_path(active_path));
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
    let mut stmt = conn.prepare_cached(SELECT_EXPLICIT_FILE_SYMBOLS_SQL)?;
    let sql_limit = if allow_test_symbols {
        max_total.clamp(2, 8) as i64
    } else {
        max_total.saturating_mul(4).clamp(8, 24) as i64
    };
    let mut buckets: Vec<(TargetGroup, VecDeque<RawSymbolRow>)> =
        Vec::with_capacity(indexed_active.len().min(6));
    let mut queried_raw_paths: HashSet<&str> = HashSet::new();
    for &(path_idx, active_path) in indexed_active.iter().take(6) {
        let active_lower = crate::util::lower_token(&normalize_rel_path(active_path));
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
    let mut stmt = conn.prepare_cached(SELECT_EXPLICIT_FILE_SYMBOLS_SQL)?;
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
/// Bare single-segment basenames require strictly `1` indexed file; slash-qualified suffixes allow
/// `1..=3` indexed files.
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
    let stats = compute_workspace_path_index_only(conn, namespace, effective_egress)?;
    Ok(resolve_unambiguous_scip_paths_from_stats(&stats, &spec, max_paths))
}

/// Pool-cached variant of [`resolve_unambiguous_scip_paths_for_query`], sharing the pool's
/// `Arc<WorkspacePathStats>` cache with SCIP symbol search so consecutive lookups perform zero
/// duplicate `scip_symbols` path scans and cold misses skip the symbol-DF scan.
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
    let stats = compute_workspace_path_index_for_pool(conn, namespace, egress_mode)?;
    Ok(resolve_unambiguous_scip_paths_from_stats(&stats, &spec, max_paths))
}

/// Read the `O(1)` `cortex_code.sqlite` cache stamp with an optional deadline without holding
/// a pooled connection past this call. Fails soft with a classified cause if the budget is
/// already expired or SQLite returns `SQLITE_INTERRUPT` / `SQLITE_BUSY` / `SQLITE_LOCKED`.
pub(crate) fn query_code_db_cache_stamp_opt(
    preacquired: Option<&crate::db::PooledConnection>,
    code_pool_opt: Option<&crate::db::SqlitePool>,
    namespace: &str,
    code_db_budget: Option<std::time::Duration>,
) -> rusqlite::Result<(
    Option<super::code_search_store::CodeDbCacheStamp>,
    Option<super::code_search_store::CodeDbTimeoutCause>,
)> {
    use super::code_search_store::{
        CodeDbTimeoutCause, is_sqlite_busy_or_locked, is_sqlite_interrupted,
        is_sqlite_interrupted_or_busy,
    };
    if preacquired.is_none() && code_pool_opt.is_none() {
        return Ok((None, None));
    }
    if code_db_budget.is_some_and(|b| b.is_zero()) {
        return Ok((None, Some(CodeDbTimeoutCause::PreStampTimeout)));
    }
    let deadline_opt = code_db_budget.and_then(|b| std::time::Instant::now().checked_add(b));
    let res = if let Some(conn) = preacquired {
        let _guard = crate::SqliteDeadlineGuard::install(conn, deadline_opt);
        super::code_search_store::query_code_db_cache_stamp_for_pool(conn, namespace)
    } else if let Some(pool) = code_pool_opt {
        let conn = match deadline_opt {
            Some(dl) => match pool.acquire_timeout(dl.saturating_duration_since(std::time::Instant::now())) {
                Ok(Some(c)) => c,
                Ok(None) => return Ok((None, Some(CodeDbTimeoutCause::AcquireBusy))),
                Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                    return Ok((None, Some(CodeDbTimeoutCause::AcquireBusy)));
                }
                Err(err) => return Err(err),
            },
            None => match pool.acquire() {
                Ok(c) => c,
                Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                    return Ok((None, Some(CodeDbTimeoutCause::AcquireBusy)));
                }
                Err(err) => return Err(err),
            },
        };
        let _guard = crate::SqliteDeadlineGuard::install(&conn, deadline_opt);
        super::code_search_store::query_code_db_cache_stamp_for_pool(&conn, namespace)
    } else {
        return Ok((None, None));
    };
    match res {
        Ok(stamp) => Ok((Some(stamp), None)),
        Err(err) if is_sqlite_interrupted(&err) => {
            Ok((None, Some(CodeDbTimeoutCause::PreStampTimeout)))
        }
        Err(err) if is_sqlite_busy_or_locked(&err) => {
            Ok((None, Some(CodeDbTimeoutCause::PreStampBusy)))
        }
        Err(err) => Err(err),
    }
}

pub(crate) type PostEmbedScipLookupResult = (
    Vec<super::code_search::CodeContextSymbolHit>,
    Option<super::code_search_store::CodeDbTimeoutCause>,
    bool,
    Option<super::code_search_store::CodeDbCacheStamp>,
    Option<super::code_search_store::PathStatsCacheState>,
);

/// Execute post-embed SCIP symbol search, acquiring a pooled connection only for the SQLite
/// query and returning the live post-embed cache stamp so `QueryLruCache` stays exact even if
/// concurrent SCIP writes occurred while query embedding ran.
pub(crate) fn run_post_embed_scip_lookup(
    preacquired: Option<&crate::db::PooledConnection>,
    code_pool_opt: Option<&crate::db::SqlitePool>,
    opts: super::code_search::CodeSearchQueryOpts<'_>,
    deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<PostEmbedScipLookupResult> {
    use super::code_search_store::{
        CodeDbTimeoutCause, is_sqlite_busy_or_locked, is_sqlite_interrupted,
        is_sqlite_interrupted_or_busy,
    };
    if preacquired.is_none() && code_pool_opt.is_none() {
        return Ok((Vec::new(), None, true, None, None));
    }
    if deadline_opt.is_some_and(|dl| std::time::Instant::now() >= dl) {
        return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedTimeout), false, None, None));
    }
    if let Some(conn) = preacquired {
        let (hits, cause, complete, cache_state) =
            super::code_search::search_code_symbols_for_paths_pooled_budgeted_with_opts(
                conn, opts, deadline_opt,
            )?;
        Ok((hits, cause, complete, None, cache_state))
    } else if let Some(pool) = code_pool_opt {
        let conn = match deadline_opt {
            Some(dl) => match pool.acquire_timeout(dl.saturating_duration_since(std::time::Instant::now())) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::AcquireBusy), false, None, None));
                }
                Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::AcquireBusy), false, None, None));
                }
                Err(err) => return Err(err),
            },
            None => match pool.acquire() {
                Ok(c) => c,
                Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::AcquireBusy), false, None, None));
                }
                Err(err) => return Err(err),
            },
        };
        let post_stamp = {
            let _guard = crate::SqliteDeadlineGuard::install(&conn, deadline_opt);
            match super::code_search_store::query_code_db_cache_stamp_for_pool(&conn, opts.namespace) {
                Ok(stamp) => stamp,
                Err(err) if is_sqlite_interrupted(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedTimeout), false, None, None));
                }
                Err(err) if is_sqlite_busy_or_locked(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedBusy), false, None, None));
                }
                Err(err) => return Err(err),
            }
        };
        let (hits, cause, complete, cache_state) =
            super::code_search::search_code_symbols_for_paths_pooled_budgeted_with_opts(
                &conn, opts, deadline_opt,
            )?;
        Ok((hits, cause, complete, Some(post_stamp), cache_state))
    } else {
        Ok((Vec::new(), None, true, None, None))
    }
}

pub(super) fn effective_sql_fetch_cap(
    ctx: &super::code_search::CodeSearchCtx<'_>,
    max_add: usize,
    seen_len: usize,
) -> i64 {
    let min_cap = max_add.saturating_add(seen_len);
    if ctx.spec.needs_candidate_overfetch() {
        ctx.sql_candidate_cap.max(min_cap) as i64
    } else {
        min_cap.max(16) as i64
    }
}

pub(super) fn run_secondary_prose_fts(
    stmt: &mut rusqlite::Statement<'_>,
    fts_expr: &str,
    secondary_tokens: &[String],
    ctx: &super::code_search::CodeSearchCtx<'_>,
    max_add: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<usize> {
    if max_add == 0 || secondary_tokens.len() < 2 {
        return Ok(0);
    }
    let fetch_cap = effective_sql_fetch_cap(ctx, max_add, collector.seen_len());
    let rows = stmt
        .query_map(
            params![fts_expr, ctx.namespace, ctx.effective_egress, fetch_cap],
            read_symbol_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    const PER_FILE_SECONDARY_SOFT_CAP: usize = 4;
    let mut added = 0usize;
    let mut per_file_added: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut overflow: Vec<RawSymbolRow> = Vec::new();
    for (file_path, symbol, kind, display_name, doc_summary) in rows {
        if added >= max_add {
            break;
        }
        if !super::code_search::is_valid_scip_candidate_row(&symbol, &kind, &display_name, false) {
            continue;
        }
        if !ctx.spec.passes_secondary_prose_coherence_with_symbol_df(
            &file_path,
            &symbol,
            &display_name,
            secondary_tokens,
            &ctx.path_stats.ubiquitous_path_tokens,
            &ctx.path_stats.ubiquitous_symbol_tokens,
        ) {
            continue;
        }
        let norm_fp = crate::util::lower_token(&normalize_rel_path(&file_path));
        if per_file_added.get(&norm_fp).copied().unwrap_or(0) >= PER_FILE_SECONDARY_SOFT_CAP {
            overflow.push((file_path, symbol, kind, display_name, doc_summary));
            continue;
        }
        if collector.push_unique(
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            TargetGroup::SecondaryProse,
        ) {
            *per_file_added.entry(norm_fp).or_insert(0) += 1;
            added += 1;
        }
    }
    for (file_path, symbol, kind, display_name, doc_summary) in overflow {
        if added >= max_add {
            break;
        }
        if collector.push_unique(
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            TargetGroup::SecondaryProse,
        ) {
            added += 1;
        }
    }
    Ok(added)
}

pub(super) fn run_reference_exact_lookup(
    conn: &Connection,
    lookup_tokens: &[String],
    ctx: &super::code_search::CodeSearchCtx<'_>,
    filter_mode: super::code_search::CandidateFilterMode,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    if lookup_tokens.is_empty() || collector.len() >= collect_cap {
        return Ok(());
    }
    let mut ref_lookup_stmt = conn.prepare_cached(
        "SELECT file_path, symbol, kind, display_name, doc_summary
         FROM scip_symbols
         WHERE namespace = ?1
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
           AND kind = 'Reference'
           AND lower(display_name) = ?3
           AND symbol NOT LIKE 'local %'
           AND symbol NOT LIKE '%/impl#[%]'
           AND symbol NOT LIKE '% impl#[%]'
           AND symbol NOT LIKE 'impl#[%]'
           AND NOT (lower(display_name) = 'crate'
             AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
         ORDER BY rowid ASC
         LIMIT ?4",
    )?;
    let cap_left = collect_cap.saturating_sub(collector.len()) as i64;
    for tok in lookup_tokens.iter().take(6) {
        if collector.len() >= collect_cap {
            break;
        }
        let tok_lower = crate::util::lower_token(tok);
        let rows: Vec<RawSymbolRow> = ref_lookup_stmt
            .query_map(
                params![ctx.namespace, ctx.effective_egress, &tok_lower, cap_left],
                read_symbol_row,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        super::code_search::append_candidate_rows(
            rows,
            ctx,
            super::code_search::CandidateAppendOpts {
                group: TargetGroup::General,
                max_add: collect_cap.saturating_sub(collector.len()),
                filter_mode,
                enforce_active_prose_guard: false,
            },
            collector,
        );
    }
    Ok(())
}

pub(super) fn run_like_fallback_if_eligible(
    conn: &Connection,
    fts_tokens: &[String],
    ctx: &super::code_search::CodeSearchCtx<'_>,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    let has_fts = ctx.path_stats.has_fts;
    if collector.len() >= collect_cap
        || ctx.spec.tokens.is_empty()
        || (!ctx.spec.allow_prefix && has_fts)
    {
        return Ok(());
    }
    let like_tokens: Vec<String> = if has_fts {
        fts_tokens
            .iter()
            .filter(|tok| tok.chars().count() >= 4 && ctx.spec.token_allows_prefix(tok))
            .cloned()
            .collect()
    } else {
        fts_tokens.to_vec()
    };
    let exceeds_small_cap = if like_tokens.is_empty() {
        true
    } else if has_fts {
        ctx.path_stats.exceeds_small_cap
    } else {
        false
    };
    if exceeds_small_cap {
        return Ok(());
    }
    let mut sym_primary_stmt = conn.prepare_cached(super::code_search_rank::SYM_PRIMARY_LIKE_SQL)?;
    run_like_candidates(
        &mut sym_primary_stmt,
        &like_tokens,
        ctx,
        collect_cap.saturating_sub(collector.len()),
        collector,
    )?;
    if collector.len() == 0 {
        let mut sym_defs_stmt = conn.prepare_cached(super::code_search_rank::SYM_DEFS_LIKE_SQL)?;
        run_like_candidates(
            &mut sym_defs_stmt,
            &like_tokens,
            ctx,
            collect_cap.saturating_sub(collector.len()),
            collector,
        )?;
    }
    Ok(())
}

fn run_like_candidates(
    stmt: &mut rusqlite::Statement<'_>,
    tokens: &[String],
    ctx: &super::code_search::CodeSearchCtx<'_>,
    max_add: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<usize> {
    let mut added_total = 0usize;
    for tok in tokens {
        if added_total >= max_add {
            break;
        }
        let remaining = max_add - added_total;
        let pattern = format!("%{tok}%");
        let fetch_cap = effective_sql_fetch_cap(ctx, remaining, collector.seen_len());
        let rows = stmt
            .query_map(
                params![ctx.namespace, ctx.effective_egress, pattern, fetch_cap],
                read_symbol_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        added_total += super::code_search::append_candidate_rows(
            rows,
            ctx,
            super::code_search::CandidateAppendOpts {
                group: TargetGroup::General,
                max_add: remaining,
                filter_mode: super::code_search::CandidateFilterMode::Standard,
                enforce_active_prose_guard: true,
            },
            collector,
        );
    }
    Ok(added_total)
}
