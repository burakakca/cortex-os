//! `active_paths` normalization, workspace path DF stats, polyglot direct file-scoped SCIP
//! definition lookup (`DF-Q5b`, `DF-317-04`), and exact-symbol lookup (`cortex_socratic_explain`).

#![forbid(unsafe_code)]

use super::code_search::{
    CodeContextSymbolHit, is_synthetic_rust_crate_placeholder, search_code_symbols,
};
use super::code_search_rank::{
    CandidateCollector, SELECT_OUTGOING_RELS_SQL, TargetGroup, collect_outgoing_rels,
};
pub(crate) use super::code_search_stats::{
    WorkspacePathStats, compute_workspace_path_index_for_pool, compute_workspace_path_index_only,
    compute_workspace_path_stats, compute_workspace_path_stats_for_pool,
};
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
/// if provided, supplemented up to `limit` by token search on `concept`.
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
        let overfetch = (limit.saturating_mul(4)).clamp(16, 64) as i64;
        let mut prod_rows: Vec<RawSymbolRow> = Vec::new();
        let mut test_rows: Vec<(RawSymbolRow, bool)> = Vec::new();
        let mut candidate_seen: HashSet<(String, String)> = HashSet::new();

        fn push_exact_candidate(
            row: RawSymbolRow,
            matched_by_symbol_uri: bool,
            prod_rows: &mut Vec<RawSymbolRow>,
            test_rows: &mut Vec<(RawSymbolRow, bool)>,
            candidate_seen: &mut HashSet<(String, String)>,
        ) {
            let (ref file_path, ref symbol, ref kind, ref display_name, _) = row;
            if is_synthetic_rust_crate_placeholder(symbol, display_name)
                || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                    symbol,
                    display_name,
                    kind,
                )
                || !candidate_seen.insert((file_path.clone(), symbol.clone()))
            {
                return;
            }
            if crate::scip_prune::is_test_scip_symbol(file_path, symbol) {
                test_rows.push((row, matched_by_symbol_uri));
            } else {
                prod_rows.push(row);
            }
        }

        // 1. Indexed exact `symbol = ?3` lookup (`idx_scip_sym_ns_symbol`).
        let mut by_sym_stmt = conn.prepare(
            "SELECT file_path, symbol, kind, display_name, doc_summary
             FROM scip_symbols
             WHERE namespace = ?1
               AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
               AND kind NOT IN ('Reference', 'Local', 'Parameter')
               AND symbol NOT LIKE 'local %'
               AND symbol NOT LIKE '%/impl#[%]'
               AND symbol NOT LIKE '% impl#[%]'
               AND symbol NOT LIKE 'impl#[%]'
               AND NOT (lower(display_name) = 'crate'
                 AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
               AND symbol = ?3
             ORDER BY rowid ASC
             LIMIT ?4",
        )?;
        for row in by_sym_stmt.query_map(
            params![namespace, effective_egress, exact_sym, overfetch],
            read_symbol_row,
        )? {
            push_exact_candidate(
                row?,
                true,
                &mut prod_rows,
                &mut test_rows,
                &mut candidate_seen,
            );
        }

        // 2. Exact `display_name = ?3` lookup (skipped when Step 1 already matched a symbol URI
        //    or when `exact_sym` is a full SCIP scheme URI; orders non-test paths ahead of test
        //    paths before `LIMIT` and scopes FTS5 strictly to `display_name`).
        let is_scip_uri_scheme =
            exact_sym.starts_with("rust-analyzer ") || exact_sym.starts_with("scip-");
        if prod_rows.is_empty() && test_rows.is_empty() && !is_scip_uri_scheme {
            let has_fts: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scip_symbols_fts')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            let fts_query_opt = if has_fts {
                super::code_search_rank::build_combined_fts5_query(
                    &[exact_sym.to_string()],
                    |_| false,
                )
                .map(|q| format!("display_name : ({q})"))
            } else {
                None
            };
            macro_rules! test_order_sql {
                ($fp:literal, $sym:literal) => {
                    concat!(
                        "CASE WHEN (lower(", $fp, ") LIKE 'tests/%' OR lower(", $fp, ") LIKE '%/tests/%'",
                        " OR lower(", $fp, ") LIKE '__tests__/%' OR lower(", $fp, ") LIKE '%/__tests__/%'",
                        " OR lower(", $fp, ") LIKE 'tests.%' OR lower(", $fp, ") LIKE '%/tests.%'",
                        " OR lower(", $fp, ") LIKE 'test.%' OR lower(", $fp, ") LIKE '%/test.%'",
                        " OR lower(", $fp, ") LIKE '%\\_test.%' ESCAPE '\\' OR lower(", $fp, ") LIKE '%\\_tests.%' ESCAPE '\\'",
                        " OR lower(", $fp, ") LIKE '%.test.%' OR lower(", $fp, ") LIKE '%.spec.%'",
                        " OR lower(", $sym, ") LIKE '%/tests/%' OR lower(", $sym, ") LIKE '% tests/%' OR lower(", $sym, ") LIKE '%::tests::%'",
                        ") THEN 1 ELSE 0 END ASC"
                    )
                };
            }
            if let Some(fts_query) = fts_query_opt {
                let mut by_fts_dn_stmt = conn.prepare(concat!(
                    "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
                     FROM scip_symbols_fts f
                     JOIN scip_symbols s ON s.rowid = f.rowid
                     WHERE f.scip_symbols_fts MATCH ?1
                       AND s.namespace = ?2
                       AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
                       AND s.kind NOT IN ('Reference', 'Local', 'Parameter')
                       AND s.symbol NOT LIKE 'local %'
                       AND s.symbol NOT LIKE '%/impl#[%]'
                       AND s.symbol NOT LIKE '% impl#[%]'
                       AND s.symbol NOT LIKE 'impl#[%]'
                       AND NOT (lower(s.display_name) = 'crate'
                         AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
                       AND s.display_name = ?4
                     ORDER BY ",
                    test_order_sql!("s.file_path", "s.symbol"),
                    ", s.rowid ASC LIMIT ?5",
                ))?;
                for row in by_fts_dn_stmt.query_map(
                    params![&fts_query, namespace, effective_egress, exact_sym, overfetch],
                    read_symbol_row,
                )? {
                    push_exact_candidate(
                        row?,
                        false,
                        &mut prod_rows,
                        &mut test_rows,
                        &mut candidate_seen,
                    );
                }
            } else {
                let mut by_dn_stmt = conn.prepare(concat!(
                    "SELECT file_path, symbol, kind, display_name, doc_summary
                     FROM scip_symbols
                     WHERE namespace = ?1
                       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
                       AND kind NOT IN ('Reference', 'Local', 'Parameter')
                       AND symbol NOT LIKE 'local %'
                       AND symbol NOT LIKE '%/impl#[%]'
                       AND symbol NOT LIKE '% impl#[%]'
                       AND symbol NOT LIKE 'impl#[%]'
                       AND NOT (lower(display_name) = 'crate'
                         AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
                       AND display_name = ?3
                     ORDER BY ",
                    test_order_sql!("file_path", "symbol"),
                    ", rowid ASC LIMIT ?4",
                ))?;
                for row in by_dn_stmt.query_map(
                    params![namespace, effective_egress, exact_sym, overfetch],
                    read_symbol_row,
                )? {
                    push_exact_candidate(
                        row?,
                        false,
                        &mut prod_rows,
                        &mut test_rows,
                        &mut candidate_seen,
                    );
                }
            }
        }

        let explicit_test_intent = crate::scip_prune::analyze_code_search_query(concept, &[])
            .allow_test_symbols
            || crate::scip_prune::is_test_scip_symbol(exact_sym, exact_sym);

        let mut selected: Vec<RawSymbolRow> = Vec::with_capacity(limit);
        for row in prod_rows.into_iter().take(limit) {
            selected.push(row);
        }
        if selected.len() < limit {
            let allow_bare_test_fallback = selected.is_empty();
            for (row, matched_by_uri) in test_rows {
                if selected.len() >= limit {
                    break;
                }
                if explicit_test_intent || matched_by_uri || allow_bare_test_fallback {
                    selected.push(row);
                }
            }
        }

        if !selected.is_empty() {
            let mut rel_stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL)?;
            for (file_path, symbol, kind, display_name, doc_summary) in selected {
                if !seen.insert((file_path.clone(), symbol.clone())) {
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
        let conn = match pool.acquire() {
            Ok(c) => c,
            Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                return Ok((None, Some(CodeDbTimeoutCause::AcquireBusy)));
            }
            Err(err) => return Err(err),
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
);

/// Execute post-embed SCIP symbol search, acquiring a pooled connection only for the SQLite
/// query and returning the live post-embed cache stamp so `QueryLruCache` stays exact even if
/// concurrent SCIP writes occurred while query embedding ran.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_post_embed_scip_lookup(
    preacquired: Option<&crate::db::PooledConnection>,
    code_pool_opt: Option<&crate::db::SqlitePool>,
    namespace: &str,
    effective_egress: &str,
    query: &str,
    active_paths: &[String],
    limit: usize,
    deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<PostEmbedScipLookupResult> {
    use super::code_search_store::{
        CodeDbTimeoutCause, is_sqlite_busy_or_locked, is_sqlite_interrupted,
        is_sqlite_interrupted_or_busy,
    };
    if preacquired.is_none() && code_pool_opt.is_none() {
        return Ok((Vec::new(), None, true, None));
    }
    if deadline_opt.is_some_and(|dl| std::time::Instant::now() >= dl) {
        return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedTimeout), false, None));
    }
    if let Some(conn) = preacquired {
        let (hits, cause, complete) =
            super::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed(
                conn, namespace, effective_egress, query, active_paths, limit, deadline_opt,
            )?;
        Ok((hits, cause, complete, None))
    } else if let Some(pool) = code_pool_opt {
        let conn = match pool.acquire() {
            Ok(c) => c,
            Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                return Ok((Vec::new(), Some(CodeDbTimeoutCause::AcquireBusy), false, None));
            }
            Err(err) => return Err(err),
        };
        let post_stamp = {
            let _guard = crate::SqliteDeadlineGuard::install(&conn, deadline_opt);
            match super::code_search_store::query_code_db_cache_stamp_for_pool(&conn, namespace) {
                Ok(stamp) => stamp,
                Err(err) if is_sqlite_interrupted(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedTimeout), false, None));
                }
                Err(err) if is_sqlite_busy_or_locked(&err) => {
                    return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedBusy), false, None));
                }
                Err(err) => return Err(err),
            }
        };
        let (hits, cause, complete) =
            super::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed(
                &conn, namespace, effective_egress, query, active_paths, limit, deadline_opt,
            )?;
        Ok((hits, cause, complete, Some(post_stamp)))
    } else {
        Ok((Vec::new(), None, true, None))
    }
}
