//! Exact SCIP symbol (`symbol` URI or `display_name`) lookup supplemented by token search,
//! used by `cortex_socratic_explain` and direct symbol queries.

#![forbid(unsafe_code)]

use super::code_search::{
    CodeContextSymbolHit, is_synthetic_rust_crate_placeholder, search_code_symbols,
};
use super::code_search_paths::{RawSymbolRow, read_symbol_row};
use super::code_search_rank::{SELECT_OUTGOING_RELS_SQL, collect_outgoing_rels};
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::HashSet;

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

pub(crate) const SELECT_EXACT_BY_SYMBOL_SQL: &str =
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
     LIMIT ?4";

pub(crate) const SELECT_EXACT_BY_FTS_DISPLAY_NAME_SQL: &str = concat!(
    "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
     FROM scip_symbols_fts f
     CROSS JOIN scip_symbols s ON s.rowid = f.rowid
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
);

const SELECT_EXACT_BY_DISPLAY_NAME_SQL: &str = concat!(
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
);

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

        // Indexed exact `symbol = ?3` lookup (`idx_scip_sym_ns_symbol`).
        let mut by_sym_stmt = conn.prepare_cached(SELECT_EXACT_BY_SYMBOL_SQL)?;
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

        // Exact `display_name = ?3` lookup (skipped when symbol URI already matched or when
        // `exact_sym` is a full SCIP scheme URI; orders non-test paths ahead of test paths
        // before `LIMIT` and scopes FTS5 strictly to `display_name` with FTS-first `CROSS JOIN`).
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
            if let Some(fts_query) = fts_query_opt {
                let mut by_fts_dn_stmt =
                    conn.prepare_cached(SELECT_EXACT_BY_FTS_DISPLAY_NAME_SQL)?;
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
                let mut by_dn_stmt = conn.prepare_cached(SELECT_EXACT_BY_DISPLAY_NAME_SQL)?;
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
            let mut rel_stmt = conn.prepare_cached(SELECT_OUTGOING_RELS_SQL)?;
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

/// Pooled, deadline-bounded variant of [`lookup_scip_symbol_exact_or_query`] that uses the
/// pool's shared `PathStatsLruCache` on the token-search fallback and degrades fail-soft on
/// SQLite deadline interrupts or transient lock contention while preserving any partial hits.
pub(crate) fn lookup_scip_symbol_exact_or_query_pooled_budgeted(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
    scip_symbol_opt: Option<&str>,
    concept: &str,
    limit: usize,
    deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<(Vec<CodeContextSymbolHit>, Option<&'static str>)> {
    use super::code_search_store::{
        CodeDbTimeoutCause, SqliteDeadlineGuard, is_sqlite_busy_or_locked, is_sqlite_interrupted,
    };
    if limit == 0 {
        return Ok((Vec::new(), None));
    }
    if deadline_opt.is_some_and(|dl| std::time::Instant::now() >= dl) {
        return Ok((Vec::new(), Some("socratic_scip_timeout")));
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    if let Some(exact_sym) = scip_symbol_opt.map(str::trim).filter(|s| !s.is_empty()) {
        // Scope the exact-lookup deadline guard strictly around exact SQL statements and drop
        // it BEFORE delegating to the pooled token-search fallback so nested guards never
        // overwrite `busy_timeout` or clear the outer `progress_handler`.
        let exact_res: rusqlite::Result<()> = {
            let _guard = SqliteDeadlineGuard::install(conn, deadline_opt);
            let overfetch = (limit.saturating_mul(4)).clamp(16, 64) as i64;
            let mut prod_rows: Vec<RawSymbolRow> = Vec::new();
            let mut test_rows: Vec<(RawSymbolRow, bool)> = Vec::new();
            let mut candidate_seen: HashSet<(String, String)> = HashSet::new();

            fn push_exact(
                row: RawSymbolRow,
                matched_by_uri: bool,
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
                    test_rows.push((row, matched_by_uri));
                } else {
                    prod_rows.push(row);
                }
            }

            (|| -> rusqlite::Result<()> {
                let mut by_sym_stmt = conn.prepare_cached(SELECT_EXACT_BY_SYMBOL_SQL)?;
                for row in by_sym_stmt.query_map(
                    params![namespace, effective_egress, exact_sym, overfetch],
                    read_symbol_row,
                )? {
                    push_exact(row?, true, &mut prod_rows, &mut test_rows, &mut candidate_seen);
                }

                let is_scip_uri_scheme =
                    exact_sym.starts_with("rust-analyzer ") || exact_sym.starts_with("scip-");
                if prod_rows.is_empty() && test_rows.is_empty() && !is_scip_uri_scheme {
                    // Propagate busy/interrupt rather than falling back to unindexed LIKE/scan.
                    let has_fts: bool = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scip_symbols_fts')",
                        [],
                        |r| r.get(0),
                    )?;
                    let fts_query_opt = if has_fts {
                        super::code_search_rank::build_combined_fts5_query(
                            &[exact_sym.to_string()],
                            |_| false,
                        )
                        .map(|q| format!("display_name : ({q})"))
                    } else {
                        None
                    };
                    if let Some(fts_query) = fts_query_opt {
                        let mut by_fts_dn_stmt =
                            conn.prepare_cached(SELECT_EXACT_BY_FTS_DISPLAY_NAME_SQL)?;
                        for row in by_fts_dn_stmt.query_map(
                            params![&fts_query, namespace, effective_egress, exact_sym, overfetch],
                            read_symbol_row,
                        )? {
                            push_exact(
                                row?,
                                false,
                                &mut prod_rows,
                                &mut test_rows,
                                &mut candidate_seen,
                            );
                        }
                    } else {
                        let mut by_dn_stmt =
                            conn.prepare_cached(SELECT_EXACT_BY_DISPLAY_NAME_SQL)?;
                        for row in by_dn_stmt.query_map(
                            params![namespace, effective_egress, exact_sym, overfetch],
                            read_symbol_row,
                        )? {
                            push_exact(
                                row?,
                                false,
                                &mut prod_rows,
                                &mut test_rows,
                                &mut candidate_seen,
                            );
                        }
                    }
                }

                let explicit_test_intent =
                    crate::scip_prune::analyze_code_search_query(concept, &[]).allow_test_symbols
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
                    let mut rel_stmt = conn.prepare_cached(SELECT_OUTGOING_RELS_SQL)?;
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
                Ok(())
            })()
        };

        if let Err(err) = exact_res {
            if is_sqlite_interrupted(&err) {
                return Ok((hits, Some("socratic_scip_timeout")));
            }
            if is_sqlite_busy_or_locked(&err) {
                return Ok((hits, Some("socratic_scip_busy")));
            }
            return Err(err);
        }
    }

    let mut degraded_cause: Option<&'static str> = None;
    if hits.len() < limit {
        let (extra, timeout_cause, _, _) =
            super::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed(
                conn,
                namespace,
                effective_egress,
                concept,
                &[],
                limit - hits.len(),
                deadline_opt,
            )?;
        for item in extra {
            if seen.insert((item.file_path.clone(), item.symbol.clone())) {
                hits.push(item);
                if hits.len() >= limit {
                    break;
                }
            }
        }
        if let Some(cause) = timeout_cause {
            degraded_cause = Some(match cause {
                CodeDbTimeoutCause::AcquireBusy
                | CodeDbTimeoutCause::AugmentBusy
                | CodeDbTimeoutCause::PreStampBusy
                | CodeDbTimeoutCause::PostEmbedBusy => "socratic_scip_busy",
                CodeDbTimeoutCause::AugmentTimeout
                | CodeDbTimeoutCause::PreStampTimeout
                | CodeDbTimeoutCause::PostEmbedTimeout => "socratic_scip_timeout",
            });
        }
    }

    Ok((hits, degraded_cause))
}
