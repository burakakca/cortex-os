//! `cortex_code.sqlite` SCIP symbol storage, `scip_symbols_fts` (`FTS5 unicode61`) index,
//! and sub-`15 ms` symbol + 1-hop relationship search (`D3`, `RISK-S06`).

#![forbid(unsafe_code)]

use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub use crate::db::code_search_store::{
    CodeDbCacheStamp, SCIP_SYMBOLS_FTS_DDL, ScipMetaRecord, bump_code_db_write_epoch,
    ensure_scip_symbols_fts, get_scip_meta_for_namespace, query_code_db_cache_stamp,
    query_code_db_cache_stamp_for_pool, upsert_scip_meta_for_namespace, upsert_scip_relationship,
    upsert_scip_relationship_for_namespace, upsert_scip_symbol, upsert_scip_symbol_for_namespace,
};

/// Threshold above which `search_code_symbols` strictly avoids `LIKE '%tok%'` fallback scans.
const SMALL_REPO_LIKE_FALLBACK_MAX_ROWS: i64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeContextSymbolHit {
    pub file_path: String,
    pub symbol: String,
    pub kind: String,
    pub display_name: String,
    pub doc_summary: Option<String>,
    pub outgoing_relations: Vec<String>,
}

pub(super) const SELECT_OUTGOING_RELS_SQL: &str =
    "SELECT r.rel_kind, r.dst_file_path, r.dst_symbol
     FROM scip_relationships r
     LEFT JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND r.src_symbol = ?3
       AND (?4 = 'strictly_local' OR dst.sensitivity IS NULL OR dst.sensitivity != 'local_only')
     ORDER BY
       CASE WHEN r.dst_file_path != '<external>' THEN 0 ELSE 1 END ASC,
       CASE r.rel_kind
         WHEN 'CALLS' THEN 0
         WHEN 'IMPLEMENTS' THEN 1
         WHEN 'EXPORTS' THEN 2
         WHEN 'TYPE_DEF' THEN 3
         WHEN 'TYPE_REF' THEN 4
         ELSE 5
       END ASC,
       r.dst_file_path ASC,
       r.dst_symbol ASC
     LIMIT 16";

fn build_combined_fts5_query(
    tokens: &[String],
    allow_prefix_for: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut token_clauses = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let parts: Vec<&str> = tok
            .split('_')
            .filter(|p| !p.is_empty() && p.chars().all(char::is_alphanumeric))
            .collect();
        if parts.is_empty() {
            continue;
        }
        let tok_prefix = allow_prefix_for(tok);
        let part_clauses: Vec<String> = parts
            .iter()
            .map(|p| {
                if tok_prefix && p.chars().count() >= 4 {
                    format!("\"{p}\"*")
                } else {
                    format!("\"{p}\"")
                }
            })
            .collect();
        if part_clauses.len() == 1 {
            token_clauses.push(part_clauses.into_iter().next().unwrap_or_default());
        } else {
            token_clauses.push(format!("({})", part_clauses.join(" AND ")));
        }
    }
    if token_clauses.is_empty() {
        None
    } else {
        Some(token_clauses.join(" OR "))
    }
}

pub(super) fn collect_outgoing_rels(
    rel_stmt: &mut rusqlite::Statement<'_>,
    namespace: &str,
    file_path: &str,
    symbol: &str,
    effective_egress: &str,
) -> rusqlite::Result<Vec<String>> {
    rel_stmt
        .query_map(params![namespace, file_path, symbol, effective_egress], |r| {
            let rk: String = r.get(0)?;
            let df: String = r.get(1)?;
            let ds: String = r.get(2)?;
            Ok(format!("{rk} -> {df}::{ds}"))
        })?
        .collect()
}

struct CodeSearchCtx<'a> {
    namespace: &'a str,
    effective_egress: &'a str,
    limit: usize,
    sql_candidate_cap: usize,
    spec: &'a crate::scip_prune::CodeSearchQuerySpec,
    ubiquitous_path_tokens: &'a HashSet<String>,
}

struct WorkspacePathStats {
    ubiquitous_path_tokens: HashSet<String>,
    indexed_paths_lower: Vec<String>,
}

/// Deterministically scan all distinct indexed file paths in `namespace` (`ORDER BY file_path ASC`,
/// `DF-314-23`) and identify path segments appearing in `>= 50%` of files (when `>= 4` distinct
/// files exist) so workspace/crate-prefix tokens (e.g., `crates`, `cortex`, `src`) never flood
/// SCIP FTS or defeat multi-word coherence (`Wave 1 / DF-B`, language-agnostic per `ADR-0008`).
fn compute_workspace_path_stats(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<WorkspacePathStats> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT file_path FROM scip_symbols WHERE namespace = ?1 ORDER BY file_path ASC",
    )?;
    let paths: Vec<String> = stmt
        .query_map(params![namespace], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let indexed_paths_lower: Vec<String> = paths
        .iter()
        .map(|p| p.trim().replace('\\', "/").to_ascii_lowercase())
        .collect();
    let total = paths.len();
    if total < 4 {
        return Ok(WorkspacePathStats {
            ubiquitous_path_tokens: HashSet::new(),
            indexed_paths_lower,
        });
    }
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for path in &paths {
        for seg in crate::scip_prune::extract_path_segments_for_df(path) {
            *counts.entry(seg).or_insert(0) += 1;
        }
    }
    let ubiquitous_path_tokens = counts
        .into_iter()
        .filter(|(_, c)| c * 2 >= total)
        .map(|(seg, _)| seg)
        .collect();
    Ok(WorkspacePathStats {
        ubiquitous_path_tokens,
        indexed_paths_lower,
    })
}

/// Returns `true` when `(symbol, display_name)` is a synthetic Rust root-`crate` placeholder
/// emitted by `rust-analyzer` or `scip-rust`, preserving real non-Rust symbols named `Crate` /
/// `crate` (e.g. TypeScript `class Crate`, Python `def crate`, Go `type Crate`).
pub(super) fn is_synthetic_rust_crate_placeholder(symbol: &str, display_name: &str) -> bool {
    display_name.eq_ignore_ascii_case("crate")
        && (symbol.starts_with("rust-analyzer ") || symbol.starts_with("scip-rust "))
}

fn append_symbol_rows(
    rows: Vec<(String, String, String, String, Option<String>)>,
    rel_stmt: &mut rusqlite::Statement<'_>,
    ctx: &CodeSearchCtx<'_>,
    seen: &mut HashSet<(String, String)>,
    hits: &mut Vec<CodeContextSymbolHit>,
) -> rusqlite::Result<()> {
    for (file_path, symbol, kind, display_name, doc_summary) in rows {
        if hits.len() >= ctx.limit {
            break;
        }
        // `DF-Q5a` / `DF-314-03b`: never emit synthetic Rust root `crate` placeholders, empty
        // display names, or synthetic `rust-analyzer` slice-impl `TypeAlias` duplicates
        // (`impl#[Type]`); allow `Reference` rows only when an explicit code identifier was queried.
        if display_name.trim().is_empty()
            || is_synthetic_rust_crate_placeholder(&symbol, &display_name)
            || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(&symbol, &display_name, &kind)
            || (kind.eq_ignore_ascii_case("Reference") && ctx.spec.primary_code_tokens.is_empty())
        {
            continue;
        }
        if !ctx.spec.candidate_passes_with_ubiquitous(
            &file_path,
            &symbol,
            &display_name,
            ctx.ubiquitous_path_tokens,
        ) {
            continue;
        }
        if !seen.insert((file_path.clone(), symbol.clone())) {
            continue;
        }
        let rels = collect_outgoing_rels(
            rel_stmt,
            ctx.namespace,
            &file_path,
            &symbol,
            ctx.effective_egress,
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
    Ok(())
}

fn run_fts_code_query(
    stmt: &mut rusqlite::Statement<'_>,
    rel_stmt: &mut rusqlite::Statement<'_>,
    fts_expr: &str,
    ctx: &CodeSearchCtx<'_>,
    seen: &mut HashSet<(String, String)>,
    hits: &mut Vec<CodeContextSymbolHit>,
) -> rusqlite::Result<()> {
    if hits.len() >= ctx.limit {
        return Ok(());
    }
    let min_cap = (ctx.limit - hits.len()) + seen.len();
    let fetch_cap = if ctx.spec.needs_candidate_overfetch() {
        ctx.sql_candidate_cap.max(min_cap) as i64
    } else {
        min_cap as i64
    };
    let rows = stmt
        .query_map(
            params![fts_expr, ctx.namespace, ctx.effective_egress, fetch_cap],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    append_symbol_rows(rows, rel_stmt, ctx, seen, hits)
}

fn run_like_code_query(
    stmt: &mut rusqlite::Statement<'_>,
    rel_stmt: &mut rusqlite::Statement<'_>,
    tokens: &[String],
    ctx: &CodeSearchCtx<'_>,
    seen: &mut HashSet<(String, String)>,
    hits: &mut Vec<CodeContextSymbolHit>,
) -> rusqlite::Result<()> {
    for tok in tokens {
        if hits.len() >= ctx.limit {
            break;
        }
        let pattern = format!("%{tok}%");
        let min_cap = (ctx.limit - hits.len()) + seen.len();
        let fetch_cap = if ctx.spec.needs_candidate_overfetch() {
            ctx.sql_candidate_cap.max(min_cap) as i64
        } else {
            min_cap as i64
        };
        let rows = stmt
            .query_map(
                params![ctx.namespace, ctx.effective_egress, pattern, fetch_cap],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        append_symbol_rows(rows, rel_stmt, ctx, seen, hits)?;
    }
    Ok(())
}

pub use super::code_search_paths::lookup_scip_symbol_exact_or_query;
use super::code_search_paths::{
    active_path_boost_rank, normalize_rel_path, query_symbols_for_active_paths,
};

/// Fast (`<= 15 ms` sub-budget) namespace-, egress-, and `active_paths`-aware SCIP symbol +
/// workspace-first 1-hop relationship lookup on `cortex_code.sqlite` (`#11`, `Track 3`, `P1.1`).
pub fn search_code_symbols_for_paths(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    active_paths: &[String],
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let norm_active: Vec<String> = active_paths
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    let spec = crate::scip_prune::analyze_code_search_query(raw_query, &norm_active);
    if spec.tokens.is_empty() && norm_active.is_empty() {
        return Ok(Vec::new());
    }

    let fetch_limit = if norm_active.is_empty() {
        limit
    } else {
        limit.saturating_mul(2).max(limit)
    };
    let path_stats = compute_workspace_path_stats(conn, namespace)?;
    let ubiquitous_path_tokens = path_stats.ubiquitous_path_tokens;
    let unindexed_slash_tokens = spec.unindexed_slash_only_tokens(&path_stats.indexed_paths_lower);
    let filter_search_tokens = |raw_toks: &[String]| -> Vec<String> {
        let indexed_toks: Vec<String> = if unindexed_slash_tokens.is_empty() {
            raw_toks.to_vec()
        } else {
            raw_toks
                .iter()
                .filter(|t| !unindexed_slash_tokens.contains(t.as_str()))
                .cloned()
                .collect()
        };
        if indexed_toks.is_empty() || ubiquitous_path_tokens.is_empty() {
            return indexed_toks;
        }
        let filtered: Vec<String> = indexed_toks
            .iter()
            .filter(|t| !ubiquitous_path_tokens.contains(t.as_str()))
            .cloned()
            .collect();
        if filtered.is_empty() {
            indexed_toks
        } else {
            filtered
        }
    };
    let primary_fts_tokens = if !spec.primary_code_tokens.is_empty() {
        filter_search_tokens(&spec.primary_code_tokens)
    } else {
        Vec::new()
    };
    let fts_tokens = filter_search_tokens(&spec.tokens);
    let sql_candidate_cap = fetch_limit.saturating_mul(6).clamp(24, 64);
    let ctx = CodeSearchCtx {
        namespace,
        effective_egress,
        limit: fetch_limit,
        sql_candidate_cap,
        spec: &spec,
        ubiquitous_path_tokens: &ubiquitous_path_tokens,
    };
    let mut seen: HashSet<(String, String)> = HashSet::with_capacity(fetch_limit);
    let mut hits: Vec<CodeContextSymbolHit> = Vec::with_capacity(fetch_limit);

    let has_fts: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'scip_symbols_fts')",
        [],
        |r| r.get(0),
    )?;

    let mut rel_stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL)?;

    // `DF-Q5b`: directly surface top-level definitions from `active_paths` first (egress-isolated).
    if !norm_active.is_empty() {
        let active_cap = (limit / 2).clamp(1, 3).min(limit);
        query_symbols_for_active_paths(
            conn,
            namespace,
            effective_egress,
            &norm_active,
            spec.allow_test_symbols,
            &mut rel_stmt,
            &mut seen,
            &mut hits,
            active_cap,
        )?;
    }

    let pre_fts_hits = hits.len();
    let mut matched_primary_code_identifier = false;

    if has_fts && !spec.tokens.is_empty() {
        let mut fts_primary_stmt = conn.prepare(
            "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
             FROM scip_symbols_fts f
             JOIN scip_symbols s ON s.rowid = f.rowid
             WHERE f.scip_symbols_fts MATCH ?1
               AND s.namespace = ?2
               AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
               AND s.kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
               AND s.symbol NOT LIKE 'local %'
               AND s.symbol NOT LIKE '%/impl#[%]'
               AND NOT (lower(s.display_name) = 'crate'
                 AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
             ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
             LIMIT ?4",
        )?;

        if !primary_fts_tokens.is_empty()
            && let Some(primary_expr) =
                build_combined_fts5_query(&primary_fts_tokens, |t| spec.token_allows_prefix(t))
        {
            run_fts_code_query(
                &mut fts_primary_stmt,
                &mut rel_stmt,
                &primary_expr,
                &ctx,
                &mut seen,
                &mut hits,
            )?;
            if hits.len() > pre_fts_hits {
                matched_primary_code_identifier = true;
            }
        }

        if hits.len() == pre_fts_hits
            && let Some(fts_expr) =
                build_combined_fts5_query(&fts_tokens, |t| spec.token_allows_prefix(t))
        {
            run_fts_code_query(
                &mut fts_primary_stmt,
                &mut rel_stmt,
                &fts_expr,
                &ctx,
                &mut seen,
                &mut hits,
            )?;

            // Secondary definition fallback keeps `Reference` excluded (`DF-Q5a`).
            if hits.len() == pre_fts_hits {
                let mut fts_defs_stmt = conn.prepare(
                    "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
                     FROM scip_symbols_fts f
                     JOIN scip_symbols s ON s.rowid = f.rowid
                     WHERE f.scip_symbols_fts MATCH ?1
                       AND s.namespace = ?2
                       AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
                       AND s.kind NOT IN ('Reference', 'Local', 'Parameter')
                       AND s.symbol NOT LIKE 'local %'
                       AND s.symbol NOT LIKE '%/impl#[%]'
                       AND NOT (lower(s.display_name) = 'crate'
                         AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
                     ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
                     LIMIT ?4",
                )?;
                run_fts_code_query(
                    &mut fts_defs_stmt,
                    &mut rel_stmt,
                    &fts_expr,
                    &ctx,
                    &mut seen,
                    &mut hits,
                )?;
            }

            // Explicit-identifier-only `Reference` fallback (never on prose, never synthetic Rust
            // `crate`; `DF-Q5a`).
            if hits.len() == pre_fts_hits && !spec.primary_code_tokens.is_empty() {
                let mut fts_refs_stmt = conn.prepare(
                    "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
                     FROM scip_symbols_fts f
                     JOIN scip_symbols s ON s.rowid = f.rowid
                     WHERE f.scip_symbols_fts MATCH ?1
                       AND s.namespace = ?2
                       AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
                       AND s.kind NOT IN ('Local', 'Parameter')
                       AND s.symbol NOT LIKE 'local %'
                       AND s.symbol NOT LIKE '%/impl#[%]'
                       AND NOT (lower(s.display_name) = 'crate'
                         AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
                     ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
                     LIMIT ?4",
                )?;
                run_fts_code_query(
                    &mut fts_refs_stmt,
                    &mut rel_stmt,
                    &fts_expr,
                    &ctx,
                    &mut seen,
                    &mut hits,
                )?;
            }
        }
    }

    if !matched_primary_code_identifier
        && hits.len() < fetch_limit
        && !spec.tokens.is_empty()
        && (spec.allow_prefix || !has_fts)
    {
        let like_tokens: Vec<String> = if has_fts {
            fts_tokens
                .iter()
                .filter(|t| t.chars().count() >= 4 && spec.token_allows_prefix(t))
                .cloned()
                .collect()
        } else {
            fts_tokens.clone()
        };
        let exceeds_small_cap: bool = if like_tokens.is_empty() {
            true
        } else if has_fts {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM scip_symbols WHERE namespace = ?1 LIMIT 1 OFFSET ?2)",
                params![namespace, SMALL_REPO_LIKE_FALLBACK_MAX_ROWS],
                |r| r.get(0),
            )?
        } else {
            false
        };

        if !exceeds_small_cap {
            let mut sym_primary_stmt = conn.prepare(
                "SELECT file_path, symbol, kind, display_name, doc_summary
                 FROM scip_symbols
                 WHERE namespace = ?1
                   AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
                   AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
                   AND symbol NOT LIKE 'local %'
                   AND symbol NOT LIKE '%/impl#[%]'
                   AND NOT (lower(display_name) = 'crate'
                     AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
                   AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
                 ORDER BY rowid ASC
                 LIMIT ?4",
            )?;
            run_like_code_query(
                &mut sym_primary_stmt,
                &mut rel_stmt,
                &like_tokens,
                &ctx,
                &mut seen,
                &mut hits,
            )?;

            if hits.len() == pre_fts_hits {
                let mut sym_defs_stmt = conn.prepare(
                    "SELECT file_path, symbol, kind, display_name, doc_summary
                     FROM scip_symbols
                     WHERE namespace = ?1
                       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
                       AND kind NOT IN ('Reference', 'Local', 'Parameter')
                       AND symbol NOT LIKE 'local %'
                       AND symbol NOT LIKE '%/impl#[%]'
                       AND NOT (lower(display_name) = 'crate'
                         AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
                       AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
                     ORDER BY rowid ASC
                     LIMIT ?4",
                )?;
                run_like_code_query(
                    &mut sym_defs_stmt,
                    &mut rel_stmt,
                    &like_tokens,
                    &ctx,
                    &mut seen,
                    &mut hits,
                )?;
            }
        }
    }

    if !norm_active.is_empty() && hits.len() > 1 {
        hits.sort_by_key(|h| active_path_boost_rank(&h.file_path, &norm_active));
    }
    hits.truncate(limit);
    Ok(hits)
}

/// Fast (`<= 15 ms` sub-budget) namespace- & egress-isolated SCIP symbol + 1-hop relationship lookup
/// on `cortex_code.sqlite` (`#11`).
pub fn search_code_symbols(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    search_code_symbols_for_paths(conn, namespace, egress_mode, raw_query, &[], limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlitePool;
    use crate::schema::{ScipRelationship, ScipSymbol, Sensitivity};

    #[test]
    fn scip_symbols_fts_syncs_upserts_updates_and_searches_cleanly() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");

        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-core",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "crates/cortex-core/src/rcu.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 3.4.1 rcu/RcuIndex#".to_string(),
                kind: "Struct".to_string(),
                display_name: "RcuIndex".to_string(),
                doc_summary: Some("Lock-free RCU index".to_string()),
            },
        )
        .expect("upsert 1");

        // Prefix FTS5 match on `rcu` AND CamelCase fallback on `Index`.
        let by_prefix =
            search_code_symbols(&conn, "ns-core", "cloud_llm", "rcu", 4).expect("search rcu");
        assert_eq!(by_prefix.len(), 1);
        assert_eq!(by_prefix[0].display_name, "RcuIndex");

        let by_inner =
            search_code_symbols(&conn, "ns-core", "cloud_llm", "Index", 4).expect("search Index");
        assert_eq!(by_inner.len(), 1);
        assert_eq!(by_inner[0].display_name, "RcuIndex");

        // Cross-namespace isolation (`#11`): `ns-other` must NOT observe `ns-core` symbols.
        let cross_ns = search_code_symbols(&conn, "ns-other", "strictly_local", "rcu", 4)
            .expect("search other ns");
        assert!(cross_ns.is_empty());

        // Update display_name and ensure FTS trigger updates cleanly without duplicate stale hits.
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-core",
            Sensitivity::LocalOnly,
            &ScipSymbol {
                file_path: "crates/cortex-core/src/rcu.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 3.4.1 rcu/RcuIndex#".to_string(),
                kind: "Struct".to_string(),
                display_name: "SnapshotRcuEngine".to_string(),
                doc_summary: Some("Updated".to_string()),
            },
        )
        .expect("upsert update");

        // Egress isolation (`#11`): `local_only` hidden from `cloud_llm`, visible in `strictly_local`.
        let hidden_cloud = search_code_symbols(&conn, "ns-core", "cloud_llm", "snapshotrcu", 4)
            .expect("cloud hidden");
        assert!(hidden_cloud.is_empty());
        let hidden_exact = lookup_scip_symbol_exact_or_query(
            &conn,
            "ns-core",
            "cloud_llm",
            Some("SnapshotRcuEngine"),
            "snapshotrcu",
            4,
        )
        .expect("exact hidden");
        assert!(hidden_exact.is_empty());

        let updated = search_code_symbols(&conn, "ns-core", "strictly_local", "snapshotrcu", 4)
            .expect("search updated");
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].display_name, "SnapshotRcuEngine");
    }

    #[test]
    fn cloud_llm_hides_local_only_relationship_targets_while_strictly_local_includes_them() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");

        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-rel",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/public_gateway.rs".to_string(),
                symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                kind: "Struct".to_string(),
                display_name: "PublicGateway".to_string(),
                doc_summary: Some("Public gateway".to_string()),
            },
        )
        .expect("upsert gateway");
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-rel",
            Sensitivity::LocalOnly,
            &ScipSymbol {
                file_path: "src/secrets/kms_master_key.rs".to_string(),
                symbol: "rust cargo app 1.0 secrets/load_master_kms_key().".to_string(),
                kind: "Function".to_string(),
                display_name: "load_master_kms_key".to_string(),
                doc_summary: None,
            },
        )
        .expect("upsert secret");
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-rel",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/logger.rs".to_string(),
                symbol: "rust cargo app 1.0 logger/audit_log().".to_string(),
                kind: "Function".to_string(),
                display_name: "audit_log".to_string(),
                doc_summary: None,
            },
        )
        .expect("upsert logger");

        upsert_scip_relationship_for_namespace(
            &conn,
            "ns-rel",
            &ScipRelationship {
                src_file_path: "src/public_gateway.rs".to_string(),
                src_symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                dst_file_path: "src/secrets/kms_master_key.rs".to_string(),
                dst_symbol: "rust cargo app 1.0 secrets/load_master_kms_key().".to_string(),
                rel_kind: "CALLS".to_string(),
            },
        )
        .expect("rel secret");
        upsert_scip_relationship_for_namespace(
            &conn,
            "ns-rel",
            &ScipRelationship {
                src_file_path: "src/public_gateway.rs".to_string(),
                src_symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                dst_file_path: "src/logger.rs".to_string(),
                dst_symbol: "rust cargo app 1.0 logger/audit_log().".to_string(),
                rel_kind: "CALLS".to_string(),
            },
        )
        .expect("rel logger");
        upsert_scip_relationship_for_namespace(
            &conn,
            "ns-rel",
            &ScipRelationship {
                src_file_path: "src/public_gateway.rs".to_string(),
                src_symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                dst_file_path: "<external>".to_string(),
                dst_symbol: "std::vec::Vec".to_string(),
                rel_kind: "REFERENCES".to_string(),
            },
        )
        .expect("rel ext");

        let cloud_hits = search_code_symbols(&conn, "ns-rel", "cloud_llm", "PublicGateway", 4)
            .expect("cloud search");
        assert_eq!(cloud_hits.len(), 1);
        assert!(
            cloud_hits[0]
                .outgoing_relations
                .iter()
                .all(|r| !r.contains("kms_master_key")),
            "local_only dst must not leak in cloud_llm: {:?}",
            cloud_hits[0].outgoing_relations
        );
        assert!(
            cloud_hits[0]
                .outgoing_relations
                .iter()
                .any(|r| r.contains("audit_log")),
            "shareable dst should still appear"
        );
        assert!(
            cloud_hits[0]
                .outgoing_relations
                .iter()
                .any(|r| r.contains("<external>")),
            "external dst should still appear"
        );

        let exact_cloud = lookup_scip_symbol_exact_or_query(
            &conn,
            "ns-rel",
            "cloud_llm",
            Some("PublicGateway"),
            "PublicGateway",
            4,
        )
        .expect("exact cloud");
        assert_eq!(exact_cloud.len(), 1);
        assert!(
            exact_cloud[0]
                .outgoing_relations
                .iter()
                .all(|r| !r.contains("kms_master_key"))
        );

        let local_hits = search_code_symbols(&conn, "ns-rel", "strictly_local", "PublicGateway", 4)
            .expect("local search");
        assert_eq!(local_hits.len(), 1);
        assert!(
            local_hits[0]
                .outgoing_relations
                .iter()
                .any(|r| r.contains("kms_master_key")),
            "strictly_local should retain local_only dst"
        );
    }

    #[test]
    fn scip_meta_isolates_commit_sha_and_indexed_at_per_namespace() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");

        upsert_scip_meta_for_namespace(
            &conn,
            "ns-repo-a",
            "scip-rust@0.4",
            "aaaa1111",
            "2026-11-20T01:00:00Z",
        )
        .expect("upsert meta A");
        upsert_scip_meta_for_namespace(
            &conn,
            "ns-repo-b",
            "scip-typescript@0.3",
            "bbbb2222",
            "2026-11-20T02:00:00Z",
        )
        .expect("upsert meta B");

        let meta_a = get_scip_meta_for_namespace(&conn, "ns-repo-a")
            .expect("query A")
            .expect("meta A exists");
        assert_eq!(meta_a.scip_version, "scip-rust@0.4");
        assert_eq!(meta_a.commit_sha, "aaaa1111");
        assert_eq!(meta_a.indexed_at, "2026-11-20T01:00:00Z");

        let meta_b = get_scip_meta_for_namespace(&conn, "ns-repo-b")
            .expect("query B")
            .expect("meta B exists");
        assert_eq!(meta_b.scip_version, "scip-typescript@0.3");
        assert_eq!(meta_b.commit_sha, "bbbb2222");
        assert_eq!(meta_b.indexed_at, "2026-11-20T02:00:00Z");

        assert!(
            get_scip_meta_for_namespace(&conn, "ns-missing")
                .expect("query missing")
                .is_none()
        );
    }

    #[test]
    fn wave1_ubiquitous_repo_prefix_and_inline_test_modules_do_not_pollute_prose_scip_search() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:cortex-self";

        // Seed 5 files all sharing ubiquitous `crates/cortex-*/src/` path segments.
        let symbols = [
            (
                "crates/cortex-core/src/tensor.rs",
                "rust-analyzer cargo cortex-core 3.12.0 tensor/attention_masked_mean_pool().",
                "Function",
                "attention_masked_mean_pool",
            ),
            (
                "crates/cortex-cli/src/neural_embed/mod.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 neural_embed/masked_mean_pool_and_l2_normalize().",
                "Function",
                "masked_mean_pool_and_l2_normalize",
            ),
            (
                "crates/cortex-cli/src/commands/adr_site_cmd/mod.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 commands/adr_site_cmd/h11_tests/h11_solo_mode_allows_verified_sqlite().",
                "Function",
                "h11_solo_mode_allows_verified_sqlite",
            ),
            (
                "crates/cortex-cli/src/harnesses/guard_core.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 harnesses/guard_core/evaluate_antigravity_security_guard().",
                "Function",
                "evaluate_antigravity_security_guard",
            ),
            (
                "crates/cortex-core/src/retrieval.rs",
                "rust-analyzer cargo cortex-core 3.12.0 retrieval/execute_hybrid_recall().",
                "Function",
                "execute_hybrid_recall",
            ),
        ];
        for (fp, sym, kind, disp) in symbols {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: kind.to_string(),
                    display_name: disp.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert sym");
        }

        // 1. Live Turn-1 regression: repo-name `cortex` + filler `mean while` must NOT surface
        //    `attention_masked_mean_pool` or inline `h11_tests/...`, while finding the real
        //    `evaluate_antigravity_security_guard` symbol mentioned late in the prompt!
        let long_prompt = "i want you do understand the cortex codebase. mean while we are experiencing cortex itself. mostly using antigravity ecosystem for security guard verification and hallucination accuracy measurement";
        let hits = search_code_symbols(&conn, ns, "cloud_llm", long_prompt, 8).expect("search");
        assert!(
            hits.iter().all(|h| h.display_name != "attention_masked_mean_pool"),
            "irrelevant tensor pooling symbol must NOT be returned: {hits:?}"
        );
        assert!(
            hits.iter().all(|h| !h.symbol.contains("h11_tests")),
            "inline Rust test module `h11_tests` must NEVER leak on non-test prose: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.display_name == "evaluate_antigravity_security_guard"),
            "relevant tail-of-prompt symbol `evaluate_antigravity_security_guard` should match: {hits:?}"
        );

        // 2. Unrelated meta-prompt abstains cleanly (0 symbols).
        let meta_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "start prioritized improvement roadmap within detailed plans should we use swarm",
            8,
        )
        .expect("meta search");
        assert!(meta_hits.is_empty(), "unrelated meta-prompt should return 0 SCIP hits, got {meta_hits:?}");
    }

    #[test]
    fn p11_df_q5_excludes_reference_crate_and_surfaces_active_paths_with_egress_guard() {
        let pool = SqlitePool::open_code_in_memory(1).expect("open code db");
        let conn = pool.acquire().expect("conn");
        ensure_scip_symbols_fts(&conn).expect("fts");
        let ns = "ws:p11-dfq5";

        // 1. Reference / `crate` noise row (must NEVER be returned even when fallback triggers)
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Public,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/lib.rs".to_string(),
                symbol: "rust-analyzer cargo serde 1.0.0 lib/".to_string(),
                kind: "Reference".to_string(),
                display_name: "crate".to_string(),
                doc_summary: None,
            },
        )
        .unwrap();
        // 2. Active-file shareable definition + local_only definition
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/xml_envelope.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 3.12.0 xml_envelope/render_cortex_context_xml_with_report().".to_string(),
                kind: "Function".to_string(),
                display_name: "render_cortex_context_xml_with_report".to_string(),
                doc_summary: Some("Renders bounded XML context".to_string()),
            },
        )
        .unwrap();
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::LocalOnly,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/xml_envelope.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 3.12.0 xml_envelope/secret_local_only_helper().".to_string(),
                kind: "Function".to_string(),
                display_name: "secret_local_only_helper".to_string(),
                doc_summary: None,
            },
        )
        .unwrap();
        // 3. Another file matching primary token `PreInvocation`
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Public,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/cli/args_hooks.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 3.12.0 cli/args_hooks/HookAgyEvent#PreInvocation.".to_string(),
                kind: "EnumMember".to_string(),
                display_name: "PreInvocation".to_string(),
                doc_summary: None,
            },
        )
        .unwrap();

        // DF-Q5a: Reference/`crate` must never return
        let ref_hits = search_code_symbols(&conn, ns, "cloud_llm", "serde crate", 8).unwrap();
        assert!(
            ref_hits.iter().all(|h| h.kind != "Reference" && h.display_name != "crate"),
            "DF-Q5a: Reference/crate rows must never return: {ref_hits:?}"
        );

        // DF-Q5b: active_paths surfaces xml_envelope.rs definitions even when PreInvocation matches elsewhere,
        // while strictly blocking `local_only` under `cloud_llm`!
        let active_hits = search_code_symbols_for_paths(
            &conn,
            ns,
            "cloud_llm",
            "How does PreInvocation format decisions?",
            &["crates/cortex-cli/src/xml_envelope.rs".to_string()],
            8,
        )
        .unwrap();
        assert!(
            active_hits
                .iter()
                .any(|h| h.display_name == "render_cortex_context_xml_with_report"),
            "DF-Q5b: active_paths must surface definitions from xml_envelope.rs: {active_hits:?}"
        );
        assert!(
            active_hits
                .iter()
                .all(|h| h.display_name != "secret_local_only_helper"),
            "DF-Q5b: local_only symbol in active_paths MUST NOT leak under cloud_llm: {active_hits:?}"
        );
    }

    #[test]
    fn df314_03_live_mixed_prompts_and_query_time_slice_impl_filter_work_end_to_end() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:df314-03";

        let seed = [
            (
                "crates/cortex-cli/src/serve/session_dedup.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 serve/session_dedup/SkipReason#AlreadyEmittedForSession.",
                "EnumMember",
                "AlreadyEmittedForSession",
            ),
            (
                "crates/cortex-cli/src/serve/session_dedup.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 serve/session_dedup/SessionDedupCache#tracked_session_count().",
                "Method",
                "tracked_session_count",
            ),
            (
                "crates/cortex-cli/src/scip_runner/dirs.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
                "Enum",
                "ProjectMarkerKind",
            ),
            (
                "crates/cortex-cli/src/scip_runner/dirs.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
                "TypeAlias",
                "[ProjectMarkerKind]",
            ),
            (
                "crates/cortex-cli/src/scip_runner/dirs.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/detect_project_marker().",
                "Function",
                "detect_project_marker",
            ),
            (
                "crates/cortex-core/src/scip_cache.rs",
                "rust-analyzer cargo cortex-core 3.14.1 scip_cache/TRACKED_LOCKFILES.",
                "Constant",
                "TRACKED_LOCKFILES",
            ),
            (
                "crates/cortex-cli/src/neural_embed/mod.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 neural_embed/resolve_workspace_embedder_detailed().",
                "Function",
                "resolve_workspace_embedder_detailed",
            ),
            (
                "crates/cortex-core/src/tensor.rs",
                "rust-analyzer cargo cortex-core 3.14.1 tensor/TargetQuantBackend#",
                "Enum",
                "TargetQuantBackend",
            ),
            (
                "crates/cortex-cli/src/harnesses/opencode.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/",
                "Module",
                "opencode",
            ),
            (
                "crates/cortex-cli/src/harnesses/opencode.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/verify_opencode_layout().",
                "Function",
                "verify_opencode_layout",
            ),
            (
                "crates/cortex-core/src/rcu.rs",
                "rust-analyzer cargo cortex-core 3.14.1 rcu/RcuIndex#",
                "Struct",
                "RcuIndex",
            ),
            (
                "crates/cortex-cli/src/upgrade/drift.rs",
                "rust-analyzer cargo cortex-cli 3.14.1 upgrade/drift/run_doc10_template_drift_check().",
                "Function",
                "run_doc10_template_drift_check",
            ),
        ];
        for (fp, sym, kind, disp) in seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: kind.to_string(),
                    display_name: disp.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert");
        }

        // All 4 live DF-314-03a prose prompts abstain cleanly with 0 leaked symbols.
        for noisy_prompt in [
            "i'm the owner and contributor of this project 'cortex-os' already, do i need to use contributor flag in some point?",
            "create a folder and detailed document inside of target/track-dogfoods",
            "@target/track-dogfoods/DOGFOOD_TRACKER.md if you find any dogfood add here pls",
            "A colleague shared this architectural review about local developer tooling and I want your candid perspective. They argue that static instruction files like AGENTS.md drift over time, that packaging rules inside cortex-cli adds friction for solo builders, that enforcing #![forbid(unsafe_code)] matters less than ergonomics, and that multi-harness support across editors like OpenCode complicates maintenance without proving clear value. What do you think about this opinion?",
        ] {
            let hits = search_code_symbols(&conn, ns, "cloud_llm", noisy_prompt, 8).expect("search");
            assert!(
                hits.is_empty(),
                "DF-314-03a live prompt must abstain cleanly, got {hits:?} for `{noisy_prompt}`"
            );
        }

        // DF-314-03b query-time filter hides pre-existing `[ProjectMarkerKind]` across search,
        // `active_paths`, and exact lookup while preserving real `ProjectMarkerKind`.
        let marker_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "how does ProjectMarkerKind detect markers",
            8,
        )
        .expect("marker search");
        assert!(marker_hits.iter().any(|h| h.display_name == "ProjectMarkerKind"));
        assert!(marker_hits.iter().all(|h| h.display_name != "[ProjectMarkerKind]"));

        let active_marker_hits = search_code_symbols_for_paths(
            &conn,
            ns,
            "cloud_llm",
            "inspect dirs",
            &["crates/cortex-cli/src/scip_runner/dirs.rs".to_string()],
            8,
        )
        .expect("active marker search");
        assert!(active_marker_hits.iter().any(|h| h.display_name == "ProjectMarkerKind"));
        assert!(active_marker_hits.iter().all(|h| h.display_name != "[ProjectMarkerKind]"));

        let exact_synth = lookup_scip_symbol_exact_or_query(
            &conn,
            ns,
            "cloud_llm",
            Some("[ProjectMarkerKind]"),
            "ProjectMarkerKind",
            4,
        )
        .expect("exact synth");
        assert!(exact_synth.iter().all(|h| h.display_name != "[ProjectMarkerKind]"));

        // Real code queries preserve 100% recall.
        let rcu = search_code_symbols(&conn, ns, "cloud_llm", "how does cortex-core handle RcuIndex", 4)
            .expect("rcu");
        assert_eq!(rcu.len(), 1);
        assert_eq!(rcu[0].display_name, "RcuIndex");

        let drift = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "check crates/cortex-cli/src/upgrade/drift.rs",
            4,
        )
        .expect("drift");
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].display_name, "run_doc10_template_drift_check");
    }

    #[test]
    fn df314_23_workspace_path_stats_scans_deterministically_beyond_128_files() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:df314-23";

        // Seed 160 distinct files: 90 under `alpha/mod_XXX.rs` and 70 under `beta/mod_XXX.rs`.
        // Under a full deterministic scan, `alpha` is 90/160 (>= 50% -> ubiquitous) and `beta` is
        // 70/160 (< 50% -> not ubiquitous), regardless of insertion order!
        for i in 0..70 {
            let fp = format!("beta/mod_{i:03}.rs");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp,
                    symbol: format!("rust-analyzer cargo app 0.1.0 beta/fn_{i}()."),
                    kind: "Function".to_string(),
                    display_name: format!("beta_fn_{i}"),
                    doc_summary: None,
                },
            )
            .expect("upsert beta");
        }
        for i in 0..90 {
            let fp = format!("alpha/mod_{i:03}.rs");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp,
                    symbol: format!("rust-analyzer cargo app 0.1.0 alpha/fn_{i}()."),
                    kind: "Function".to_string(),
                    display_name: format!("alpha_fn_{i}"),
                    doc_summary: None,
                },
            )
            .expect("upsert alpha");
        }

        let stats = compute_workspace_path_stats(&conn, ns).expect("path stats");
        assert_eq!(stats.indexed_paths_lower.len(), 160);
        assert!(
            stats.indexed_paths_lower.windows(2).all(|w| w[0] < w[1]),
            "indexed paths must be deterministically sorted ascending"
        );
        assert!(stats.ubiquitous_path_tokens.contains("alpha"));
        assert!(!stats.ubiquitous_path_tokens.contains("beta"));
    }

    #[test]
    fn polyglot_non_rust_crate_symbols_and_workspace_path_stats_work_cleanly() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:acme-logistics";

        assert!(is_synthetic_rust_crate_placeholder(
            "rust-analyzer cargo serde 1.0.0 lib/",
            "crate",
        ));
        assert!(is_synthetic_rust_crate_placeholder(
            "scip-rust cargo serde 1.0.0 lib/",
            "CRATE",
        ));
        assert!(!is_synthetic_rust_crate_placeholder(
            "scip-typescript npm acme 1.0.0 src/warehouse.ts/Crate#",
            "Crate",
        ));
        assert!(!is_synthetic_rust_crate_placeholder(
            "scip-python python acme 1.0.0 warehouse/crate().",
            "crate",
        ));
        assert!(!is_synthetic_rust_crate_placeholder(
            "rust-analyzer cargo serde 1.0.0 lib/CrateConfig#",
            "CrateConfig",
        ));

        let seed = [
            (
                "apps/acme-api/src/warehouse.ts",
                "scip-typescript npm acme 1.0.0 src/warehouse.ts/Crate#",
                "Class",
                "Crate",
                Some("Warehouse shipping crate domain model"),
            ),
            (
                "apps/acme-api/src/pricing.py",
                "scip-python python acme 1.0.0 pricing/calculate_shipping_quote().",
                "Function",
                "calculate_shipping_quote",
                Some("Calculate parcel shipping quote"),
            ),
            (
                "apps/acme-api/src/webhooks.go",
                "scip-go gomod acme.example/api 1.0.0 webhooks/VerifyWebhookSignature().",
                "Function",
                "VerifyWebhookSignature",
                Some("Verify inbound webhook HMAC signature"),
            ),
            (
                "apps/acme-api/src/inventory.ts",
                "scip-typescript npm acme 1.0.0 src/inventory.ts/allocatePallet().",
                "Function",
                "allocatePallet",
                None,
            ),
            (
                "apps/acme-api/src/ffi/lib.rs",
                "rust-analyzer cargo serde 1.0.0 lib/",
                "Module",
                "crate",
                None,
            ),
            (
                "apps/acme-api/src/ffi/lib.rs",
                "scip-rust cargo serde 1.0.0 lib/",
                "Module",
                "crate",
                None,
            ),
        ];
        for (fp, sym, kind, disp, doc) in seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: kind.to_string(),
                    display_name: disp.to_string(),
                    doc_summary: doc.map(str::to_string),
                },
            )
            .expect("upsert polyglot symbol");
        }

        // 1. Dynamic ubiquitous path-token suppression works on non-Rust `apps/acme-api/src/...`.
        let stats = compute_workspace_path_stats(&conn, ns).expect("path stats");
        for tok in ["apps", "acme", "api", "src"] {
            assert!(
                stats.ubiquitous_path_tokens.contains(tok),
                "expected `{tok}` in ubiquitous_path_tokens: {:?}",
                stats.ubiquitous_path_tokens
            );
        }
        for tok in ["warehouse", "pricing", "webhooks", "inventory"] {
            assert!(
                !stats.ubiquitous_path_tokens.contains(tok),
                "unexpected `{tok}` in ubiquitous_path_tokens: {:?}",
                stats.ubiquitous_path_tokens
            );
        }

        // Unrelated prose mentioning only ubiquitous workspace path prefixes abstains cleanly.
        let ubiquitous_prose = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "explain apps acme api src architecture overview",
            8,
        )
        .expect("ubiquitous prose search");
        assert!(
            ubiquitous_prose.is_empty(),
            "ubiquitous workspace tokens alone must not pollute prose search: {ubiquitous_prose:?}"
        );

        // 2. TypeScript `class Crate` IS returned via search, exact lookup, and `active_paths`,
        //    while Rust synthetic `crate` placeholders stay strictly excluded.
        let ts_crate_hits =
            search_code_symbols(&conn, ns, "cloud_llm", "Crate", 8).expect("search Crate");
        assert_eq!(
            ts_crate_hits.len(),
            1,
            "expected only TS Crate: {ts_crate_hits:?}"
        );
        assert_eq!(ts_crate_hits[0].display_name, "Crate");
        assert_eq!(
            ts_crate_hits[0].symbol,
            "scip-typescript npm acme 1.0.0 src/warehouse.ts/Crate#"
        );

        let exact_crate =
            lookup_scip_symbol_exact_or_query(&conn, ns, "cloud_llm", Some("Crate"), "Crate", 4)
                .expect("exact Crate");
        assert_eq!(
            exact_crate.len(),
            1,
            "expected exact TS Crate: {exact_crate:?}"
        );
        assert_eq!(
            exact_crate[0].symbol,
            "scip-typescript npm acme 1.0.0 src/warehouse.ts/Crate#"
        );

        let active_warehouse = search_code_symbols_for_paths(
            &conn,
            ns,
            "cloud_llm",
            "inspect warehouse",
            &["apps/acme-api/src/warehouse.ts".to_string()],
            8,
        )
        .expect("active_paths warehouse");
        assert!(
            active_warehouse
                .iter()
                .any(|h| h.symbol == "scip-typescript npm acme 1.0.0 src/warehouse.ts/Crate#"),
            "active_paths must surface TS class Crate: {active_warehouse:?}"
        );
        assert!(
            active_warehouse
                .iter()
                .all(|h| !is_synthetic_rust_crate_placeholder(&h.symbol, &h.display_name)),
            "active_paths must never emit synthetic Rust crate placeholders: {active_warehouse:?}"
        );

        // 3. Python `snake_case` and Go `CamelCase` symbols recall cleanly.
        let py_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "how does acme-api compute calculate_shipping_quote",
            8,
        )
        .expect("search python snake_case");
        assert_eq!(py_hits.len(), 1, "expected Python hit: {py_hits:?}");
        assert_eq!(py_hits[0].display_name, "calculate_shipping_quote");

        let go_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "where does acme-api call VerifyWebhookSignature",
            8,
        )
        .expect("search go CamelCase");
        assert_eq!(go_hits.len(), 1, "expected Go hit: {go_hits:?}");
        assert_eq!(go_hits[0].display_name, "VerifyWebhookSignature");

        // 4. Rust `rust-analyzer` & `scip-rust` root `crate` placeholders stay strictly excluded
        //    across search, exact lookup, and `active_paths`.
        let rust_crate_search =
            search_code_symbols(&conn, ns, "cloud_llm", "serde crate", 8).expect("serde crate");
        assert!(
            rust_crate_search.is_empty(),
            "Rust root crate placeholder must stay excluded from search: {rust_crate_search:?}"
        );

        let rust_crate_exact = lookup_scip_symbol_exact_or_query(
            &conn,
            ns,
            "cloud_llm",
            Some("rust-analyzer cargo serde 1.0.0 lib/"),
            "serde crate",
            4,
        )
        .expect("exact rust-analyzer crate");
        assert!(
            rust_crate_exact.is_empty(),
            "rust-analyzer root crate placeholder must stay excluded from exact lookup: {rust_crate_exact:?}"
        );

        let scip_rust_crate_exact = lookup_scip_symbol_exact_or_query(
            &conn,
            ns,
            "cloud_llm",
            Some("scip-rust cargo serde 1.0.0 lib/"),
            "serde crate",
            4,
        )
        .expect("exact scip-rust crate");
        assert!(
            scip_rust_crate_exact.is_empty(),
            "scip-rust root crate placeholder must stay excluded from exact lookup: {scip_rust_crate_exact:?}"
        );

        let rust_crate_active = search_code_symbols_for_paths(
            &conn,
            ns,
            "cloud_llm",
            "inspect serde",
            &["apps/acme-api/src/ffi/lib.rs".to_string()],
            8,
        )
        .expect("active_paths rust crate");
        assert!(
            rust_crate_active.is_empty(),
            "Rust root crate placeholder must stay excluded from active_paths: {rust_crate_active:?}"
        );
    }

    #[test]
    fn df317_03_ubiquitous_brand_token_guard_stops_prose_symbol_leaks_and_preserves_code_recall() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");

        // Part 1: 5-file Rust `cortex-os` namespace (`ubiq` contains `crates`, `cortex`, `cli`, `src`, `rs`).
        let rust_ns = "ws:df317-03-rust";
        let rust_seed = [
            (
                "crates/cortex-cli/src/commands/common.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 commands/common/resolve_cortex_db_path_no_create().",
                "Function",
                "resolve_cortex_db_path_no_create",
            ),
            (
                "crates/cortex-cli/src/serve/backend.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 serve/backend/CortexCoreBackend#",
                "Struct",
                "CortexCoreBackend",
            ),
            (
                "crates/cortex-cli/src/db.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 db/open_db().",
                "Function",
                "open_db",
            ),
            (
                "crates/cortex-cli/src/db.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 db/CortexDb#",
                "Struct",
                "CortexDb",
            ),
            (
                "crates/cortex-core/src/scip_cache.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_cache/TRACKED_LOCKFILES.",
                "Constant",
                "TRACKED_LOCKFILES",
            ),
            (
                "crates/cortex-cli/src/serve/session_dedup.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 serve/session_dedup/SessionDedupCache#tracked_session_count().",
                "Method",
                "tracked_session_count",
            ),
        ];
        for (file_path, symbol, kind, display_name) in rust_seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                rust_ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: file_path.to_string(),
                    symbol: symbol.to_string(),
                    kind: kind.to_string(),
                    display_name: display_name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert rust seed");
        }

        let rust_stats = compute_workspace_path_stats(&conn, rust_ns).expect("rust path stats");
        assert!(
            rust_stats.ubiquitous_path_tokens.contains("cortex"),
            "expected 'cortex' in ubiquitous_path_tokens: {:?}",
            rust_stats.ubiquitous_path_tokens
        );

        // Prose / mixed-prompt queries mentioning ubiquitous repo brand + 1 generic verb abstain cleanly.
        for noisy_prompt in [
            "create a doc inside target/track-dogfoods for cortex-os",
            "create a doc for cortex codebase",
        ] {
            let hits = search_code_symbols(&conn, rust_ns, "cloud_llm", noisy_prompt, 8)
                .expect("noisy rust search");
            assert!(
                hits.is_empty(),
                "DF-317-03: prose prompt `{noisy_prompt}` must abstain cleanly, got {hits:?}"
            );
        }

        // Exact ident, compound `cortex_db`, `CamelCase`, file path, and multi-token prose recall cleanly.
        let exact_hits = search_code_symbols(
            &conn,
            rust_ns,
            "cloud_llm",
            "resolve_cortex_db_path_no_create",
            8,
        )
        .expect("exact rust ident");
        assert!(
            exact_hits
                .iter()
                .any(|hit| hit.display_name == "resolve_cortex_db_path_no_create"),
            "expected exact ident recall: {exact_hits:?}"
        );

        let compound_hits = search_code_symbols(
            &conn,
            rust_ns,
            "cloud_llm",
            "how does cortex-cli open cortex_db without creating",
            8,
        )
        .expect("compound cortex_db");
        assert!(
            compound_hits
                .iter()
                .any(|hit| hit.display_name == "resolve_cortex_db_path_no_create"),
            "expected cortex_db compound recall on resolve_cortex_db_path_no_create: {compound_hits:?}"
        );
        assert!(
            compound_hits
                .iter()
                .all(|hit| hit.display_name != "open_db"),
            "compound cortex_db must not leak unrelated db/open_db: {compound_hits:?}"
        );

        let camel_hits = search_code_symbols(
            &conn,
            rust_ns,
            "cloud_llm",
            "how does cortex-cli construct CortexCoreBackend on startup",
            8,
        )
        .expect("camel CortexCoreBackend");
        assert_eq!(
            camel_hits.len(),
            1,
            "expected CortexCoreBackend: {camel_hits:?}"
        );
        assert_eq!(camel_hits[0].display_name, "CortexCoreBackend");

        let path_hits = search_code_symbols(
            &conn,
            rust_ns,
            "cloud_llm",
            "inspect crates/cortex-cli/src/commands/common.rs",
            8,
        )
        .expect("file path recall");
        assert_eq!(
            path_hits.len(),
            1,
            "expected common.rs symbol recall: {path_hits:?}"
        );
        assert_eq!(
            path_hits[0].display_name,
            "resolve_cortex_db_path_no_create"
        );

        let multi_prose_hits = search_code_symbols(
            &conn,
            rust_ns,
            "cloud_llm",
            "in cortex-os how do we resolve path without create",
            8,
        )
        .expect("multi-token rust prose");
        assert_eq!(
            multi_prose_hits.len(),
            1,
            "expected multi-token prose recall: {multi_prose_hits:?}"
        );
        assert_eq!(
            multi_prose_hits[0].display_name,
            "resolve_cortex_db_path_no_create"
        );

        // Part 2: 5-file polyglot TS/Go/Python `apps/acme-app/src/...` namespace
        // (`ubiq` contains `apps`, `acme`, `app`, `src` — zero static stop-word lexicons).
        let poly_ns = "ws:df317-03-polyglot";
        let poly_seed = [
            (
                "apps/acme-app/src/db.ts",
                "scip-typescript npm acme-app 1.0.0 src/db.ts/resolve_acme_db_no_create().",
                "Function",
                "resolve_acme_db_no_create",
            ),
            (
                "apps/acme-app/src/backend.go",
                "scip-go gomod acme.example/acme-app 1.0.0 backend/AcmeCoreBackend#",
                "Struct",
                "AcmeCoreBackend",
            ),
            (
                "apps/acme-app/src/pool.py",
                "scip-python python acme-app 1.0.0 pool/open_db().",
                "Function",
                "open_db",
            ),
            (
                "apps/acme-app/src/billing.ts",
                "scip-typescript npm acme-app 1.0.0 src/billing.ts/calculateInvoiceTotal().",
                "Function",
                "calculateInvoiceTotal",
            ),
            (
                "apps/acme-app/src/metrics.py",
                "scip-python python acme-app 1.0.0 metrics/emit_latency_histogram().",
                "Function",
                "emit_latency_histogram",
            ),
        ];
        for (file_path, symbol, kind, display_name) in poly_seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                poly_ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: file_path.to_string(),
                    symbol: symbol.to_string(),
                    kind: kind.to_string(),
                    display_name: display_name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert polyglot seed");
        }

        let poly_stats = compute_workspace_path_stats(&conn, poly_ns).expect("poly path stats");
        for brand_tok in ["apps", "acme", "app", "src"] {
            assert!(
                poly_stats.ubiquitous_path_tokens.contains(brand_tok),
                "expected '{brand_tok}' in polyglot ubiquitous_path_tokens: {:?}",
                poly_stats.ubiquitous_path_tokens
            );
        }

        let poly_noisy =
            search_code_symbols(&conn, poly_ns, "cloud_llm", "create a doc for acme-app", 8)
                .expect("noisy polyglot search");
        assert!(
            poly_noisy.is_empty(),
            "DF-317-03: polyglot prose mentioning ubiquitous 'acme-app' + 'create' must abstain: {poly_noisy:?}"
        );

        let poly_exact =
            search_code_symbols(&conn, poly_ns, "cloud_llm", "resolve_acme_db_no_create", 8)
                .expect("polyglot exact ident");
        assert!(
            poly_exact
                .iter()
                .any(|hit| hit.display_name == "resolve_acme_db_no_create"),
            "expected polyglot exact recall: {poly_exact:?}"
        );

        let poly_compound = search_code_symbols(
            &conn,
            poly_ns,
            "cloud_llm",
            "where is acme_db resolved in acme-app",
            8,
        )
        .expect("polyglot compound acme_db");
        assert_eq!(
            poly_compound.len(),
            1,
            "expected polyglot acme_db compound recall only: {poly_compound:?}"
        );
        assert_eq!(poly_compound[0].display_name, "resolve_acme_db_no_create");

        let poly_camel = search_code_symbols(
            &conn,
            poly_ns,
            "cloud_llm",
            "how does acme-app construct AcmeCoreBackend on startup",
            8,
        )
        .expect("polyglot Go CamelCase");
        assert_eq!(
            poly_camel.len(),
            1,
            "expected Go AcmeCoreBackend recall: {poly_camel:?}"
        );
        assert_eq!(poly_camel[0].display_name, "AcmeCoreBackend");

        let poly_prose = search_code_symbols(
            &conn,
            poly_ns,
            "cloud_llm",
            "in acme-app how do we resolve without create",
            8,
        )
        .expect("polyglot multi-token prose");
        assert_eq!(
            poly_prose.len(),
            1,
            "expected polyglot multi-token prose recall: {poly_prose:?}"
        );
        assert_eq!(poly_prose[0].display_name, "resolve_acme_db_no_create");
    }
}
