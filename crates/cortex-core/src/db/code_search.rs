//! `cortex_code.sqlite` SCIP symbol storage, `scip_symbols_fts` (`FTS5 unicode61`) index,
//! and sub-`15 ms` symbol + 1-hop relationship search (`D3`, `RISK-S06`).

#![forbid(unsafe_code)]

use crate::ipc_auth::validate_scip_relative_path;
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::{ScipRelationship, ScipSymbol, Sensitivity};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

static CODE_DB_WRITE_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Increment the in-process `cortex_code.sqlite` write epoch so `QueryLruCache` immediately
/// invalidates cached `code_symbols` after SCIP symbol or relationship writes.
#[inline]
pub fn bump_code_db_write_epoch() {
    CODE_DB_WRITE_EPOCH.fetch_add(1, Ordering::Release);
}

/// Live cache-invalidation stamp for `cortex_code.sqlite` covering external writes
/// (`PRAGMA data_version`), in-process API writes (`CODE_DB_WRITE_EPOCH`), and direct SQL
/// sensitivity/relationship mutations within `namespace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeDbCacheStamp {
    pub data_version: i64,
    pub write_epoch: u64,
    pub total_symbols: i64,
    pub local_only_symbols: i64,
    pub total_rels: i64,
}

/// Query a lightweight index-backed stamp from `cortex_code.sqlite` for `QueryLruCache`.
pub fn query_code_db_cache_stamp(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<CodeDbCacheStamp> {
    let data_version: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let write_epoch = CODE_DB_WRITE_EPOCH.load(Ordering::Acquire);
    let total_symbols: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1",
        params![namespace],
        |r| r.get(0),
    )?;
    let local_only_symbols: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'local_only'",
        params![namespace],
        |r| r.get(0),
    )?;
    let total_rels: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_relationships WHERE namespace = ?1",
        params![namespace],
        |r| r.get(0),
    )?;
    Ok(CodeDbCacheStamp {
        data_version,
        write_epoch,
        total_symbols,
        local_only_symbols,
        total_rels,
    })
}

/// Additive `FTS5` virtual table and synchronization triggers for `scip_symbols`.
pub const SCIP_SYMBOLS_FTS_DDL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS scip_symbols_fts USING fts5(
    symbol,
    display_name,
    file_path,
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_ai
AFTER INSERT ON scip_symbols
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = NEW.rowid;
    INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
    VALUES (NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path);
END;

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_ad
AFTER DELETE ON scip_symbols
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = OLD.rowid;
END;

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_au
AFTER UPDATE ON scip_symbols
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = OLD.rowid;
    INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
    VALUES (NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path);
END;
"#;

/// Threshold above which `search_code_symbols` strictly avoids `LIKE '%tok%'` fallback scans.
const SMALL_REPO_LIKE_FALLBACK_MAX_ROWS: i64 = 5_000;

/// Provision `scip_symbols_fts` + triggers, additive `(namespace, symbol)` lookup index,
/// and backfill existing `scip_symbols` rows if needed.
pub fn ensure_scip_symbols_fts(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCIP_SYMBOLS_FTS_DDL)?;
    conn.execute_batch(crate::db::code_migrations::SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL)?;
    let has_symbols: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM scip_symbols LIMIT 1)",
        [],
        |r| r.get(0),
    )?;
    if has_symbols {
        let has_fts_rows: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scip_symbols_fts LIMIT 1)",
            [],
            |r| r.get(0),
        )?;
        if !has_fts_rows {
            conn.execute_batch(
                "INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
                 SELECT rowid, symbol, display_name, file_path FROM scip_symbols;",
            )?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipMetaRecord {
    pub namespace: String,
    pub scip_version: String,
    pub commit_sha: String,
    pub indexed_at: String,
}

/// Upsert per-namespace SCIP index metadata in `cortex_code.sqlite::scip_meta` (`C4`).
pub fn upsert_scip_meta_for_namespace(
    conn: &Connection,
    namespace: &str,
    scip_version: &str,
    commit_sha: &str,
    indexed_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(namespace) DO UPDATE SET
             scip_version = excluded.scip_version,
             commit_sha = excluded.commit_sha,
             indexed_at = excluded.indexed_at",
        params![namespace, scip_version, commit_sha, indexed_at],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

/// Read per-namespace SCIP index metadata from `cortex_code.sqlite::scip_meta` (`C4`).
pub fn get_scip_meta_for_namespace(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Option<ScipMetaRecord>> {
    let mut stmt = conn.prepare(
        "SELECT namespace, scip_version, commit_sha, indexed_at
         FROM scip_meta
         WHERE namespace = ?1",
    )?;
    let mut rows = stmt.query_map(params![namespace], |r| {
        Ok(ScipMetaRecord {
            namespace: r.get(0)?,
            scip_version: r.get(1)?,
            commit_sha: r.get(2)?,
            indexed_at: r.get(3)?,
        })
    })?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

/// Upsert a SCIP symbol scoped to `namespace` with explicit `sensitivity` (`#11`).
pub fn upsert_scip_symbol_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    sym: &ScipSymbol,
) -> rusqlite::Result<()> {
    validate_scip_relative_path(&sym.file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    conn.execute(
        "INSERT INTO scip_symbols (
            namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(namespace, file_path, symbol) DO UPDATE SET
             kind = excluded.kind,
             display_name = excluded.display_name,
             doc_summary = excluded.doc_summary,
             sensitivity = excluded.sensitivity",
        params![
            namespace,
            sym.file_path,
            sym.symbol,
            sym.kind,
            sym.display_name,
            sym.doc_summary,
            sensitivity.as_str(),
        ],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

pub fn upsert_scip_symbol(conn: &Connection, sym: &ScipSymbol) -> rusqlite::Result<()> {
    upsert_scip_symbol_for_namespace(conn, "", Sensitivity::LocalOnly, sym)
}

/// Upsert a SCIP relationship scoped to `namespace` (`#11`).
pub fn upsert_scip_relationship_for_namespace(
    conn: &Connection,
    namespace: &str,
    rel: &ScipRelationship,
) -> rusqlite::Result<()> {
    validate_scip_relative_path(&rel.src_file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    if rel.dst_file_path != "<external>" {
        validate_scip_relative_path(&rel.dst_file_path).map_err(|msg| {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
                Some(msg.to_string()),
            )
        })?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO scip_relationships (
            namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            namespace,
            rel.src_file_path,
            rel.src_symbol,
            rel.dst_file_path,
            rel.dst_symbol,
            rel.rel_kind
        ],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

pub fn upsert_scip_relationship(conn: &Connection, rel: &ScipRelationship) -> rusqlite::Result<()> {
    upsert_scip_relationship_for_namespace(conn, "", rel)
}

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

fn build_combined_fts5_query(tokens: &[String], allow_prefix: bool) -> Option<String> {
    let mut token_clauses = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let parts: Vec<&str> = tok
            .split('_')
            .filter(|p| !p.is_empty() && p.chars().all(char::is_alphanumeric))
            .collect();
        if parts.is_empty() {
            continue;
        }
        let part_clauses: Vec<String> = parts
            .iter()
            .map(|p| {
                if allow_prefix && p.chars().count() >= 4 {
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

/// Sample up to `128` distinct indexed file paths in `namespace` and identify path segments
/// appearing in `>= 50%` of files (when `>= 4` distinct files exist) so workspace/crate-prefix
/// tokens (e.g., `crates`, `cortex`, `src`) never flood SCIP FTS or defeat multi-word coherence
/// (`Wave 1 / DF-B`, language-agnostic per `ADR-0008`).
fn compute_ubiquitous_path_tokens(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<HashSet<String>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT file_path FROM scip_symbols WHERE namespace = ?1 LIMIT 128",
    )?;
    let paths: Vec<String> = stmt
        .query_map(params![namespace], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let total = paths.len();
    if total < 4 {
        return Ok(HashSet::new());
    }
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for path in &paths {
        for seg in crate::scip_prune::extract_path_segments_for_df(path) {
            *counts.entry(seg).or_insert(0) += 1;
        }
    }
    Ok(counts
        .into_iter()
        .filter(|(_, c)| c * 2 >= total)
        .map(|(seg, _)| seg)
        .collect())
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
        // `DF-Q5a`: never emit synthetic `crate` import placeholders or empty display names;
        // allow `Reference` rows only when an explicit code identifier was queried.
        if display_name.trim().is_empty()
            || display_name.eq_ignore_ascii_case("crate")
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
    let ubiquitous_path_tokens = compute_ubiquitous_path_tokens(conn, namespace)?;
    let filter_ubiquitous = |raw_toks: &[String]| -> Vec<String> {
        if ubiquitous_path_tokens.is_empty() {
            return raw_toks.to_vec();
        }
        let filtered: Vec<String> = raw_toks
            .iter()
            .filter(|t| !ubiquitous_path_tokens.contains(t.as_str()))
            .cloned()
            .collect();
        if filtered.is_empty() {
            raw_toks.to_vec()
        } else {
            filtered
        }
    };
    let primary_fts_tokens = if !spec.primary_code_tokens.is_empty() {
        filter_ubiquitous(&spec.primary_code_tokens)
    } else {
        Vec::new()
    };
    let fts_tokens = filter_ubiquitous(&spec.tokens);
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
               AND lower(s.display_name) != 'crate'
             ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
             LIMIT ?4",
        )?;

        if !primary_fts_tokens.is_empty()
            && let Some(primary_expr) =
                build_combined_fts5_query(&primary_fts_tokens, spec.allow_prefix)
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
            && let Some(fts_expr) = build_combined_fts5_query(&fts_tokens, spec.allow_prefix)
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
                       AND lower(s.display_name) != 'crate'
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

            // Explicit-identifier-only `Reference` fallback (never on prose, never `crate`; `DF-Q5a`).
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
                       AND lower(s.display_name) != 'crate'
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
                .filter(|t| t.chars().count() >= 4)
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
                   AND lower(display_name) != 'crate'
                   AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
                 ORDER BY rowid ASC
                 LIMIT ?4",
            )?;
            run_like_code_query(&mut sym_primary_stmt, &mut rel_stmt, &like_tokens, &ctx, &mut seen, &mut hits)?;

            if hits.len() == pre_fts_hits {
                let mut sym_defs_stmt = conn.prepare(
                    "SELECT file_path, symbol, kind, display_name, doc_summary
                     FROM scip_symbols
                     WHERE namespace = ?1
                       AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
                       AND kind NOT IN ('Reference', 'Local', 'Parameter')
                       AND symbol NOT LIKE 'local %'
                       AND lower(display_name) != 'crate'
                       AND (lower(display_name) LIKE ?3 OR lower(file_path) LIKE ?3)
                     ORDER BY rowid ASC
                     LIMIT ?4",
                )?;
                run_like_code_query(&mut sym_defs_stmt, &mut rel_stmt, &like_tokens, &ctx, &mut seen, &mut hits)?;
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
}
