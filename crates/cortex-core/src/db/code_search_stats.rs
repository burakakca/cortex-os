//! Pool-cached workspace SCIP path-segment and definition `display_name` DF statistics over
//! covering indexes (`idx_scip_sym_ns_sens` and partial covering `idx_scip_sym_def_df`).

#![forbid(unsafe_code)]

use crate::db::code_search_store::{
    PathStatsCacheKey, PathStatsCacheState, SqliteDeadlineGuard, is_sqlite_interrupted_or_busy,
};
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Small-repo floor below which `ubiquitous_symbol_tokens` stays empty so compact workspaces and
/// test fixtures never experience false suppression on concentrated domain subsystems.
const MIN_SYMBOL_DF_DEF_SYMBOLS: usize = 200;
const MIN_SYMBOL_DF_DEF_FILES: usize = 25;
const MIN_SYMBOL_DF_UBIQUITOUS_FILES: usize = 10;
const MIN_SYMBOL_DF_UBIQUITOUS_SYMBOLS: usize = 15;
const SYMBOL_DF_UBIQUITOUS_FILE_PCT: usize = 8;

/// Minimum remaining outer recall budget required before attempting an inline symbol-DF scan slice.
const INLINE_SYMBOL_DF_MIN_REMAINING: Duration = Duration::from_millis(12);
/// Maximum inline symbol-DF slice duration per cold budgeted recall before deferring to background.
#[cfg(debug_assertions)]
const INLINE_SYMBOL_DF_MAX_SLICE: Duration = Duration::from_millis(40);
#[cfg(not(debug_assertions))]
const INLINE_SYMBOL_DF_MAX_SLICE: Duration = Duration::from_millis(6);

#[derive(Debug)]
pub(crate) struct WorkspacePathStats {
    pub(crate) ubiquitous_path_tokens: HashSet<String>,
    pub(crate) ubiquitous_symbol_tokens: HashSet<String>,
    pub(crate) indexed_paths_lower: Vec<String>,
    pub(crate) indexed_paths_raw_by_lower: HashMap<String, Vec<String>>,
    pub(crate) symbol_df_ready: bool,
    pub(crate) has_fts: bool,
    pub(crate) exceeds_small_cap: bool,
    pub(crate) indexed_commit_sha: Option<String>,
}

/// Loose index skip-scan over PK `(namespace, file_path, symbol)` for `strictly_local` egress
/// (`O(F log R)` covering index seek per distinct file, avoiding full 100k+ row scans).
const SELECT_DISTINCT_PATHS_STRICTLY_LOCAL_SQL: &str = "WITH RECURSIVE distinct_files(fp) AS (
     SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1
     UNION ALL
     SELECT (SELECT MIN(file_path) FROM scip_symbols WHERE namespace = ?1 AND file_path > fp)
     FROM distinct_files WHERE fp IS NOT NULL
 )
 SELECT fp FROM distinct_files WHERE fp IS NOT NULL";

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
 SELECT fp FROM shr_files WHERE fp IS NOT NULL";

/// Covering scan over partial index `idx_scip_sym_def_df(namespace, sensitivity, kind, file_path,
/// display_name, symbol)` for `strictly_local` egress (excludes references/locals/inline test
/// modules/impl blocks, preserves original `CamelCase` casing, zero main-table row lookups).
pub(crate) const SELECT_DEF_DISPLAY_NAMES_STRICTLY_LOCAL_SQL: &str =
    "SELECT file_path, display_name, symbol
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND substr(symbol, 1, 6) != 'local '
       AND instr(symbol, '/tests/') = 0
       AND NOT ((instr(symbol, '/impl#[') > 0 OR instr(symbol, ' impl#[') > 0 OR substr(symbol, 1, 6) = 'impl#[') AND substr(symbol, length(symbol), 1) = ']')";

/// Covering scan over partial index `idx_scip_sym_def_df(namespace, sensitivity, kind, file_path,
/// display_name, symbol)` for non-`strictly_local` (`cloud_llm`) egress (`local_only` strictly
/// excluded, zero main-table row lookups).
pub(crate) const SELECT_DEF_DISPLAY_NAMES_CLOUD_LLM_SQL: &str =
    "SELECT file_path, display_name, symbol
     FROM scip_symbols
     WHERE namespace = ?1
       AND sensitivity IN ('public', 'shareable')
       AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND substr(symbol, 1, 6) != 'local '
       AND instr(symbol, '/tests/') = 0
       AND NOT ((instr(symbol, '/impl#[') > 0 OR instr(symbol, ' impl#[') > 0 OR substr(symbol, 1, 6) = 'impl#[') AND substr(symbol, length(symbol), 1) = ']')";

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
    let mut stmt = conn.prepare_cached(sql)?;
    let mut paths: Vec<String> = stmt
        .query_map(params![namespace], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    paths.sort_unstable();
    paths.dedup();
    Ok(paths)
}

fn compute_ubiquitous_symbol_tokens(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
) -> rusqlite::Result<HashSet<String>> {
    let sql = if effective_egress == "strictly_local" {
        SELECT_DEF_DISPLAY_NAMES_STRICTLY_LOCAL_SQL
    } else {
        SELECT_DEF_DISPLAY_NAMES_CLOUD_LLM_SQL
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params![namespace])?;

    let mut total_def_symbols = 0usize;
    let mut token_to_id: HashMap<String, u32> = HashMap::new();
    let mut sym_df: Vec<usize> = Vec::new();
    let mut file_to_idx: HashMap<String, usize> = HashMap::new();
    let mut file_tokens: Vec<HashSet<u32>> = Vec::new();
    let mut last_file_path = String::new();
    let mut last_file_idx: Option<usize> = None;
    let mut chars_buf: Vec<(usize, char)> = Vec::new();
    let mut lower_buf = String::new();
    let mut row_tok_ids: Vec<u32> = Vec::new();

    while let Some(row) = rows.next()? {
        let file_path = row.get_ref(0)?.as_str().unwrap_or("");
        let display_name = row.get_ref(1)?.as_str().unwrap_or("");
        let symbol = row.get_ref(2)?.as_str().unwrap_or("");
        if file_path.is_empty()
            || display_name.trim().is_empty()
            || (display_name.starts_with('[') && display_name.ends_with(']'))
            || crate::scip_prune::is_test_scip_symbol(file_path, symbol)
            || (file_path.ends_with(".rs") && display_name.eq_ignore_ascii_case("crate"))
        {
            continue;
        }
        row_tok_ids.clear();
        crate::scip_prune::for_each_display_name_token_for_df(
            display_name,
            &mut chars_buf,
            &mut lower_buf,
            |tok| {
                let tid = if let Some(&existing_id) = token_to_id.get(tok) {
                    existing_id
                } else if let Ok(new_id) = u32::try_from(sym_df.len()) {
                    sym_df.push(0);
                    token_to_id.insert(tok.to_owned(), new_id);
                    new_id
                } else {
                    return;
                };
                if !row_tok_ids.contains(&tid) {
                    row_tok_ids.push(tid);
                }
            },
        );
        if row_tok_ids.is_empty() {
            continue;
        }
        total_def_symbols += 1;
        let file_idx = match last_file_idx {
            Some(idx) if last_file_path == file_path => idx,
            _ => {
                let idx = if let Some(&existing_idx) = file_to_idx.get(file_path) {
                    existing_idx
                } else {
                    let new_idx = file_tokens.len();
                    file_tokens.push(HashSet::new());
                    file_to_idx.insert(file_path.to_owned(), new_idx);
                    new_idx
                };
                last_file_path.clear();
                last_file_path.push_str(file_path);
                last_file_idx = Some(idx);
                idx
            }
        };
        let seen_in_file = &mut file_tokens[file_idx];
        for &tid in &row_tok_ids {
            sym_df[tid as usize] += 1;
            seen_in_file.insert(tid);
        }
    }

    let total_def_files = file_tokens.len();
    if total_def_symbols < MIN_SYMBOL_DF_DEF_SYMBOLS || total_def_files < MIN_SYMBOL_DF_DEF_FILES {
        return Ok(HashSet::new());
    }

    let mut file_df: Vec<usize> = vec![0; sym_df.len()];
    for toks in &file_tokens {
        for &tid in toks {
            file_df[tid as usize] += 1;
        }
    }

    let ubiquitous = token_to_id
        .into_iter()
        .filter(|(_, tid)| {
            let idx = *tid as usize;
            let f_df = file_df[idx];
            f_df >= MIN_SYMBOL_DF_UBIQUITOUS_FILES
                && f_df.saturating_mul(100)
                    >= total_def_files.saturating_mul(SYMBOL_DF_UBIQUITOUS_FILE_PCT)
                && sym_df[idx] >= MIN_SYMBOL_DF_UBIQUITOUS_SYMBOLS
        })
        .map(|(tok, _)| tok)
        .collect();
    Ok(ubiquitous)
}

/// Load the trimmed `scip_meta.commit_sha` for `namespace` via a cached primary-key lookup.
/// Propagates SQLite deadline interrupts and transient lock contention so timed-out queries
/// never poison cached stats, while failing open to `Ok(None)` when the row, `scip_meta` table,
/// or `namespace` column is absent.
pub(super) fn load_indexed_commit_sha_fail_open(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Option<String>> {
    let query_res = (|| -> rusqlite::Result<Option<Option<String>>> {
        let mut stmt = conn.prepare_cached("SELECT commit_sha FROM scip_meta WHERE namespace = ?1")?;
        let mut rows = stmt.query_map(params![namespace], |row| row.get::<_, Option<String>>(0))?;
        match rows.next() {
            Some(res) => Ok(Some(res?)),
            None => Ok(None),
        }
    })();
    match query_res {
        Ok(Some(Some(raw))) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Ok(Some(None)) | Ok(None) => Ok(None),
        Err(err) if is_sqlite_interrupted_or_busy(&err) => Err(err),
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("no such table") || msg.contains("no such column") {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }
}

/// Scan only egress-allowed distinct indexed file paths (`O(F log R)` loose index skip-scan)
/// without running the full definition `display_name` DF scan. Small workspaces below
/// `MIN_SYMBOL_DF_DEF_FILES` are already complete (`symbol_df_ready == true`).
pub(crate) fn compute_workspace_path_index_only(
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
        let lower = crate::util::lower_token(&path.trim().replace('\\', "/"));
        indexed_paths_raw_by_lower
            .entry(lower.clone())
            .or_default()
            .push(path.clone());
        indexed_paths_lower.push(lower);
    }
    let total = paths.len();
    let ubiquitous_path_tokens = if total < 4 {
        HashSet::new()
    } else {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for path in &paths {
            for seg in crate::scip_prune::extract_path_segments_for_df(path) {
                *counts.entry(seg).or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|(_, count)| count * 2 >= total)
            .map(|(seg, _)| seg)
            .collect()
    };
    let has_fts: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'scip_symbols_fts')",
        [],
        |row| row.get(0),
    )?;
    let exceeds_small_cap: bool = if total == 0 || !has_fts {
        total == 0
    } else if effective_egress == "strictly_local" {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scip_symbols WHERE namespace = ?1 LIMIT 1 OFFSET ?2)",
            params![namespace, super::code_search::SMALL_REPO_LIKE_FALLBACK_MAX_ROWS],
            |row| row.get(0),
        )?
    } else {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scip_symbols WHERE namespace = ?1 AND sensitivity IN ('public', 'shareable') LIMIT 1 OFFSET ?2)",
            params![namespace, super::code_search::SMALL_REPO_LIKE_FALLBACK_MAX_ROWS],
            |row| row.get(0),
        )?
    };
    let indexed_commit_sha = load_indexed_commit_sha_fail_open(conn, namespace)?;
    Ok(WorkspacePathStats {
        ubiquitous_path_tokens,
        ubiquitous_symbol_tokens: HashSet::new(),
        indexed_paths_lower,
        indexed_paths_raw_by_lower,
        symbol_df_ready: total < MIN_SYMBOL_DF_DEF_FILES,
        has_fts,
        exceeds_small_cap,
        indexed_commit_sha,
    })
}

/// Deterministically scan all egress-allowed distinct indexed file paths and searchable definition
/// `display_name`s in `namespace` to identify:
/// - ubiquitous path segments appearing in `>= 50%` of indexed files (when `>= 4` files exist), and
/// - ubiquitous cross-cutting definition identifier tokens (`>= 8%` of non-test definition files,
///   `>= 10` files, `>= 15` definitions, active when `>= 200` definitions across `>= 25` files).
pub(crate) fn compute_workspace_path_stats(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
) -> rusqlite::Result<WorkspacePathStats> {
    let effective_egress = normalize_retrieval_egress(effective_egress);
    let mut stats = compute_workspace_path_index_only(conn, namespace, effective_egress)?;
    if !stats.symbol_df_ready {
        stats.ubiquitous_symbol_tokens =
            compute_ubiquitous_symbol_tokens(conn, namespace, effective_egress)?;
        stats.symbol_df_ready = true;
    }
    Ok(stats)
}

enum CacheLookupState {
    Bypass,
    TransientWitnessBusy,
    Shared {
        key: PathStatsCacheKey,
        cur_tc: i64,
        conn_sv: i64,
    },
    PerConn {
        key: PathStatsCacheKey,
        cur_tc: i64,
        conn_sv: i64,
    },
}

fn conn_has_clean_autocommit_state(conn: &crate::db::PooledConnection) -> bool {
    conn.tracks_write_epoch()
        && !conn.is_in_memory()
        && conn.is_autocommit()
        && matches!(
            conn.transaction_state(None),
            Ok(rusqlite::TransactionState::None)
        )
}

fn conn_can_use_shared_path_stats_cache(
    conn: &crate::db::PooledConnection,
    cur_tc: i64,
    conn_sv: i64,
) -> bool {
    conn_has_clean_autocommit_state(conn)
        && cur_tc == conn.checkout_total_changes()
        && conn_sv == conn.checkout_schema_version()
}

fn resolve_cache_lookup_state(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    effective_egress: &'static str,
) -> rusqlite::Result<CacheLookupState> {
    if !conn_has_clean_autocommit_state(conn) {
        return Ok(CacheLookupState::Bypass);
    }
    let conn_sv: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    let cur_tc: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    if !conn_can_use_shared_path_stats_cache(conn, cur_tc, conn_sv) {
        return Ok(CacheLookupState::Bypass);
    }
    if conn.path_stats_cache().has_witness() {
        if !conn
            .path_stats_cache()
            .witness_matches_file_id(conn.file_id())
        {
            return Ok(CacheLookupState::Bypass);
        }
        return match conn.path_stats_cache().read_witness_stamp() {
            Ok(stamp) => Ok(CacheLookupState::Shared {
                key: stamp.to_cache_key(namespace, effective_egress),
                cur_tc,
                conn_sv,
            }),
            Err(_) => Ok(CacheLookupState::TransientWitnessBusy),
        };
    }
    let data_version: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let write_epoch = conn.pool_write_epoch();
    Ok(CacheLookupState::PerConn {
        key: PathStatsCacheKey {
            conn_id: conn.conn_id(),
            witness_epoch: 0,
            namespace: namespace.to_string(),
            effective_egress,
            data_version,
            schema_version: conn_sv,
            write_epoch,
        },
        cur_tc,
        conn_sv,
    })
}

fn try_insert_validated(
    conn: &crate::db::PooledConnection,
    lookup: CacheLookupState,
    stats: &Arc<WorkspacePathStats>,
) {
    match lookup {
        CacheLookupState::Bypass | CacheLookupState::TransientWitnessBusy => {}
        CacheLookupState::Shared {
            key,
            cur_tc,
            conn_sv,
        } => {
            if !conn_has_clean_autocommit_state(conn) {
                return;
            }
            let Ok(sv_after) = conn.query_row("PRAGMA schema_version;", [], |r| r.get::<_, i64>(0))
            else {
                return;
            };
            let Ok(tc_after) = conn.query_row("SELECT total_changes();", [], |r| r.get::<_, i64>(0))
            else {
                return;
            };
            if tc_after != cur_tc
                || sv_after != conn_sv
                || !conn_can_use_shared_path_stats_cache(conn, tc_after, sv_after)
                || conn.pool_write_epoch() != key.write_epoch
            {
                return;
            }
            let Ok(stamp_after) = conn.path_stats_cache().read_witness_stamp() else {
                return;
            };
            if stamp_after.witness_epoch == key.witness_epoch
                && stamp_after.data_version == key.data_version
                && stamp_after.schema_version == key.schema_version
                && stamp_after.write_epoch == key.write_epoch
            {
                conn.path_stats_cache().insert(key, Arc::clone(stats));
            }
        }
        CacheLookupState::PerConn {
            key,
            cur_tc,
            conn_sv,
        } => {
            if !conn_has_clean_autocommit_state(conn) {
                return;
            }
            let Ok(dv_after) = conn.query_row("PRAGMA data_version;", [], |r| r.get::<_, i64>(0))
            else {
                return;
            };
            let Ok(sv_after) = conn.query_row("PRAGMA schema_version;", [], |r| r.get::<_, i64>(0))
            else {
                return;
            };
            let Ok(tc_after) = conn.query_row("SELECT total_changes();", [], |r| r.get::<_, i64>(0))
            else {
                return;
            };
            if dv_after == key.data_version
                && sv_after == key.schema_version
                && sv_after == conn_sv
                && tc_after == cur_tc
                && conn_can_use_shared_path_stats_cache(conn, tc_after, sv_after)
                && conn.pool_write_epoch() == key.write_epoch
            {
                conn.path_stats_cache().insert(key, Arc::clone(stats));
            }
        }
    }
}

/// Pool-cached path-index-only lookup for callers that only require `indexed_paths_lower` and
/// `indexed_paths_raw_by_lower` (e.g. prose path augmentation). Reuses any cached entry in `O(1)`,
/// runs only the `O(F log R)` loose index skip-scan on miss, and triggers background symbol-DF
/// warmup when `symbol_df_ready == false` or if the path scan hits `SQLITE_INTERRUPT`.
pub(crate) fn compute_workspace_path_index_for_pool(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<Arc<WorkspacePathStats>> {
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let lookup = resolve_cache_lookup_state(conn, namespace, effective_egress)?;
    match &lookup {
        CacheLookupState::Bypass | CacheLookupState::TransientWitnessBusy => {
            return Ok(Arc::new(compute_workspace_path_index_only(
                conn,
                namespace,
                effective_egress,
            )?));
        }
        CacheLookupState::Shared { key, .. } | CacheLookupState::PerConn { key, .. } => {
            if let Some(hit) = conn.path_stats_cache().get(key) {
                if !hit.symbol_df_ready && matches!(lookup, CacheLookupState::Shared { .. }) {
                    conn.trigger_path_stats_warmup(namespace, effective_egress);
                }
                return Ok(hit);
            }
        }
    }
    let is_shared = matches!(lookup, CacheLookupState::Shared { .. });
    let stats = match compute_workspace_path_index_only(conn, namespace, effective_egress) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            if is_shared && is_sqlite_interrupted_or_busy(&err) {
                conn.trigger_path_stats_warmup(namespace, effective_egress);
            }
            return Err(err);
        }
    };
    try_insert_validated(conn, lookup, &stats);
    if is_shared && !stats.symbol_df_ready {
        conn.trigger_path_stats_warmup(namespace, effective_egress);
    }
    Ok(stats)
}

fn complete_stats_from_optional_partial(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    partial_hit: Option<Arc<WorkspacePathStats>>,
) -> rusqlite::Result<Arc<WorkspacePathStats>> {
    if let Some(partial) = partial_hit {
        let ubiquitous_symbol_tokens =
            compute_ubiquitous_symbol_tokens(conn, namespace, effective_egress)?;
        Ok(Arc::new(WorkspacePathStats {
            ubiquitous_path_tokens: partial.ubiquitous_path_tokens.clone(),
            ubiquitous_symbol_tokens,
            indexed_paths_lower: partial.indexed_paths_lower.clone(),
            indexed_paths_raw_by_lower: partial.indexed_paths_raw_by_lower.clone(),
            symbol_df_ready: true,
            has_fts: partial.has_fts,
            exceeds_small_cap: partial.exceeds_small_cap,
            indexed_commit_sha: partial.indexed_commit_sha.clone(),
        }))
    } else {
        Ok(Arc::new(compute_workspace_path_stats(
            conn,
            namespace,
            effective_egress,
        )?))
    }
}

/// Unbudgeted pool-cached variant of [`compute_workspace_path_stats`], always returning complete
/// stats (`symbol_df_ready == true`) alongside the observed [`PathStatsCacheState`]. Upgrades any
/// exact-key partial path-index entry in place without repeating the distinct-path skip-scan.
pub(crate) fn compute_workspace_path_stats_for_pool_with_state(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<(Arc<WorkspacePathStats>, PathStatsCacheState)> {
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let lookup = resolve_cache_lookup_state(conn, namespace, effective_egress)?;
    let partial_hit = match &lookup {
        CacheLookupState::Bypass => {
            return Ok((
                Arc::new(compute_workspace_path_stats(
                    conn,
                    namespace,
                    effective_egress,
                )?),
                PathStatsCacheState::Bypass,
            ));
        }
        CacheLookupState::TransientWitnessBusy => {
            return Ok((
                Arc::new(compute_workspace_path_stats(
                    conn,
                    namespace,
                    effective_egress,
                )?),
                PathStatsCacheState::WitnessBusy,
            ));
        }
        CacheLookupState::Shared { key, .. } | CacheLookupState::PerConn { key, .. } => {
            match conn.path_stats_cache().get(key) {
                Some(hit) if hit.symbol_df_ready => return Ok((hit, PathStatsCacheState::WarmReady)),
                other => other,
            }
        }
    };
    let stats = complete_stats_from_optional_partial(conn, namespace, effective_egress, partial_hit)?;
    try_insert_validated(conn, lookup, &stats);
    Ok((stats, PathStatsCacheState::ColdComplete))
}

/// Unbudgeted pool-cached variant of [`compute_workspace_path_stats`], always returning complete
/// stats (`symbol_df_ready == true`).
#[cfg(test)]
pub(crate) fn compute_workspace_path_stats_for_pool(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<Arc<WorkspacePathStats>> {
    compute_workspace_path_stats_for_pool_with_state(conn, namespace, egress_mode)
        .map(|(stats, _)| stats)
}

/// Deadline-bounded pool-cached lookup returning `(stats, stats_complete, cache_state)`.
///
/// Requires an active outer [`SqliteDeadlineGuard`] for `conn` so any tighter inline symbol-DF
/// slice is statically bound to the caller's outer guard and can never leak a `progress_handler`.
/// On a shared-witness cold miss for large workspaces, attempts a tightly scoped inline symbol-DF
/// slice while preserving the outer deadline for the actual SCIP search; if the slice interrupts
/// or hits transient lock contention, caches and returns the path-index entry
/// (`stats_complete = false`) and spawns singleflight background warmup.
pub(crate) fn compute_workspace_path_stats_for_pool_budgeted(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
    outer_guard: &SqliteDeadlineGuard<'_>,
) -> rusqlite::Result<(Arc<WorkspacePathStats>, bool, PathStatsCacheState)> {
    debug_assert!(
        outer_guard.is_for_connection(conn),
        "outer SqliteDeadlineGuard must belong to the same PooledConnection"
    );
    let Some(outer_deadline) = outer_guard.deadline() else {
        return compute_workspace_path_stats_for_pool_with_state(conn, namespace, egress_mode)
            .map(|(stats, state)| (stats, true, state));
    };
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let lookup = resolve_cache_lookup_state(conn, namespace, effective_egress)?;
    match &lookup {
        CacheLookupState::Bypass => {
            return Ok((
                Arc::new(compute_workspace_path_stats(
                    conn,
                    namespace,
                    effective_egress,
                )?),
                true,
                PathStatsCacheState::Bypass,
            ));
        }
        CacheLookupState::TransientWitnessBusy => {
            // Avoid an unbounded inline symbol-DF scan under transient witness lock contention;
            // serve path-only stats uncached so callers stay within budget without poisoning cache.
            let path_only = compute_workspace_path_index_only(conn, namespace, effective_egress)?;
            let ready = path_only.symbol_df_ready;
            if !ready {
                conn.trigger_path_stats_warmup(namespace, effective_egress);
            }
            return Ok((Arc::new(path_only), false, PathStatsCacheState::WitnessBusy));
        }
        CacheLookupState::PerConn { key, .. } => {
            let partial_hit = match conn.path_stats_cache().get(key) {
                Some(hit) if hit.symbol_df_ready => {
                    return Ok((hit, true, PathStatsCacheState::WarmReady));
                }
                other => other,
            };
            let stats =
                complete_stats_from_optional_partial(conn, namespace, effective_egress, partial_hit)?;
            try_insert_validated(conn, lookup, &stats);
            return Ok((stats, true, PathStatsCacheState::ColdComplete));
        }
        CacheLookupState::Shared { key, .. } => {
            if let Some(hit) = conn.path_stats_cache().get(key) {
                if hit.symbol_df_ready {
                    return Ok((hit, true, PathStatsCacheState::WarmReady));
                }
                conn.trigger_path_stats_warmup(namespace, effective_egress);
                return Ok((hit, false, PathStatsCacheState::WarmPartial));
            }
        }
    }

    let path_only = match compute_workspace_path_index_only(conn, namespace, effective_egress) {
        Ok(s) => s,
        Err(err) => {
            if is_sqlite_interrupted_or_busy(&err) {
                conn.trigger_path_stats_warmup(namespace, effective_egress);
            }
            return Err(err);
        }
    };
    if path_only.symbol_df_ready {
        let stats = Arc::new(path_only);
        try_insert_validated(conn, lookup, &stats);
        return Ok((stats, true, PathStatsCacheState::ColdComplete));
    }

    let rem = outer_deadline.saturating_duration_since(Instant::now());
    if !conn.is_path_stats_warmup_in_flight(namespace, effective_egress)
        && rem >= INLINE_SYMBOL_DF_MIN_REMAINING
    {
        let slice = (rem / 5).min(INLINE_SYMBOL_DF_MAX_SLICE);
        let sym_res = {
            let inner_deadline = Instant::now()
                .checked_add(slice)
                .map_or(outer_deadline, |d| d.min(outer_deadline));
            let _inner_guard = outer_guard.install_inner(inner_deadline);
            compute_ubiquitous_symbol_tokens(conn, namespace, effective_egress)
        };
        match sym_res {
            Ok(ubiq_syms) => {
                let full = Arc::new(WorkspacePathStats {
                    ubiquitous_symbol_tokens: ubiq_syms,
                    symbol_df_ready: true,
                    ..path_only
                });
                try_insert_validated(conn, lookup, &full);
                return Ok((full, true, PathStatsCacheState::ColdComplete));
            }
            Err(err) if is_sqlite_interrupted_or_busy(&err) => {
                let partial = Arc::new(path_only);
                try_insert_validated(conn, lookup, &partial);
                conn.trigger_path_stats_warmup(namespace, effective_egress);
                return Ok((partial, false, PathStatsCacheState::ColdPartial));
            }
            Err(err) => return Err(err),
        }
    }

    let partial = Arc::new(path_only);
    try_insert_validated(conn, lookup, &partial);
    conn.trigger_path_stats_warmup(namespace, effective_egress);
    Ok((partial, false, PathStatsCacheState::ColdPartial))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::code_search::search_code_symbols_for_paths_pooled;
    use crate::db::{SqlitePool, upsert_scip_symbol_for_namespace};
    use crate::schema::{ScipSymbol, Sensitivity};

    fn seed_def(
        conn: &Connection,
        ns: &str,
        file_path: &str,
        display_name: &str,
        sensitivity: Sensitivity,
    ) {
        upsert_scip_symbol_for_namespace(
            conn,
            ns,
            sensitivity,
            &ScipSymbol {
                file_path: file_path.to_string(),
                symbol: format!("rust-analyzer cargo app 1.0.0 {file_path}/{display_name}()."),
                kind: "Function".to_string(),
                display_name: display_name.to_string(),
                doc_summary: Some(format!("Handles {display_name}")),
            },
        )
        .expect("upsert scip symbol");
    }

    #[test]
    fn symbol_df_uses_covering_index_isolates_egress_and_filters_generic_prose_only() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:sym-df-test";

        // 1. Verify EXPLAIN QUERY PLAN uses COVERING INDEX idx_scip_sym_def_df in both egress modes.
        for (label, sql) in [
            ("strictly_local", SELECT_DEF_DISPLAY_NAMES_STRICTLY_LOCAL_SQL),
            ("cloud_llm", SELECT_DEF_DISPLAY_NAMES_CLOUD_LLM_SQL),
        ] {
            let explain_sql = format!("EXPLAIN QUERY PLAN {sql}");
            let mut stmt = conn.prepare(&explain_sql).expect("explain prepare");
            let details: Vec<String> = stmt
                .query_map(params![ns], |r| r.get::<_, String>(3))
                .expect("explain query")
                .collect::<rusqlite::Result<Vec<_>>>()
                .expect("explain collect");
            assert!(
                details.iter().any(|d| d.contains("COVERING INDEX idx_scip_sym_def_df")),
                "{label} query must use COVERING INDEX idx_scip_sym_def_df, got {details:?}"
            );
        }

        // 2. Seed >= 200 public definitions across 30 files with cross-cutting generic verbs/nouns
        //    (verify/policy/parse/path/handle/error/check/config) and concentrated domain symbols.
        let generic_names = [
            "verify_policy_error",
            "parse_path_config",
            "handle_error_check",
            "check_config_path",
            "verify_path_policy",
            "parse_error_config",
            "handle_policy_check",
        ];
        for file_idx in 0..30usize {
            let fp = format!("src/mod_{file_idx:02}/handler.rs");
            for (g_idx, base) in generic_names.iter().enumerate() {
                seed_def(
                    &conn,
                    ns,
                    &fp,
                    &format!("{base}_{file_idx}_{g_idx}"),
                    Sensitivity::Public,
                );
            }
        }
        // Seed local_only symbols carrying `vault` across 20 files to verify egress isolation.
        for file_idx in 0..20usize {
            seed_def(
                &conn,
                ns,
                &format!("private/vault_{file_idx:02}.rs"),
                &format!("rotate_vault_key_{file_idx}"),
                Sensitivity::LocalOnly,
            );
        }
        // Seed specific target definitions + exact `parse_path`.
        seed_def(
            &conn,
            ns,
            "src/grants/lock.rs",
            "verify_policy_lock_nofollow",
            Sensitivity::Public,
        );
        seed_def(
            &conn,
            ns,
            "src/paths/parser.rs",
            "parse_path",
            Sensitivity::Public,
        );
        seed_def(
            &conn,
            ns,
            "src/billing/webhook.ts",
            "verifyStripeWebhookSignature",
            Sensitivity::Public,
        );
        // Derived `[Type]` impl prefix must NOT inflate `sqlite`/`pool` into ubiquitous tokens.
        for i in 0..20usize {
            seed_def(
                &conn,
                ns,
                &format!("src/mod_{i:02}/handler.rs"),
                &format!("[SqlitePool]method_{i}"),
                Sensitivity::Public,
            );
        }

        let cloud_stats = compute_workspace_path_stats(&conn, ns, "cloud_llm").expect("cloud stats");
        for tok in ["verify", "policy", "parse", "path", "handle", "error", "check", "config"] {
            assert!(
                cloud_stats.ubiquitous_symbol_tokens.contains(tok),
                "expected `{tok}` in ubiquitous_symbol_tokens: {:?}",
                cloud_stats.ubiquitous_symbol_tokens
            );
        }
        for specific in ["lock", "nofollow", "stripe", "webhook", "signature", "sqlite", "pool"] {
            assert!(
                !cloud_stats.ubiquitous_symbol_tokens.contains(specific),
                "specific/impl token `{specific}` must NOT be marked ubiquitous"
            );
        }
        assert!(
            !cloud_stats.ubiquitous_symbol_tokens.contains("vault"),
            "cloud_llm symbol DF must never see local_only `vault` symbols"
        );
        let local_stats =
            compute_workspace_path_stats(&conn, ns, "strictly_local").expect("local stats");
        assert!(
            local_stats.ubiquitous_symbol_tokens.contains("vault"),
            "strictly_local symbol DF should see local_only cross-cutting tokens"
        );

        // 3. Pure-generic verb+noun prose must abstain with 0 SCIP hits.
        let generic_hits = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "verify the policy error path in our config check",
            &[],
            8,
        )
        .expect("generic prose");
        assert!(
            generic_hits.is_empty(),
            "generic verb+noun prose must abstain on large repo, got {:?}",
            generic_hits.iter().map(|h| &h.display_name).collect::<Vec<_>>()
        );

        // 4. Domain-anchored prose, `policy.lock.json`, exact `snake_case`, and short 2-word
        //    `"parse path"` must all still recall cleanly.
        let lock_prose = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "how do we verify policy lock?",
            &[],
            8,
        )
        .expect("lock prose");
        assert!(
            lock_prose
                .iter()
                .any(|h| h.display_name == "verify_policy_lock_nofollow"),
            "domain-anchored prose must recall verify_policy_lock_nofollow: {:?}",
            lock_prose.iter().map(|h| &h.display_name).collect::<Vec<_>>()
        );

        let dotted = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "check policy.lock.json enforcement",
            &[],
            8,
        )
        .expect("dotted");
        assert!(
            dotted
                .iter()
                .any(|h| h.display_name == "verify_policy_lock_nofollow"),
            "policy.lock.json must recall verify_policy_lock_nofollow: {:?}",
            dotted.iter().map(|h| &h.display_name).collect::<Vec<_>>()
        );

        let exact_short = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "parse path",
            &[],
            8,
        )
        .expect("parse path");
        assert!(
            exact_short.iter().any(|h| h.display_name == "parse_path"),
            "2-word exact own-ident query `parse path` must still recall parse_path: {:?}",
            exact_short.iter().map(|h| &h.display_name).collect::<Vec<_>>()
        );

        let ts_camel = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "how does stripe webhook signature verification work?",
            &[],
            8,
        )
        .expect("ts camel");
        assert!(
            ts_camel
                .iter()
                .any(|h| h.display_name == "verifyStripeWebhookSignature"),
            "CamelCase TS symbol must recall: {:?}",
            ts_camel.iter().map(|h| &h.display_name).collect::<Vec<_>>()
        );

        // 5. Short 2-word generic query `"verify policy"` must abstain on multi-segment
        //    `verify_policy_lock_nofollow` (not an exact full own-ident match).
        let short_generic = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "verify policy",
            &[],
            8,
        )
        .expect("verify policy");
        assert!(
            !short_generic
                .iter()
                .any(|h| h.display_name == "verify_policy_lock_nofollow"),
            "2-word generic query `verify policy` must not match verify_policy_lock_nofollow: {:?}",
            short_generic
                .iter()
                .map(|h| &h.display_name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn symbol_df_excludes_inline_tests_locals_impls_and_honors_small_repo_floor() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-inline-tests-floor";

        // Verify legacy `idx_scip_sym_def_df` without `/tests/` / `symbol` is upgraded cleanly.
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_scip_sym_def_df;
             CREATE INDEX idx_scip_sym_def_df
                 ON scip_symbols(namespace, sensitivity, kind, file_path, display_name)
                 WHERE kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable');",
        )
        .expect("seed legacy index");
        crate::db::code_migrations::ensure_scip_symbol_indexes(&conn)
            .expect("upgrade def_df index");
        let idx_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_scip_sym_def_df'",
                [],
                |r| r.get(0),
            )
            .expect("idx sql");
        assert!(
            idx_sql.contains("'/tests/'") && idx_sql.contains(", symbol)"),
            "legacy index must be upgraded in place: {idx_sql}"
        );

        // Seed 30 production files with 5 prod defs each (150 < 200 floor) PLUS 5 inline `tests`
        // defs, 1 `h11_tests` inline test def, 1 `local ` row, and 1 `/impl#[...]` row per file.
        let seed_sym = |fp: &str, sym: &str, dn: &str| {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: "Function".to_string(),
                    display_name: dn.to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed sym");
        };
        for f in 0..30usize {
            let fp = format!("src/mod_{f:02}.rs");
            for d in 0..5usize {
                seed_sym(
                    &fp,
                    &format!("rust-analyzer cargo app 1.0 mod_{f:02}/prod_alpha_{d}()."),
                    &format!("prod_alpha_{d}"),
                );
            }
            for t in 0..5usize {
                seed_sym(
                    &fp,
                    &format!(
                        "rust-analyzer cargo app 1.0 mod_{f:02}/tests/test_rejects_invalid_token_{t}()."
                    ),
                    &format!("test_rejects_invalid_token_{t}"),
                );
            }
            seed_sym(
                &fp,
                &format!("rust-analyzer cargo app 1.0 mod_{f:02}/h11_tests/rejects_invalid_token()."),
                "rejects_invalid_token",
            );
            seed_sym(&fp, &format!("local {f}_closure"), "local_rejects_token");
            seed_sym(
                &fp,
                &format!("rust-analyzer cargo app 1.0 mod_{f:02}/impl#[TokenGuard]"),
                "impl_token_guard",
            );
        }

        let stats = compute_workspace_path_stats(&conn, ns, "strictly_local").expect("stats");
        assert!(
            stats.ubiquitous_symbol_tokens.is_empty(),
            "inline /tests/, local, and /impl#[...] rows must not trip the 200-def floor or pollute DF: {:?}",
            stats.ubiquitous_symbol_tokens
        );
    }

    #[test]
    fn interned_df_tokenizer_matches_reference_unicode_and_deduplicates_per_symbol_row() {
        let cases = [
            "execute_hybrid_recall",
            "HTTPServer",
            "OAuth2Client",
            "v2Api",
            "v319_check",
            "oauth2",
            "Abc",
            "[DecisionHead] score_node",
            "foo_foo_bar",
            "x\u{0130}a",
            "\u{0130}a",
            "\u{039f}\u{0394}\u{03a5}\u{03a3}\u{03a3}\u{0395}\u{03a5}\u{03a3}",
            "M\u{00fc}ller_handle",
            "\u{65e5}\u{672c}\u{8a9e}_fn",
        ];
        let mut chars_buf = Vec::new();
        let mut lower_buf = String::new();
        for input in cases {
            let expected: HashSet<String> =
                crate::scip_prune::extract_display_name_tokens_for_df(input)
                    .into_iter()
                    .collect();
            let mut actual: HashSet<String> = HashSet::new();
            crate::scip_prune::for_each_display_name_token_for_df(
                input,
                &mut chars_buf,
                &mut lower_buf,
                |tok| {
                    actual.insert(tok.to_owned());
                },
            );
            assert_eq!(
                actual, expected,
                "token set mismatch for display_name={input:?}"
            );
        }

        // Verify Turkish dotted-I normalization (stripping combining U+0307) and length bounds.
        let mut turkish_clean = HashSet::new();
        crate::scip_prune::for_each_display_name_token_for_df(
            "x\u{0130}ab",
            &mut chars_buf,
            &mut lower_buf,
            |tok| {
                turkish_clean.insert(tok.to_owned());
            },
        );
        assert_eq!(turkish_clean, HashSet::from(["iab".to_string()]));

        let mut short_after_dotted_i = HashSet::new();
        crate::scip_prune::for_each_display_name_token_for_df(
            "x\u{0130}a",
            &mut chars_buf,
            &mut lower_buf,
            |tok| {
                short_after_dotted_i.insert(tok.to_owned());
            },
        );
        assert!(
            short_after_dotted_i.is_empty(),
            "segment reducing to 2 chars after U+0307 strip must stay below MIN_CHARS=3: {short_after_dotted_i:?}"
        );

        let mut two_char_turkish = HashSet::new();
        crate::scip_prune::for_each_display_name_token_for_df(
            "\u{0130}a",
            &mut chars_buf,
            &mut lower_buf,
            |tok| {
                two_char_turkish.insert(tok.to_owned());
            },
        );
        assert!(
            two_char_turkish.is_empty(),
            "2-char segment must be rejected before lowercasing: {two_char_turkish:?}"
        );

        let mut greek_sigma = HashSet::new();
        crate::scip_prune::for_each_display_name_token_for_df(
            "\u{039f}\u{0394}\u{03a5}\u{03a3}\u{03a3}\u{0395}\u{03a5}\u{03a3}",
            &mut chars_buf,
            &mut lower_buf,
            |tok| {
                greek_sigma.insert(tok.to_owned());
            },
        );
        assert_eq!(
            greek_sigma,
            HashSet::from(["\u{03bf}\u{03b4}\u{03c5}\u{03c3}\u{03c3}\u{03b5}\u{03c5}\u{03c2}".to_string()])
        );

        // Verify repeated tokens within one symbol (`foo_foo_bar`) count once per symbol row
        // and that rows emitting 0 tokens do not increment `total_def_files` or `total_def_symbols`.
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");

        // 24 real files * 10 defs = 240 defs, plus 10 files with only <3-char names -> must stay < 25 files.
        let ns_zero_tok = "ws:zero-tok-floor";
        for f in 0..24usize {
            let fp = format!("src/real_{f:02}.rs");
            for d in 0..10usize {
                seed_def(&conn, ns_zero_tok, &fp, &format!("common_alpha_{d}"), Sensitivity::Public);
            }
        }
        for f in 0..10usize {
            let fp = format!("src/tiny_{f:02}.rs");
            seed_def(&conn, ns_zero_tok, &fp, "ab", Sensitivity::Public);
            seed_def(&conn, ns_zero_tok, &fp, "\u{0130}a", Sensitivity::Public);
        }
        let zero_stats = compute_workspace_path_stats(&conn, ns_zero_tok, "cloud_llm").expect("zero stats");
        assert!(
            zero_stats.ubiquitous_symbol_tokens.is_empty(),
            "zero-token rows must not inflate total_def_files above floor: {:?}",
            zero_stats.ubiquitous_symbol_tokens
        );

        // 25 files * 7 defs = 175 defs + 24 valid defs = 199 defs + 50 zero-token defs -> must stay < 200 defs.
        let ns_sym_floor = "ws:sym-count-floor";
        for f in 0..25usize {
            let fp = format!("src/mod_{f:02}.rs");
            let valid_count = if f == 24 { 7 } else { 8 };
            for d in 0..valid_count {
                seed_def(&conn, ns_sym_floor, &fp, &format!("shared_token_{d}"), Sensitivity::Public);
            }
            seed_def(&conn, ns_sym_floor, &fp, "xy", Sensitivity::Public);
            seed_def(&conn, ns_sym_floor, &fp, "ab", Sensitivity::Public);
        }
        let sym_floor_stats = compute_workspace_path_stats(&conn, ns_sym_floor, "cloud_llm").expect("sym floor");
        assert!(
            sym_floor_stats.ubiquitous_symbol_tokens.is_empty(),
            "zero-token rows must not inflate total_def_symbols above 200 floor: {:?}",
            sym_floor_stats.ubiquitous_symbol_tokens
        );

        // Repeated token in one display_name (`dup_dup_dup`) across 14 files = sym_df 14 (< 15 threshold).
        let ns_dedup = "ws:row-dedup";
        for f in 0..25usize {
            let fp = format!("src/dedup_{f:02}.rs");
            for d in 0..8usize {
                seed_def(&conn, ns_dedup, &fp, &format!("base_item_{f}_{d}"), Sensitivity::Public);
            }
            if f < 14 {
                seed_def(&conn, ns_dedup, &fp, "dup_dup_dup", Sensitivity::Public);
            }
        }
        let dedup_14 = compute_workspace_path_stats(&conn, ns_dedup, "cloud_llm").expect("dedup 14");
        assert!(
            !dedup_14.ubiquitous_symbol_tokens.contains("dup"),
            "repeated token inside a single symbol must only count once per definition"
        );
        seed_def(&conn, ns_dedup, "src/dedup_14.rs", "dup_dup_dup", Sensitivity::Public);
        let dedup_15 = compute_workspace_path_stats(&conn, ns_dedup, "cloud_llm").expect("dedup 15");
        assert!(
            dedup_15.ubiquitous_symbol_tokens.contains("dup"),
            "15th distinct symbol containing `dup` should cross the ubiquitous threshold"
        );
    }

    #[test]
    fn indexed_commit_sha_loads_fails_open_on_legacy_schema_and_propagates_interrupt() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:meta-sha-test";

        // Missing scip_meta row fails open to None.
        let before = compute_workspace_path_index_only(&conn, ns, "cloud_llm").expect("before");
        assert_eq!(before.indexed_commit_sha, None);

        // Populated scip_meta row is cached in path-only stats and preserved across partial upgrade.
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        crate::db::code_search_store::upsert_scip_meta_for_namespace(
            &conn,
            ns,
            "0.4.0",
            sha,
            "2026-12-27T00:00:00Z",
        )
        .expect("upsert meta");
        let partial = Arc::new(
            compute_workspace_path_index_only(&conn, ns, "cloud_llm").expect("partial with meta"),
        );
        assert_eq!(partial.indexed_commit_sha.as_deref(), Some(sha));
        let upgraded = complete_stats_from_optional_partial(&conn, ns, "cloud_llm", Some(partial))
            .expect("upgrade partial");
        assert_eq!(upgraded.indexed_commit_sha.as_deref(), Some(sha));

        // Legacy DB missing scip_meta table fails open to Ok(None).
        let raw_no_table = Connection::open_in_memory().expect("raw mem");
        assert_eq!(
            load_indexed_commit_sha_fail_open(&raw_no_table, ns).expect("no table fail open"),
            None
        );

        // Legacy singleton scip_meta lacking `namespace` column fails open without cross-ns leak.
        raw_no_table
            .execute_batch(
                "CREATE TABLE scip_meta (id INTEGER PRIMARY KEY, commit_sha TEXT);
                 INSERT INTO scip_meta (id, commit_sha) VALUES (1, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');",
            )
            .expect("create legacy scip_meta");
        assert_eq!(
            load_indexed_commit_sha_fail_open(&raw_no_table, ns).expect("no column fail open"),
            None
        );

        // Expired deadline guard triggers SQLITE_INTERRUPT which must propagate, never poison None.
        let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let _guard = SqliteDeadlineGuard::install(&conn, Some(expired));
        // Force enough VM steps via recursive query or direct progress handler trigger; verify
        // explicit interrupt error classification does not get swallowed into Ok(None).
        conn.progress_handler(1, Some(|| true));
        let err = load_indexed_commit_sha_fail_open(&conn, ns)
            .expect_err("interrupted scip_meta lookup must return Err");
        assert!(is_sqlite_interrupted_or_busy(&err));
        conn.progress_handler(0, None::<fn() -> bool>);
    }
}
