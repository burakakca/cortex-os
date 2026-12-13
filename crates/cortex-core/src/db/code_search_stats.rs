//! Pool-cached workspace SCIP path-segment and definition `display_name` DF statistics over
//! covering indexes (`idx_scip_sym_ns_sens` and partial covering `idx_scip_sym_def_df`).

#![forbid(unsafe_code)]

use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Small-repo floor below which `ubiquitous_symbol_tokens` stays empty so compact workspaces and
/// test fixtures never experience false suppression on concentrated domain subsystems.
const MIN_SYMBOL_DF_DEF_SYMBOLS: usize = 200;
const MIN_SYMBOL_DF_DEF_FILES: usize = 25;
const MIN_SYMBOL_DF_UBIQUITOUS_FILES: usize = 10;
const MIN_SYMBOL_DF_UBIQUITOUS_SYMBOLS: usize = 15;
const SYMBOL_DF_UBIQUITOUS_FILE_PCT: usize = 8;

#[derive(Debug)]
pub(crate) struct WorkspacePathStats {
    pub(crate) ubiquitous_path_tokens: HashSet<String>,
    pub(crate) ubiquitous_symbol_tokens: HashSet<String>,
    pub(crate) indexed_paths_lower: Vec<String>,
    pub(crate) indexed_paths_raw_by_lower: HashMap<String, Vec<String>>,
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
       AND NOT (instr(symbol, '/impl#[') > 0 AND substr(symbol, length(symbol), 1) = ']')";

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
       AND NOT (instr(symbol, '/impl#[') > 0 AND substr(symbol, length(symbol), 1) = ']')";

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
    let mut sym_df: HashMap<String, usize> = HashMap::new();
    let mut file_tokens: HashMap<String, HashSet<String>> = HashMap::new();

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
        let toks = crate::scip_prune::extract_display_name_tokens_for_df(display_name);
        if toks.is_empty() {
            continue;
        }
        total_def_symbols += 1;
        let seen_in_file = if let Some(existing) = file_tokens.get_mut(file_path) {
            existing
        } else {
            file_tokens.entry(file_path.to_string()).or_default()
        };
        for tok in toks {
            *sym_df.entry(tok.clone()).or_insert(0) += 1;
            seen_in_file.insert(tok);
        }
    }

    let total_def_files = file_tokens.len();
    if total_def_symbols < MIN_SYMBOL_DF_DEF_SYMBOLS || total_def_files < MIN_SYMBOL_DF_DEF_FILES {
        return Ok(HashSet::new());
    }

    let mut file_df: HashMap<String, usize> = HashMap::with_capacity(sym_df.len());
    for toks in file_tokens.into_values() {
        for tok in toks {
            *file_df.entry(tok).or_insert(0) += 1;
        }
    }

    let ubiquitous = file_df
        .into_iter()
        .filter(|(tok, f_df)| {
            *f_df >= MIN_SYMBOL_DF_UBIQUITOUS_FILES
                && *f_df * 100 >= total_def_files * SYMBOL_DF_UBIQUITOUS_FILE_PCT
                && sym_df.get(tok).copied().unwrap_or(0) >= MIN_SYMBOL_DF_UBIQUITOUS_SYMBOLS
        })
        .map(|(tok, _)| tok)
        .collect();
    Ok(ubiquitous)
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
    let ubiquitous_symbol_tokens = if total < MIN_SYMBOL_DF_DEF_FILES {
        HashSet::new()
    } else {
        compute_ubiquitous_symbol_tokens(conn, namespace, effective_egress)?
    };
    Ok(WorkspacePathStats {
        ubiquitous_path_tokens,
        ubiquitous_symbol_tokens,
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
) -> rusqlite::Result<Arc<WorkspacePathStats>> {
    let effective_egress = normalize_retrieval_egress(egress_mode);
    if !conn.tracks_write_epoch() || conn.is_in_memory() {
        return Ok(Arc::new(compute_workspace_path_stats(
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
        return Ok(Arc::new(compute_workspace_path_stats(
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
    let stats = Arc::new(compute_workspace_path_stats(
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
        conn.path_stats_cache().insert(key, Arc::clone(&stats));
    }
    Ok(stats)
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
}
