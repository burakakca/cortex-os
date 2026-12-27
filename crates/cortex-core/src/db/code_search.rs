//! `cortex_code.sqlite` SCIP symbol storage, `scip_symbols_fts` (`FTS5 unicode61`) index,
//! and sub-`15 ms` symbol + 1-hop relationship search (`D3`, `RISK-S06`).

#![forbid(unsafe_code)]

use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

pub use crate::db::code_search_store::{
    CodeDbCacheStamp, CodeDbTimeoutCause, PathStatsCacheState, SCIP_SYMBOLS_FTS_DDL,
    ScipMetaRecord, bump_code_db_write_epoch, ensure_scip_symbols_fts, get_scip_meta_for_namespace,
    query_code_db_cache_stamp, query_code_db_cache_stamp_for_pool,
    upsert_scip_meta_for_namespace, upsert_scip_relationship,
    upsert_scip_relationship_for_namespace, upsert_scip_symbol, upsert_scip_symbol_for_namespace,
};

/// Threshold above which `search_code_symbols` strictly avoids `LIKE '%tok%'` fallback scans.
pub(super) const SMALL_REPO_LIKE_FALLBACK_MAX_ROWS: i64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeContextSymbolHit {
    pub file_path: String,
    pub symbol: String,
    pub kind: String,
    pub display_name: String,
    pub doc_summary: Option<String>,
    pub outgoing_relations: Vec<String>,
}

#[derive(Clone, Copy)]
pub(crate) struct CodeSearchQueryOpts<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) effective_egress: &'a str,
    pub(crate) raw_query: &'a str,
    pub(crate) active_paths: &'a [String],
    pub(crate) limit: usize,
    pub(crate) workspace_head_sha: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CandidateFilterMode {
    Standard,
    ExplicitSymbolOnly { allow_reference: bool },
    StrictUnindexedProse,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CandidateAppendOpts {
    pub(super) group: TargetGroup,
    pub(super) max_add: usize,
    pub(super) filter_mode: CandidateFilterMode,
    pub(super) enforce_active_prose_guard: bool,
}

pub(super) struct CodeSearchCtx<'a> {
    pub(super) namespace: &'a str,
    pub(super) effective_egress: &'a str,
    pub(super) sql_candidate_cap: usize,
    pub(super) norm_active: &'a [String],
    pub(super) spec: &'a crate::scip_prune::CodeSearchQuerySpec,
    pub(super) path_stats: &'a super::code_search_paths::WorkspacePathStats,
}

/// Returns `true` when `(symbol, display_name)` is a synthetic Rust root-`crate` placeholder
/// emitted by `rust-analyzer` or `scip-rust`, preserving real non-Rust symbols named `Crate` /
/// `crate` (e.g. TypeScript `class Crate`, Python `def crate`, Go `type Crate`).
pub(super) fn is_synthetic_rust_crate_placeholder(symbol: &str, display_name: &str) -> bool {
    display_name.eq_ignore_ascii_case("crate")
        && (symbol.starts_with("rust-analyzer ") || symbol.starts_with("scip-rust "))
}

pub(super) fn is_valid_scip_candidate_row(
    symbol: &str,
    kind: &str,
    display_name: &str,
    allow_reference: bool,
) -> bool {
    !display_name.trim().is_empty()
        && !is_synthetic_rust_crate_placeholder(symbol, display_name)
        && !crate::scip_prune::is_synthetic_rust_slice_impl_symbol(symbol, display_name, kind)
        && (allow_reference || !kind.eq_ignore_ascii_case("Reference"))
}

fn candidate_matches_filter_mode(
    mode: CandidateFilterMode,
    ctx: &CodeSearchCtx<'_>,
    file_path: &str,
    symbol: &str,
    kind: &str,
    display_name: &str,
    enforce_active_prose_guard: bool,
) -> bool {
    match mode {
        CandidateFilterMode::Standard => {
            let allow_reference = !ctx.spec.primary_code_tokens.is_empty();
            if !is_valid_scip_candidate_row(symbol, kind, display_name, allow_reference) {
                return false;
            }
            if !ctx.spec.candidate_passes_with_stats(
                file_path,
                symbol,
                display_name,
                &ctx.path_stats.ubiquitous_path_tokens,
                &ctx.path_stats.ubiquitous_symbol_tokens,
            ) {
                return false;
            }
            !(enforce_active_prose_guard
                && !ctx.norm_active.is_empty()
                && ctx.spec.ws_word_count >= 4
                && !ctx.spec.is_mixed_long_prompt
                && !ctx.spec.is_multiword_non_code_prose
                && active_path_boost_rank(file_path, ctx.norm_active) > 0
                && !ctx.spec.passes_prose_coherence_with_symbol_df(
                    file_path,
                    symbol,
                    display_name,
                    &ctx.path_stats.ubiquitous_path_tokens,
                    &ctx.path_stats.ubiquitous_symbol_tokens,
                ))
        }
        CandidateFilterMode::ExplicitSymbolOnly { allow_reference } => {
            is_valid_scip_candidate_row(symbol, kind, display_name, allow_reference)
                && ctx
                    .spec
                    .passes_test_symbol_guard(file_path, symbol, display_name)
                && ctx.spec.explicitly_names_symbol(symbol, display_name)
        }
        CandidateFilterMode::StrictUnindexedProse => {
            is_valid_scip_candidate_row(symbol, kind, display_name, false)
                && ctx.spec.passes_strict_unindexed_prose_coherence(
                    file_path,
                    symbol,
                    display_name,
                    &ctx.path_stats.ubiquitous_path_tokens,
                    &ctx.path_stats.ubiquitous_symbol_tokens,
                )
        }
    }
}

pub(super) fn append_candidate_rows(
    rows: Vec<RawSymbolRow>,
    ctx: &CodeSearchCtx<'_>,
    opts: CandidateAppendOpts,
    collector: &mut CandidateCollector,
) -> usize {
    const PER_FILE_COLLECT_SOFT_CAP: usize = 4;
    let mut added = 0usize;
    let mut per_file_added: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut overflow: Vec<RawSymbolRow> = Vec::new();
    for (file_path, symbol, kind, display_name, doc_summary) in rows {
        if added >= opts.max_add {
            break;
        }
        if !candidate_matches_filter_mode(
            opts.filter_mode,
            ctx,
            &file_path,
            &symbol,
            &kind,
            &display_name,
            opts.enforce_active_prose_guard,
        ) {
            continue;
        }
        let norm_fp = crate::util::lower_token(&normalize_rel_path(&file_path));
        let is_explicit = ctx.spec.explicitly_names_symbol(&symbol, &display_name);
        if !is_explicit
            && per_file_added.get(&norm_fp).copied().unwrap_or(0) >= PER_FILE_COLLECT_SOFT_CAP
        {
            overflow.push((file_path, symbol, kind, display_name, doc_summary));
            continue;
        }
        if collector.push_unique(
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            opts.group,
        ) {
            *per_file_added.entry(norm_fp).or_insert(0) += 1;
            added += 1;
        }
    }
    for (file_path, symbol, kind, display_name, doc_summary) in overflow {
        if added >= opts.max_add {
            break;
        }
        if collector.push_unique(
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            opts.group,
        ) {
            added += 1;
        }
    }
    added
}

pub(super) fn run_fts_candidates(
    stmt: &mut rusqlite::Statement<'_>,
    fts_expr: &str,
    ctx: &CodeSearchCtx<'_>,
    opts: CandidateAppendOpts,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<usize> {
    if opts.max_add == 0 {
        return Ok(0);
    }
    let fetch_cap = effective_sql_fetch_cap(ctx, opts.max_add, collector.seen_len());
    let rows = stmt
        .query_map(
            params![fts_expr, ctx.namespace, ctx.effective_egress, fetch_cap],
            read_symbol_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(append_candidate_rows(rows, ctx, opts, collector))
}

pub use super::code_search_paths::lookup_scip_symbol_exact_or_query;
use super::code_search_paths::{
    RawSymbolRow, active_path_boost_rank, collect_explicit_path_candidates,
    compute_workspace_path_stats, effective_sql_fetch_cap, normalize_rel_path,
    query_symbols_for_indexed_active_paths, read_symbol_row, run_like_fallback_if_eligible,
    run_reference_exact_lookup, run_secondary_prose_fts,
};
use super::code_search_rank::{
    CandidateCollector, TargetGroup, build_combined_fts5_query, build_fts5_and_pair_query,
    hydrate_ranked_hits, rank_and_interleave_candidates,
};

/// Fast (`<= 15 ms` sub-budget) namespace-, egress-, `active_paths`-, polyglot kind-priority-, and
/// multi-topic compound-target-aware SCIP symbol + deferred 1-hop relationship lookup on
/// `cortex_code.sqlite`.
pub fn search_code_symbols_for_paths(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    active_paths: &[String],
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    search_code_symbols_for_paths_with_head(
        conn,
        namespace,
        egress_mode,
        raw_query,
        active_paths,
        None,
        limit,
    )
}

/// Workspace-`HEAD`-aware variant of [`search_code_symbols_for_paths`] that tightens SCIP lookup
/// to exact symbols and unambiguous indexed paths whenever `scip_meta.commit_sha` lags behind
/// `workspace_head_sha`, failing open when either commit SHA is unavailable.
pub fn search_code_symbols_for_paths_with_head(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    active_paths: &[String],
    workspace_head_sha: Option<&str>,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let path_stats = compute_workspace_path_stats(conn, namespace, effective_egress)?;
    search_code_symbols_for_paths_with_stats(
        conn,
        CodeSearchQueryOpts {
            namespace,
            effective_egress,
            raw_query,
            active_paths,
            limit,
            workspace_head_sha,
        },
        &path_stats,
    )
}

/// Pool-cached variant of [`search_code_symbols_for_paths`] reusing the pool's `WorkspacePathStats`
/// cache so repeated recalls and prose-path resolution perform zero duplicate `scip_symbols` path scans.
pub fn search_code_symbols_for_paths_pooled(
    conn: &crate::db::PooledConnection,
    namespace: &str,
    egress_mode: &str,
    raw_query: &str,
    active_paths: &[String],
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    search_code_symbols_for_paths_pooled_budgeted(
        conn,
        namespace,
        egress_mode,
        raw_query,
        active_paths,
        limit,
        None,
    )
    .map(|(hits, _)| hits)
}

/// Deadline-bounded pool-cached SCIP symbol search returning `(hits, timed_out)`.
///
/// Installs a synchronous SQLite `progress_handler` cleared unconditionally on scope exit and
/// fails soft on `SQLITE_INTERRUPT` or transient `SQLITE_BUSY`/`SQLITE_LOCKED` contention while
/// still propagating database corruption and unexpected SQLite errors. Callers MUST NOT cache
/// responses when `timed_out == true`.
pub fn search_code_symbols_for_paths_pooled_budgeted(
    conn: &crate::db::PooledConnection, namespace: &str, egress_mode: &str, raw_query: &str,
    active_paths: &[String], limit: usize, deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<(Vec<CodeContextSymbolHit>, bool)> {
    search_code_symbols_for_paths_pooled_budgeted_detailed(
        conn, namespace, egress_mode, raw_query, active_paths, limit, deadline_opt,
    )
    .map(|(hits, cause, _, _)| (hits, cause.is_some()))
}

pub type BudgetedCodeSearchResult = (
    Vec<CodeContextSymbolHit>,
    Option<super::code_search_store::CodeDbTimeoutCause>,
    bool,
    Option<super::code_search_store::PathStatsCacheState>,
);

/// Detailed deadline-bounded pool-cached SCIP symbol search returning
/// `(hits, timeout_cause, stats_complete, path_stats_state)` so callers skip caching while
/// background DF warmup runs and distinguish cold path-stats misses from warm FTS5 slowness.
pub fn search_code_symbols_for_paths_pooled_budgeted_detailed(
    conn: &crate::db::PooledConnection, namespace: &str, egress_mode: &str, raw_query: &str,
    active_paths: &[String], limit: usize, deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<BudgetedCodeSearchResult> {
    search_code_symbols_for_paths_pooled_budgeted_with_opts(
        conn,
        CodeSearchQueryOpts {
            namespace,
            effective_egress: normalize_retrieval_egress(egress_mode),
            raw_query,
            active_paths,
            limit,
            workspace_head_sha: None,
        },
        deadline_opt,
    )
}

pub(crate) fn search_code_symbols_for_paths_pooled_budgeted_with_opts(
    conn: &crate::db::PooledConnection,
    opts: CodeSearchQueryOpts<'_>,
    deadline_opt: Option<std::time::Instant>,
) -> rusqlite::Result<BudgetedCodeSearchResult> {
    use super::code_search_store::{
        CodeDbTimeoutCause, PathStatsCacheState, is_sqlite_busy_or_locked, is_sqlite_interrupted,
    };
    if opts.limit == 0 {
        return Ok((Vec::new(), None, true, None));
    }
    if deadline_opt.is_some_and(|d| std::time::Instant::now() >= d) {
        return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedTimeout), false, None));
    }
    let deadline_guard =
        super::code_search_store::SqliteDeadlineGuard::install(conn, deadline_opt);
    let effective_egress = normalize_retrieval_egress(opts.effective_egress);
    let stats_res = match deadline_opt {
        Some(_) => super::code_search_stats::compute_workspace_path_stats_for_pool_budgeted(
            conn, opts.namespace, effective_egress, &deadline_guard,
        ),
        None => super::code_search_stats::compute_workspace_path_stats_for_pool_with_state(
            conn, opts.namespace, effective_egress,
        )
        .map(|(stats, state)| (stats, true, state)),
    };
    let (path_stats, stats_complete, cache_state) = match stats_res {
        Ok(triple) => triple,
        Err(err) if is_sqlite_interrupted(&err) => {
            return Ok((
                Vec::new(),
                Some(CodeDbTimeoutCause::PostEmbedTimeout),
                false,
                Some(PathStatsCacheState::ColdTimeout),
            ));
        }
        Err(err) if is_sqlite_busy_or_locked(&err) => {
            return Ok((Vec::new(), Some(CodeDbTimeoutCause::PostEmbedBusy), false, None));
        }
        Err(err) => return Err(err),
    };
    if deadline_opt.is_some_and(|d| std::time::Instant::now() >= d) {
        return Ok((
            Vec::new(),
            Some(CodeDbTimeoutCause::PostEmbedTimeout),
            false,
            Some(cache_state),
        ));
    }
    let normalized_opts = CodeSearchQueryOpts {
        effective_egress,
        ..opts
    };
    match search_code_symbols_for_paths_with_stats(conn, normalized_opts, &path_stats) {
        Ok(hits) => Ok((hits, None, stats_complete, Some(cache_state))),
        Err(err) if is_sqlite_interrupted(&err) => Ok((
            Vec::new(),
            Some(CodeDbTimeoutCause::PostEmbedTimeout),
            false,
            Some(cache_state),
        )),
        Err(err) if is_sqlite_busy_or_locked(&err) => Ok((
            Vec::new(),
            Some(CodeDbTimeoutCause::PostEmbedBusy),
            false,
            Some(cache_state),
        )),
        Err(err) => Err(err),
    }
}

const FTS_PRIMARY_SQL: &str =
    "SELECT s.file_path, s.symbol, s.kind, s.display_name, s.doc_summary
     FROM scip_symbols_fts f
     CROSS JOIN scip_symbols s ON s.rowid = f.rowid
     WHERE f.scip_symbols_fts MATCH ?1
       AND s.namespace = ?2
       AND (?3 = 'strictly_local' OR s.sensitivity != 'local_only')
       AND s.kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
       AND s.symbol NOT LIKE 'local %'
       AND s.symbol NOT LIKE '%/impl#[%]'
       AND s.symbol NOT LIKE '% impl#[%]'
       AND s.symbol NOT LIKE 'impl#[%]'
       AND NOT (lower(s.display_name) = 'crate'
         AND (s.symbol LIKE 'rust-analyzer %' OR s.symbol LIKE 'scip-rust %'))
     ORDER BY bm25(scip_symbols_fts, 1.0, 5.0, 1.5), s.rowid ASC
     LIMIT ?4";

struct Phase1Targets<'a> {
    primary_tokens: &'a [String],
    double_colon_pairs: &'a [(&'a str, &'a str)],
    extra_explicit_tokens: &'a [String],
}

fn run_phase1_primary_ident_search(
    stmt: &mut rusqlite::Statement<'_>,
    targets: &Phase1Targets<'_>,
    ctx: &CodeSearchCtx<'_>,
    scip_is_stale: bool,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    let filter_mode = if scip_is_stale {
        CandidateFilterMode::ExplicitSymbolOnly {
            allow_reference: false,
        }
    } else {
        CandidateFilterMode::Standard
    };
    let allow_prefix = |tok: &str| !scip_is_stale && ctx.spec.token_allows_prefix(tok);
    if targets.primary_tokens.len() >= 2 {
        let target_tokens = &targets.primary_tokens[..targets.primary_tokens.len().min(6)];
        let per_target_cap = (collect_cap / target_tokens.len()).clamp(4, 12);
        for (idx, tok) in target_tokens.iter().enumerate() {
            if let Some(expr) =
                build_combined_fts5_query(std::slice::from_ref(tok), allow_prefix)
            {
                run_fts_candidates(
                    stmt,
                    &expr,
                    ctx,
                    CandidateAppendOpts {
                        group: TargetGroup::PrimaryIdent(idx),
                        max_add: per_target_cap,
                        filter_mode,
                        enforce_active_prose_guard: false,
                    },
                    collector,
                )?;
            }
        }
    } else if !targets.primary_tokens.is_empty()
        && let Some(primary_expr) = build_combined_fts5_query(targets.primary_tokens, allow_prefix)
    {
        run_fts_candidates(
            stmt,
            &primary_expr,
            ctx,
            CandidateAppendOpts {
                group: TargetGroup::PrimaryIdent(0),
                max_add: collect_cap,
                filter_mode,
                enforce_active_prose_guard: false,
            },
            collector,
        )?;
    }

    let explicit_only = CandidateFilterMode::ExplicitSymbolOnly {
        allow_reference: false,
    };
    let dc_base = targets.primary_tokens.len();
    for (pair_idx, &(parent, leaf)) in targets.double_colon_pairs.iter().take(4).enumerate() {
        if collector.len() >= collect_cap {
            break;
        }
        if let Some(pair_expr) = build_fts5_and_pair_query(parent, leaf) {
            run_fts_candidates(
                stmt,
                &pair_expr,
                ctx,
                CandidateAppendOpts {
                    group: TargetGroup::PrimaryIdent(dc_base + pair_idx),
                    max_add: collect_cap.saturating_sub(collector.len()),
                    filter_mode: explicit_only,
                    enforce_active_prose_guard: false,
                },
                collector,
            )?;
        }
    }

    let extra_base = dc_base + targets.double_colon_pairs.len().min(4);
    for (extra_idx, tok) in targets.extra_explicit_tokens.iter().take(6).enumerate() {
        if collector.len() >= collect_cap {
            break;
        }
        if let Some(expr) = build_combined_fts5_query(std::slice::from_ref(tok), |_| false) {
            run_fts_candidates(
                stmt,
                &expr,
                ctx,
                CandidateAppendOpts {
                    group: TargetGroup::PrimaryIdent(extra_base + extra_idx),
                    max_add: collect_cap.saturating_sub(collector.len()),
                    filter_mode: explicit_only,
                    enforce_active_prose_guard: false,
                },
                collector,
            )?;
        }
    }
    Ok(())
}

fn run_explicit_defs_fallback(
    conn: &Connection,
    explicit_tokens: &[String],
    dc_pairs: &[(&str, &str)],
    ctx: &CodeSearchCtx<'_>,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    if (explicit_tokens.is_empty() && dc_pairs.is_empty()) || collector.len() >= collect_cap {
        return Ok(());
    }
    let mut fts_defs_stmt = conn.prepare_cached(super::code_search_rank::FTS_DEFS_FALLBACK_SQL)?;
    let opts = |max_add| CandidateAppendOpts {
        group: TargetGroup::General,
        max_add,
        filter_mode: CandidateFilterMode::ExplicitSymbolOnly {
            allow_reference: false,
        },
        enforce_active_prose_guard: false,
    };
    for &(parent, leaf) in dc_pairs.iter().take(4) {
        if collector.len() >= collect_cap {
            break;
        }
        if let Some(pair_expr) = build_fts5_and_pair_query(parent, leaf) {
            run_fts_candidates(
                &mut fts_defs_stmt,
                &pair_expr,
                ctx,
                opts(collect_cap.saturating_sub(collector.len())),
                collector,
            )?;
        }
    }
    if collector.len() < collect_cap
        && let Some(defs_expr) = build_combined_fts5_query(explicit_tokens, |_| false)
    {
        run_fts_candidates(
            &mut fts_defs_stmt,
            &defs_expr,
            ctx,
            opts(collect_cap.saturating_sub(collector.len())),
            collector,
        )?;
    }
    Ok(())
}

fn run_phase3_secondary_prose(
    stmt: &mut rusqlite::Statement<'_>,
    primary_fts_tokens: &[String],
    fts_tokens: &[String],
    ctx: &CodeSearchCtx<'_>,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    if ctx.spec.ws_word_count < 4 {
        return Ok(());
    }
    let covered_files_lower = collector.covered_files_lower();
    let secondary_tokens =
        ctx.spec
            .secondary_prose_tokens(primary_fts_tokens, &covered_files_lower, fts_tokens);
    let sec_fts_tokens: Vec<String> = if ctx.path_stats.symbol_df_ready
        && !ctx.path_stats.ubiquitous_symbol_tokens.is_empty()
    {
        secondary_tokens
            .iter()
            .filter(|tok| !ctx.path_stats.ubiquitous_symbol_tokens.contains(tok.as_str()))
            .cloned()
            .collect()
    } else {
        secondary_tokens.clone()
    };
    if secondary_tokens.len() >= 2
        && !sec_fts_tokens.is_empty()
        && let Some(sec_expr) = build_combined_fts5_query(&sec_fts_tokens, |_| false)
    {
        let secondary_cap = (collect_cap / 2).clamp(4, 12);
        run_secondary_prose_fts(
            stmt,
            &sec_expr,
            &secondary_tokens,
            ctx,
            secondary_cap,
            collector,
        )?;
    }
    Ok(())
}

struct Phase3Tokens<'a> {
    all_explicit: &'a [String],
    double_colon_pairs: &'a [(&'a str, &'a str)],
    primary_fts: &'a [String],
    fts: &'a [String],
    base_fts: &'a [String],
    pruned_ubiquitous: bool,
}

fn run_phase3_unindexed_structural_fallback(
    conn: &Connection,
    fts_primary_stmt: Option<&mut rusqlite::Statement<'_>>,
    tokens: &Phase3Tokens<'_>,
    ctx: &CodeSearchCtx<'_>,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    // 1. Exact Field/Variable lookup strictly on explicit identifier tokens before prose fallback
    //    so multi-word prompts naming an indexed struct field are never starved by prose hits.
    if ctx.path_stats.has_fts {
        run_explicit_defs_fallback(
            conn,
            tokens.all_explicit,
            tokens.double_colon_pairs,
            ctx,
            collect_cap,
            collector,
        )?;
    }
    // 2. Exact Reference fallback strictly under ExplicitSymbolOnly.
    if collector.len() == 0 && !tokens.all_explicit.is_empty() {
        run_reference_exact_lookup(
            conn,
            tokens.all_explicit,
            ctx,
            CandidateFilterMode::ExplicitSymbolOnly {
                allow_reference: true,
            },
            collect_cap,
            collector,
        )?;
    }
    // 3. Strict display-name-only prose fallback only when >= 2 non-primary prose tokens exist.
    if collector.len() == 0
        && let Some(stmt) = fts_primary_stmt
    {
        let strict_prose_tokens: Vec<String> = tokens
            .fts
            .iter()
            .filter(|tok| {
                !tokens.primary_fts.contains(tok)
                    && (!ctx.path_stats.symbol_df_ready
                        || !ctx.path_stats.ubiquitous_symbol_tokens.contains(tok.as_str()))
            })
            .cloned()
            .collect();
        if strict_prose_tokens.len() >= 2
            && let Some(strict_expr) = build_combined_fts5_query(&strict_prose_tokens, |_| false)
        {
            run_fts_candidates(
                stmt,
                &strict_expr,
                ctx,
                CandidateAppendOpts {
                    group: TargetGroup::General,
                    max_add: collect_cap.saturating_sub(collector.len()),
                    filter_mode: CandidateFilterMode::StrictUnindexedProse,
                    enforce_active_prose_guard: false,
                },
                collector,
            )?;
        }
    }
    // 4. Skip LIKE fallback whenever FTS5 is present; preserve only for legacy non-FTS DBs.
    if !ctx.path_stats.has_fts {
        run_like_fallback_if_eligible(conn, tokens.fts, ctx, collect_cap, collector)?;
    }
    Ok(())
}

fn run_phase3_standard_fallback(
    conn: &Connection,
    fts_primary_stmt: Option<&mut rusqlite::Statement<'_>>,
    tokens: &Phase3Tokens<'_>,
    ctx: &CodeSearchCtx<'_>,
    collect_cap: usize,
    collector: &mut CandidateCollector,
) -> rusqlite::Result<()> {
    if let Some(stmt) = fts_primary_stmt
        && let Some(fts_expr) =
            build_combined_fts5_query(tokens.fts, |tok| ctx.spec.token_allows_prefix(tok))
    {
        let std_opts = |max_add| CandidateAppendOpts {
            group: TargetGroup::General,
            max_add,
            filter_mode: CandidateFilterMode::Standard,
            enforce_active_prose_guard: true,
        };
        run_fts_candidates(
            stmt,
            &fts_expr,
            ctx,
            std_opts(collect_cap.saturating_sub(collector.len())),
            collector,
        )?;
        if collector.len() == 0
            && tokens.pruned_ubiquitous
            && let Some(fallback_expr) =
                build_combined_fts5_query(tokens.base_fts, |tok| ctx.spec.token_allows_prefix(tok))
        {
            run_fts_candidates(
                stmt,
                &fallback_expr,
                ctx,
                std_opts(collect_cap.saturating_sub(collector.len())),
                collector,
            )?;
        }
        let allow_field_var_fallback = !ctx.spec.primary_code_tokens.is_empty()
            || !ctx.spec.path_cores.is_empty()
            || ctx.spec.ws_word_count < 4;
        if collector.len() == 0 && allow_field_var_fallback {
            let mut fts_defs_stmt =
                conn.prepare_cached(super::code_search_rank::FTS_DEFS_FALLBACK_SQL)?;
            run_fts_candidates(
                &mut fts_defs_stmt,
                &fts_expr,
                ctx,
                std_opts(collect_cap.saturating_sub(collector.len())),
                collector,
            )?;
        }
        if collector.len() == 0 && !ctx.spec.primary_code_tokens.is_empty() {
            run_reference_exact_lookup(
                conn,
                &ctx.spec.primary_code_tokens,
                ctx,
                CandidateFilterMode::Standard,
                collect_cap,
                collector,
            )?;
        }
    }
    run_like_fallback_if_eligible(conn, tokens.fts, ctx, collect_cap, collector)
}

fn search_code_symbols_for_paths_with_stats(
    conn: &Connection,
    opts: CodeSearchQueryOpts<'_>,
    path_stats: &super::code_search_paths::WorkspacePathStats,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    let norm_active: Vec<String> = opts
        .active_paths
        .iter()
        .map(|path| normalize_rel_path(path))
        .filter(|path| !path.is_empty())
        .collect();
    let spec = crate::scip_prune::analyze_code_search_query(opts.raw_query, &norm_active);
    if (spec.tokens.is_empty() && norm_active.is_empty())
        || path_stats.indexed_paths_lower.is_empty()
    {
        return Ok(Vec::new());
    }

    let scip_is_stale = match (
        crate::util::normalize_workspace_head_sha(opts.workspace_head_sha),
        path_stats.indexed_commit_sha.as_deref(),
    ) {
        (Some(head), Some(indexed)) => !crate::util::commit_shas_match(indexed, &head),
        _ => false,
    };
    let fetch_limit = if norm_active.is_empty() {
        opts.limit
    } else {
        opts.limit.saturating_mul(2).max(opts.limit)
    };
    let collect_cap = fetch_limit.saturating_mul(3).clamp(16, 32);
    let unindexed_slash_tokens = spec.unindexed_slash_only_tokens(&path_stats.indexed_paths_lower);
    let filter_search_tokens = |raw_toks: &[String]| -> Vec<String> {
        let indexed_toks: Vec<String> = if unindexed_slash_tokens.is_empty() {
            raw_toks.to_vec()
        } else {
            raw_toks
                .iter()
                .filter(|tok| !unindexed_slash_tokens.contains(tok.as_str()))
                .cloned()
                .collect()
        };
        if indexed_toks.is_empty() || path_stats.ubiquitous_path_tokens.is_empty() {
            return indexed_toks;
        }
        let filtered: Vec<String> = indexed_toks
            .iter()
            .filter(|tok| !path_stats.ubiquitous_path_tokens.contains(tok.as_str()))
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
    let double_colon_pairs = spec.double_colon_parent_leaf_pairs();
    let filtered_primary: Vec<String> = primary_fts_tokens
        .iter()
        .filter(|tok| !spec.is_only_double_colon_segment(tok, false))
        .cloned()
        .collect();
    let phase1_tokens = if filtered_primary.is_empty() && double_colon_pairs.is_empty() {
        primary_fts_tokens.clone()
    } else {
        filtered_primary
    };
    let extra_explicit_tokens = if scip_is_stale || spec.has_structural_code_ident {
        spec.extra_explicit_symbol_tokens()
    } else {
        Vec::new()
    };
    let mut all_explicit_tokens = phase1_tokens.clone();
    for extra in &extra_explicit_tokens {
        if !all_explicit_tokens.contains(extra) {
            all_explicit_tokens.push(extra.clone());
        }
    }
    let base_fts_tokens = filter_search_tokens(&spec.tokens);
    let (fts_tokens, pruned_ubiquitous_tokens) = if spec.is_multiword_non_code_prose
        && spec.ws_word_count >= 4
        && path_stats.symbol_df_ready
        && !path_stats.ubiquitous_symbol_tokens.is_empty()
    {
        let pruned: Vec<String> = base_fts_tokens
            .iter()
            .filter(|tok| !path_stats.ubiquitous_symbol_tokens.contains(tok.as_str()))
            .cloned()
            .collect();
        let did_prune = pruned.len() < base_fts_tokens.len();
        (pruned, did_prune)
    } else {
        (base_fts_tokens.clone(), false)
    };
    let ctx = CodeSearchCtx {
        namespace: opts.namespace,
        effective_egress: opts.effective_egress,
        sql_candidate_cap: collect_cap.saturating_mul(2).clamp(24, 64),
        norm_active: &norm_active,
        spec: &spec,
        path_stats,
    };
    let mut collector = CandidateCollector::with_capacity(collect_cap);
    let mut fts_primary_stmt = if path_stats.has_fts && !spec.tokens.is_empty() {
        Some(conn.prepare_cached(FTS_PRIMARY_SQL)?)
    } else {
        None
    };

    // Phase 1 (`PrimaryIdent`) and Phase 2 (`ExplicitPath`).
    let mut matched_phase1_ident = false;
    let mut matched_explicit_target = false;
    let phase1_targets = Phase1Targets {
        primary_tokens: &phase1_tokens,
        double_colon_pairs: &double_colon_pairs,
        extra_explicit_tokens: &extra_explicit_tokens,
    };
    if let Some(stmt) = fts_primary_stmt.as_deref_mut() {
        run_phase1_primary_ident_search(
            stmt,
            &phase1_targets,
            &ctx,
            scip_is_stale,
            collect_cap,
            &mut collector,
        )?;
        if collector.len() > 0 {
            matched_phase1_ident = true;
            matched_explicit_target = true;
        }
    }
    if collect_explicit_path_candidates(
        conn,
        opts.namespace,
        opts.effective_egress,
        &spec,
        path_stats,
        collect_cap,
        &mut collector,
    )? > 0
    {
        matched_explicit_target = true;
    }

    // Phase 3: stale indexes allow exact Field/Variable fallback on explicit identifiers (even
    // when Phase 2 matched an unambiguous path), intentionally omit call-site `Reference` stubs,
    // and skip all prose/LIKE expansion; fresh indexes guard unindexed structural identifiers
    // against weak prose substitution.
    let phase3_tokens = Phase3Tokens {
        all_explicit: &all_explicit_tokens,
        double_colon_pairs: &double_colon_pairs,
        primary_fts: &primary_fts_tokens,
        fts: &fts_tokens,
        base_fts: &base_fts_tokens,
        pruned_ubiquitous: pruned_ubiquitous_tokens,
    };
    if scip_is_stale {
        if !matched_phase1_ident && path_stats.has_fts {
            let before = collector.len();
            run_explicit_defs_fallback(
                conn,
                &all_explicit_tokens,
                &double_colon_pairs,
                &ctx,
                collect_cap,
                &mut collector,
            )?;
            if collector.len() > before {
                matched_explicit_target = true;
            }
        }
    } else if matched_explicit_target {
        if let Some(stmt) = fts_primary_stmt.as_deref_mut() {
            run_phase3_secondary_prose(
                stmt,
                &primary_fts_tokens,
                &fts_tokens,
                &ctx,
                collect_cap,
                &mut collector,
            )?;
        }
    } else if spec.has_structural_code_ident {
        run_phase3_unindexed_structural_fallback(
            conn,
            fts_primary_stmt.as_deref_mut(),
            &phase3_tokens,
            &ctx,
            collect_cap,
            &mut collector,
        )?;
    } else {
        run_phase3_standard_fallback(
            conn,
            fts_primary_stmt.as_deref_mut(),
            &phase3_tokens,
            &ctx,
            collect_cap,
            &mut collector,
        )?;
    }

    // Fallback active-path lookup for uncovered explicit `active_paths`.
    if !norm_active.is_empty() {
        let active_cap = (opts.limit / 2).clamp(1, 3).min(opts.limit);
        let target_active: Vec<(usize, &str)> = norm_active
            .iter()
            .take(6)
            .enumerate()
            .filter(|(_, ap)| !collector.has_strong_active_path_match(ap, &spec))
            .map(|(idx, ap)| (idx, ap.as_str()))
            .collect();
        let per_file_cap = matched_explicit_target.then_some(1);
        query_symbols_for_indexed_active_paths(
            conn,
            opts.namespace,
            opts.effective_egress,
            &target_active,
            path_stats,
            spec.allow_test_symbols,
            &mut collector,
            active_cap,
            per_file_cap,
        )?;
    }

    let winners = rank_and_interleave_candidates(
        collector.into_candidates(),
        &norm_active,
        &spec,
        opts.limit,
    );
    hydrate_ranked_hits(conn, opts.namespace, opts.effective_egress, winners)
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
    use std::collections::HashSet;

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

        let stats = compute_workspace_path_stats(&conn, ns, "cloud_llm").expect("path stats");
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
        let stats = compute_workspace_path_stats(&conn, ns, "cloud_llm").expect("path stats");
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

        let rust_stats = compute_workspace_path_stats(&conn, rust_ns, "cloud_llm").expect("rust path stats");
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

        let poly_stats = compute_workspace_path_stats(&conn, poly_ns, "cloud_llm").expect("poly path stats");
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

    #[test]
    fn df317_04_file_scoped_kind_priority_explicit_constant_override_and_polyglot_ts() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:df317-04-kind";

        // Seed Constants and Modules BEFORE Functions/Structs/Classes/Interfaces (adversarial rowid).
        let seed = [
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/MAX_SCIP_QUERY_TOKENS.",
                "Constant",
                "MAX_SCIP_QUERY_TOKENS",
            ),
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/TIMEOUT.",
                "Constant",
                "TIMEOUT",
            ),
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/",
                "Module",
                "scip_query",
            ),
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/CodeSearchQuerySpec#",
                "Struct",
                "CodeSearchQuerySpec",
            ),
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/analyze_code_search_query().",
                "Function",
                "analyze_code_search_query",
            ),
            (
                "crates/cortex-core/src/scip_query.rs",
                "rust-analyzer cargo cortex-core 3.17.0 scip_query/is_code_shaped_raw_word().",
                "Function",
                "is_code_shaped_raw_word",
            ),
            (
                "services/payments/ledger.ts",
                "scip-typescript npm payments 1.0.0 src/`ledger.ts`/LEDGER_MAX_RETRIES.",
                "Constant",
                "LEDGER_MAX_RETRIES",
            ),
            (
                "services/payments/ledger.ts",
                "scip-typescript npm payments 1.0.0 src/`ledger.ts`/",
                "Module",
                "ledger",
            ),
            (
                "services/payments/ledger.ts",
                "scip-typescript npm payments 1.0.0 src/`ledger.ts`/settleInvoice().",
                "Function",
                "settleInvoice",
            ),
            (
                "services/payments/ledger.ts",
                "scip-typescript npm payments 1.0.0 src/`ledger.ts`/LedgerService#",
                "Class",
                "LedgerService",
            ),
            (
                "services/payments/ledger.ts",
                "scip-typescript npm payments 1.0.0 src/`ledger.ts`/PaymentAdapter#",
                "Interface",
                "PaymentAdapter",
            ),
        ];
        for (file_path, symbol, kind, display_name) in seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: file_path.to_string(),
                    symbol: symbol.to_string(),
                    kind: kind.to_string(),
                    display_name: display_name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert seed");
        }

        // 1. File-scoped query surfaces primary definitions ahead of early Constant/Module rows.
        let file_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "check crates/cortex-core/src/scip_query.rs",
            3,
        )
        .expect("file query");
        let file_names: Vec<&str> = file_hits.iter().map(|h| h.display_name.as_str()).collect();
        assert_eq!(
            file_names,
            vec![
                "analyze_code_search_query",
                "is_code_shaped_raw_word",
                "CodeSearchQuerySpec",
            ],
            "primary Rust defs must surface ahead of early Constants/Modules: {file_names:?}"
        );

        // 2. Explicit constant override preserves snake_case and ALL-CAPS constants at slot 0.
        let const_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "what is MAX_SCIP_QUERY_TOKENS in crates/cortex-core/src/scip_query.rs",
            4,
        )
        .expect("explicit const query");
        assert_eq!(
            const_hits.len(),
            1,
            "expected only MAX_SCIP_QUERY_TOKENS: {const_hits:?}"
        );
        assert_eq!(const_hits[0].display_name, "MAX_SCIP_QUERY_TOKENS");

        let caps_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "what is TIMEOUT in crates/cortex-core/src/scip_query.rs",
            3,
        )
        .expect("all-caps const query");
        assert_eq!(
            caps_hits[0].display_name, "TIMEOUT",
            "case-sensitive ALL-CAPS constant must override kind tier: {caps_hits:?}"
        );

        // 3. Polyglot TypeScript file query surfaces Function/Class/Interface ahead of Constant/Module.
        let ts_hits = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "inspect services/payments/ledger.ts",
            3,
        )
        .expect("ts file query");
        let ts_names: Vec<&str> = ts_hits.iter().map(|h| h.display_name.as_str()).collect();
        assert_eq!(
            ts_names,
            vec!["settleInvoice", "LedgerService", "PaymentAdapter"],
            "polyglot TS primary defs must surface ahead of Constant/Module: {ts_names:?}"
        );
    }

    #[test]
    fn df317_04_multi_topic_compound_recall_interleaves_idents_paths_and_prose() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:df317-04-compound";

        let seed = [
            (
                "crates/cortex-core/src/bpe_budget.rs",
                "rust-analyzer cargo cortex-core 3.17.0 bpe_budget/DEFAULT_HOOK_TOKEN_BUDGET.",
                "Constant",
                "DEFAULT_HOOK_TOKEN_BUDGET",
            ),
            (
                "crates/cortex-core/src/bpe_budget.rs",
                "rust-analyzer cargo cortex-core 3.17.0 bpe_budget/distill_stage2_body_bytes_detailed().",
                "Function",
                "distill_stage2_body_bytes_detailed",
            ),
            (
                "crates/cortex-cli/src/xml_envelope.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 xml_envelope/render_cortex_context_xml_with_report().",
                "Function",
                "render_cortex_context_xml_with_report",
            ),
            (
                "crates/cortex-cli/src/scip_runner/exec.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 scip_runner/exec/execute_macos_seatbelt_scip().",
                "Function",
                "execute_macos_seatbelt_scip",
            ),
            (
                "crates/cortex-cli/src/harnesses/mod.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 harnesses/HookEvent#PreInvocation.",
                "EnumMember",
                "PreInvocation",
            ),
            (
                "crates/cortex-cli/src/harnesses/tests/stateless_and_stop.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 harnesses/tests/stateless_and_stop/preinvocation_dedup_edge_cases().",
                "Function",
                "preinvocation_dedup_edge_cases",
            ),
            (
                "crates/cortex-core/src/retrieval.rs",
                "rust-analyzer cargo cortex-core 3.17.0 retrieval/execute_hybrid_recall_for_paths().",
                "Function",
                "execute_hybrid_recall_for_paths",
            ),
            (
                "crates/cortex-cli/src/commands/hooks_stop.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 commands/hooks_stop/maybe_sync_transcript_turn().",
                "Function",
                "maybe_sync_transcript_turn",
            ),
            (
                "crates/cortex-core/src/ugate/route.rs",
                "rust-analyzer cargo cortex-core 3.17.0 ugate/route/route_ugate_v2().",
                "Function",
                "route_ugate_v2",
            ),
        ];
        for (file_path, symbol, kind, display_name) in seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: file_path.to_string(),
                    symbol: symbol.to_string(),
                    kind: kind.to_string(),
                    display_name: display_name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert compound seed");
        }

        // 1. Compound ident + secondary prose query recalls BOTH topics with 0 test leakage.
        let prose_compound = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "how does PreInvocation work and how does macos seatbelt scip indexing work",
            4,
        )
        .expect("compound prose");
        let prose_names: Vec<&str> = prose_compound
            .iter()
            .map(|h| h.display_name.as_str())
            .collect();
        assert_eq!(
            prose_names,
            vec!["PreInvocation", "execute_macos_seatbelt_scip"],
            "compound ident + prose must surface both topics: {prose_names:?}"
        );

        // 2. 3-target mixed (2 explicit files + 1 ident) surfaces all 3 targets in top-3.
        let three_target = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "check crates/cortex-core/src/bpe_budget.rs, crates/cortex-cli/src/xml_envelope.rs, and execute_macos_seatbelt_scip",
            3,
        )
        .expect("3-target compound");
        let three_names: HashSet<&str> = three_target
            .iter()
            .map(|h| h.display_name.as_str())
            .collect();
        for expected in [
            "distill_stage2_body_bytes_detailed",
            "render_cortex_context_xml_with_report",
            "execute_macos_seatbelt_scip",
        ] {
            assert!(
                three_names.contains(expected),
                "3-target top-3 missing `{expected}`: {three_target:?}"
            );
        }

        // 3. 3-ident compound recalls all 3 idents via per-token FTS5 + round-robin.
        let three_idents = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "compare execute_hybrid_recall_for_paths, maybe_sync_transcript_turn, and route_ugate_v2",
            3,
        )
        .expect("3-ident compound");
        let ident_names: HashSet<&str> = three_idents
            .iter()
            .map(|h| h.display_name.as_str())
            .collect();
        for expected in [
            "execute_hybrid_recall_for_paths",
            "maybe_sync_transcript_turn",
            "route_ugate_v2",
        ] {
            assert!(
                ident_names.contains(expected),
                "3-ident top-3 missing `{expected}`: {three_idents:?}"
            );
        }
    }

    #[test]
    fn df317_04_qualified_double_colon_query_ranks_leaf_symbol_first_even_at_limit_1() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:df317-04-qualified";

        let seed = [
            (
                "crates/cortex-cli/src/scip_runner/dirs.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 scip_runner/dirs/detect_scip_runner_root().",
                "Function",
                "detect_scip_runner_root",
            ),
            (
                "crates/cortex-cli/src/scip_runner/mod.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 scip_runner/",
                "Module",
                "scip_runner",
            ),
            (
                "crates/cortex-cli/src/scip_runner/exec.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 scip_runner/exec/execute_macos_seatbelt_scip().",
                "Function",
                "execute_macos_seatbelt_scip",
            ),
            (
                "crates/cortex-core/src/lib.rs",
                "rust-analyzer cargo cortex-core 3.17.0 init_cortex_core().",
                "Function",
                "init_cortex_core",
            ),
            (
                "crates/cortex-core/src/retrieval.rs",
                "rust-analyzer cargo cortex-core 3.17.0 retrieval/execute_hybrid_recall_for_paths().",
                "Function",
                "execute_hybrid_recall_for_paths",
            ),
        ];
        for (file_path, symbol, kind, display_name) in seed {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: file_path.to_string(),
                    symbol: symbol.to_string(),
                    kind: kind.to_string(),
                    display_name: display_name.to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert qualified seed");
        }

        let scip_leaf = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "scip_runner::exec::execute_macos_seatbelt_scip",
            1,
        )
        .expect("qualified scip leaf");
        assert_eq!(scip_leaf.len(), 1);
        assert_eq!(
            scip_leaf[0].display_name, "execute_macos_seatbelt_scip",
            "qualified :: prefix must not hijack Rank #1: {scip_leaf:?}"
        );

        let core_leaf = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "cortex_core::execute_hybrid_recall_for_paths",
            1,
        )
        .expect("qualified core leaf");
        assert_eq!(core_leaf.len(), 1);
        assert_eq!(
            core_leaf[0].display_name, "execute_hybrid_recall_for_paths",
            "qualified crate::leaf must keep leaf at Rank #1: {core_leaf:?}"
        );

        let both_leaves = search_code_symbols(
            &conn,
            ns,
            "cloud_llm",
            "compare scip_runner::exec::execute_macos_seatbelt_scip and cortex_core::execute_hybrid_recall_for_paths",
            2,
        )
        .expect("qualified compound");
        let both_names: HashSet<&str> = both_leaves
            .iter()
            .map(|h| h.display_name.as_str())
            .collect();
        assert!(both_names.contains("execute_macos_seatbelt_scip"));
        assert!(both_names.contains("execute_hybrid_recall_for_paths"));
    }

    #[test]
    fn fix4c_probe_b_explicit_targets_beat_unasked_active_path_symbols_dedup_wrapper_and_block_lock_json() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-probe-b";

        let seed = [
            (
                "crates/cortex-cli/src/serve.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 serve/monotonic_iso8601_utc().",
                "Function",
                "monotonic_iso8601_utc",
                Some("Generate a strictly monotonic UTC ISO-8601 timestamp."),
            ),
            (
                "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 serve/rpc_admin/backend_from_state().",
                "Function",
                "backend_from_state",
                Some("Extract backend handle from daemon state."),
            ),
            (
                "crates/cortex-core/src/db/revoked.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/revoked/list_revoked_decisions().",
                "Function",
                "list_revoked_decisions",
                Some("List revoked decisions in namespace."),
            ),
            (
                "crates/cortex-cli/src/serve.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 serve/impl#[CortexCoreBackend]sync_workspace_constitution_with_digest().",
                "Method",
                "sync_workspace_constitution_with_digest",
                Some("Hot-sync workspace constitution with digest verification."),
            ),
            (
                "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 serve/rpc_admin/handle_admin_overview().",
                "Function",
                "handle_admin_overview",
                None,
            ),
            (
                "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 serve/rpc_admin/handle_admin_nodes().",
                "Function",
                "handle_admin_nodes",
                None,
            ),
            (
                "crates/cortex-core/src/db.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]search_revoked_decisions_strict().",
                "Method",
                "search_revoked_decisions_strict",
                Some("Wrapper forwarding to db::revoked."),
            ),
            (
                "crates/cortex-core/src/db/revoked.rs",
                "rust-analyzer cargo cortex-core 3.19.0 db/revoked/search_revoked_decisions_strict().",
                "Function",
                "search_revoked_decisions_strict",
                Some("Strictly relevance-gated lookup of DEPRECATED verified decisions via nodes_fts."),
            ),
            (
                "crates/cortex-cli/src/model_install.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 model_install/EMBEDDED_TOOLCHAINS_LOCK_JSON.",
                "Constant",
                "EMBEDDED_TOOLCHAINS_LOCK_JSON",
                Some("Embedded toolchains.lock.json bytes."),
            ),
            (
                "crates/cortex-cli/src/ci_check/policy_lock.rs",
                "rust-analyzer cargo cortex-cli 3.19.0 ci_check/policy_lock/verify_policy_lock_nofollow().",
                "Function",
                "verify_policy_lock_nofollow",
                Some("Verify policy.lock.json fail-closed."),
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
                    doc_summary: doc.map(ToOwned::to_owned),
                },
            )
            .expect("seed");
        }

        let probe_b = "_genesis/constitution.yaml hot-sync edge cases: policy.lock.json gate, \
            serve.rs sync_workspace_constitution_with_digest, rpc_admin/mod.rs handle_admin_overview \
            and handle_admin_nodes, revoked.rs search_revoked_decisions_strict, read-only";
        let active_paths = vec![
            "_genesis/constitution.yaml".to_string(),
            "crates/cortex-cli/src/serve.rs".to_string(),
            "crates/cortex-cli/src/serve/rpc_admin/mod.rs".to_string(),
            "crates/cortex-core/src/db/revoked.rs".to_string(),
        ];
        let hits = search_code_symbols_for_paths(&conn, ns, "cloud_llm", probe_b, &active_paths, 6)
            .expect("probe b");
        let names: Vec<&str> = hits.iter().map(|h| h.display_name.as_str()).collect();
        let top4: HashSet<&str> = names.iter().take(4).copied().collect();
        for expected in [
            "sync_workspace_constitution_with_digest",
            "handle_admin_overview",
            "handle_admin_nodes",
            "search_revoked_decisions_strict",
        ] {
            assert!(
                top4.contains(expected),
                "Probe B top-4 missing explicit target `{expected}`: {names:?}"
            );
        }
        for forbidden in [
            "monotonic_iso8601_utc",
            "backend_from_state",
            "list_revoked_decisions",
            "EMBEDDED_TOOLCHAINS_LOCK_JSON",
        ] {
            assert!(
                !names.contains(&forbidden),
                "Probe B leaked forbidden `{forbidden}`: {names:?}"
            );
        }
        assert_eq!(
            hits.iter()
                .filter(|h| h.display_name == "search_revoked_decisions_strict")
                .count(),
            1,
            "wrapper/impl duplicate must collapse to single revoked.rs symbol: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .find(|h| h.display_name == "search_revoked_decisions_strict")
                .unwrap()
                .file_path,
            "crates/cortex-core/src/db/revoked.rs"
        );

        let lock_hits = search_code_symbols(&conn, ns, "cloud_llm", "policy.lock.json", 4)
            .expect("policy lock");
        let lock_names: Vec<&str> = lock_hits.iter().map(|h| h.display_name.as_str()).collect();
        assert!(lock_names.contains(&"verify_policy_lock_nofollow"), "{lock_names:?}");
        assert!(!lock_names.contains(&"EMBEDDED_TOOLCHAINS_LOCK_JSON"), "{lock_names:?}");

        let tc_hits = search_code_symbols(&conn, ns, "cloud_llm", "toolchains.lock.json", 4)
            .expect("toolchains lock");
        assert!(
            tc_hits
                .iter()
                .any(|h| h.display_name == "EMBEDDED_TOOLCHAINS_LOCK_JSON"),
            "toolchains.lock.json must recall EMBEDDED_TOOLCHAINS_LOCK_JSON: {tc_hits:?}"
        );

        // Prose query matching a symbol in an active file MUST rank the query-matching symbol at
        // Slot 0 ahead of both unrelated rowid-earlier functions in the same file AND unmatched
        // symbols from other open active tabs; mixed-case / absolute active_paths must resolve.
        let xml_pool = SqlitePool::open_code_in_memory(2).expect("xml pool");
        let xml_conn = xml_pool.acquire().expect("xml conn");
        for (fp, sym, disp, doc) in [
            (
                "crates/cortex-cli/src/xml_envelope.rs",
                "xml_envelope/escape_xml_attr().",
                "escape_xml_attr",
                "Escape XML attribute.",
            ),
            (
                "crates/cortex-cli/src/xml_envelope.rs",
                "xml_envelope/render_cortex_context_xml_with_report().",
                "render_cortex_context_xml_with_report",
                "Render bounded XML envelope budget formatting.",
            ),
            (
                "crates/cortex-cli/src/serve.rs",
                "serve/monotonic_iso8601_utc().",
                "monotonic_iso8601_utc",
                "Monotonic UTC timestamp.",
            ),
        ] {
            upsert_scip_symbol_for_namespace(
                &xml_conn,
                "ns-xml",
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: format!("rust-analyzer cargo cortex-cli 3.19.0 {sym}"),
                    kind: "Function".to_string(),
                    display_name: disp.to_string(),
                    doc_summary: Some(doc.to_string()),
                },
            )
            .expect("seed xml");
        }
        let prose_active = search_code_symbols_for_paths(
            &xml_conn,
            "ns-xml",
            "cloud_llm",
            "refactor render report formatting",
            &[
                "/Users/dev/repo/Crates/cortex-cli/src/xml_envelope.rs".to_string(),
                "crates/cortex-cli/src/serve.rs".to_string(),
            ],
            1,
        )
        .expect("prose active");
        assert_eq!(
            prose_active.iter().map(|h| h.display_name.as_str()).collect::<Vec<_>>(),
            vec!["render_cortex_context_xml_with_report"],
            "query-matching symbol in active file must beat unrelated same-file & open-tab symbols"
        );
        // When query matches nothing in FTS, mixed-case absolute active_path still resolves fallback.
        let fallback_active = search_code_symbols_for_paths(
            &xml_conn,
            "ns-xml",
            "cloud_llm",
            "completely unrelated prose words",
            &["/Users/dev/repo/Crates/cortex-cli/src/xml_envelope.rs".to_string()],
            1,
        )
        .expect("fallback active");
        assert_eq!(
            fallback_active.iter().map(|h| h.display_name.as_str()).collect::<Vec<_>>(),
            vec!["escape_xml_attr"],
            "mixed-case absolute active_path must still resolve active-path fallback"
        );
    }

    #[test]
    fn chained_short_methods_uppercase_multidot_egress_active_paths_and_leaf_resolution() {
        let pool = SqlitePool::open_code_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-scip-hardening";

        for (fp, sens, sym, kind, disp, doc) in [
            (
                "crates/cortex-core/src/db.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]exec().",
                "Method",
                "exec",
                "Execute SQL on the pool.",
            ),
            (
                "crates/cortex-core/src/db.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-core 3.19.0 db/Db#open().",
                "Method",
                "open",
                "Open SQLite database.",
            ),
            (
                "crates/cortex-cli/src/http.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-cli 3.19.0 http/Body#text().",
                "Method",
                "text",
                "Decode HTTP body as UTF-8 text.",
            ),
            (
                "crates/cortex-cli/src/http.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-cli 3.19.0 http/Body#json().",
                "Method",
                "json",
                "Deserialize HTTP body as JSON.",
            ),
            (
                "crates/cortex-cli/src/ci_check/policy_lock.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-cli 3.19.0 ci_check/policy_lock/verify_policy_lock_nofollow().",
                "Function",
                "verify_policy_lock_nofollow",
                "Verify policy.lock.json without following symlinks.",
            ),
            (
                "crates/cortex-cli/src/model_install.rs",
                Sensitivity::Shareable,
                "rust-analyzer cargo cortex-cli 3.19.0 model_install/EMBEDDED_TOOLCHAINS_LOCK_JSON.",
                "Constant",
                "EMBEDDED_TOOLCHAINS_LOCK_JSON",
                "Embedded toolchains.lock.json manifest.",
            ),
            (
                ".agents/mod.rs",
                Sensitivity::LocalOnly,
                "app agents/secret_a().",
                "Function",
                "secret_a",
                "Local only A.",
            ),
            (
                ".claude/mod.rs",
                Sensitivity::LocalOnly,
                "app claude/secret_b().",
                "Function",
                "secret_b",
                "Local only B.",
            ),
            (
                ".cortex/mod.rs",
                Sensitivity::LocalOnly,
                "app cortex/secret_c().",
                "Function",
                "secret_c",
                "Local only C.",
            ),
            (
                "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                Sensitivity::Shareable,
                "app serve/rpc_admin/handle_admin_overview().",
                "Function",
                "handle_admin_overview",
                "Admin overview handler.",
            ),
        ] {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                sens,
                &ScipSymbol {
                    file_path: fp.to_string(),
                    symbol: sym.to_string(),
                    kind: kind.to_string(),
                    display_name: disp.to_string(),
                    doc_summary: Some(doc.to_string()),
                },
            )
            .expect("seed");
        }

        // Chained calls with 4-char lowercase methods remain searchable via FTS5.
        for (q, expected) in [
            ("self.pool.exec", "exec"),
            ("debug self.db.open failure", "open"),
            ("req.body.text", "text"),
            ("req.body.json", "json"),
        ] {
            let hits = search_code_symbols(&conn, ns, "cloud_llm", q, 4).expect("chained");
            assert!(
                hits.iter().any(|h| h.display_name == expected),
                "chained query `{q}` must recall `{expected}`: {hits:?}"
            );
        }

        // Uppercase multi-dot filename still blocks unrelated lock+json constant.
        let upper_hits =
            search_code_symbols(&conn, ns, "cloud_llm", "check POLICY.LOCK.JSON gate", 4)
                .expect("upper multidot");
        assert!(upper_hits.iter().any(|h| h.display_name == "verify_policy_lock_nofollow"));
        assert!(!upper_hits.iter().any(|h| h.display_name == "EMBEDDED_TOOLCHAINS_LOCK_JSON"));

        // Under cloud_llm, 3 alphabetical local_only `mod.rs` files must not starve shareable `mod.rs`.
        let active_hits = search_code_symbols_for_paths(
            &conn,
            ns,
            "cloud_llm",
            "completely unrelated prose words",
            &["mod.rs".to_string()],
            4,
        )
        .expect("egress active fallback");
        assert_eq!(
            active_hits.iter().map(|h| h.display_name.as_str()).collect::<Vec<_>>(),
            vec!["handle_admin_overview"],
            "local_only files must not consume active-path cap under cloud_llm"
        );

        // Prose SCIP path resolution skips plain prose and directory prefixes, keeping unique leaves.
        assert!(
            crate::db::code_search_paths::resolve_unambiguous_scip_paths_for_query(
                &conn,
                ns,
                "cloud_llm",
                "explain how caching works",
                16,
            )
            .expect("plain prose")
            .is_empty()
        );
        assert!(
            crate::db::code_search_paths::resolve_unambiguous_scip_paths_for_query(
                &conn,
                ns,
                "cloud_llm",
                "review error handling in crates/cortex-cli and src/serve",
                16,
            )
            .expect("dir prefix")
            .is_empty()
        );
        assert_eq!(
            crate::db::code_search_paths::resolve_unambiguous_scip_paths_for_query(
                &conn,
                ns,
                "cloud_llm",
                "inspect rpc_admin/mod.rs",
                16,
            )
            .expect("unique suffix"),
            vec!["crates/cortex-cli/src/serve/rpc_admin/mod.rs".to_string()]
        );
    }

    #[test]
    fn path_stats_pool_cache_shares_hits_isolates_egress_and_invalidates_reliably() {
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("cx_path_stats_cache_{}_{uniq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("code.sqlite");

        let pool = SqlitePool::open_code(&db_path, 2).expect("open file-backed code pool");
        let ns_a = "ws:cache-a";
        let ns_b = "ws:cache-b";
        {
            let conn = pool.acquire().expect("seed conn");
            for (fp, sym, disp, sens) in [
                (
                    "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                    "rust-analyzer cargo cortex-cli 3.19.0 serve/rpc_admin/handle_admin_overview().",
                    "handle_admin_overview",
                    Sensitivity::Shareable,
                ),
                (
                    "crates/cortex-cli/src/serve/secret_local.rs",
                    "rust-analyzer cargo cortex-cli 3.19.0 serve/secret_local/local_vault_key().",
                    "local_vault_key",
                    Sensitivity::LocalOnly,
                ),
            ] {
                upsert_scip_symbol_for_namespace(
                    &conn,
                    ns_a,
                    sens,
                    &ScipSymbol {
                        file_path: fp.to_string(),
                        symbol: sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: disp.to_string(),
                        doc_summary: Some("Seeded symbol.".to_string()),
                    },
                )
                .expect("seed a");
            }
            upsert_scip_symbol_for_namespace(
                &conn,
                ns_b,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/other/src/other_only.rs".to_string(),
                    symbol: "rust-analyzer cargo other 1.0.0 other_only/run_other().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "run_other".to_string(),
                    doc_summary: Some("Namespace B symbol.".to_string()),
                },
            )
            .expect("seed b");
        }

        // 1. Repeated pooled reads share the exact same Arc<WorkspacePathStats> allocation and
        //    isolate egress (`cloud_llm` hides LocalOnly; `strictly_local` sees both) + namespaces.
        let conn = pool.acquire().expect("read conn");
        let s1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns_a,
            "cloud_llm",
        )
        .expect("s1");
        let s2 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns_a,
            "cloud_llm",
        )
        .expect("s2");
        assert!(Arc::ptr_eq(&s1, &s2), "repeated pooled reads must hit Arc cache");
        assert_eq!(s1.indexed_paths_lower, vec!["crates/cortex-cli/src/serve/rpc_admin/mod.rs"]);

        let local_s = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns_a,
            "strictly_local",
        )
        .expect("strictly_local");
        assert!(!Arc::ptr_eq(&s1, &local_s));
        assert_eq!(local_s.indexed_paths_lower.len(), 2);

        let ns_b_s = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns_b,
            "cloud_llm",
        )
        .expect("ns_b");
        assert_eq!(ns_b_s.indexed_paths_lower, vec!["crates/other/src/other_only.rs"]);

        // Resolver + pooled path search agree seamlessly on the cached entry.
        let resolved = crate::db::code_search_paths::resolve_unambiguous_scip_paths_for_pool(
            &conn,
            ns_a,
            "cloud_llm",
            "inspect rpc_admin/mod.rs",
            16,
        )
        .expect("resolve");
        assert_eq!(resolved, vec!["crates/cortex-cli/src/serve/rpc_admin/mod.rs"]);
        let hits = search_code_symbols_for_paths_pooled(
            &conn,
            ns_a,
            "cloud_llm",
            "inspect rpc_admin/mod.rs",
            &resolved,
            4,
        )
        .expect("pooled search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].display_name, "handle_admin_overview");

        // 2. In-flight write on the SAME checkout bypasses stale cache immediately.
        upsert_scip_symbol_for_namespace(
            &conn,
            ns_a,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/serve/inflight.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 3.19.0 serve/inflight/inflight_fn().".to_string(),
                kind: "Function".to_string(),
                display_name: "inflight_fn".to_string(),
                doc_summary: None,
            },
        )
        .expect("inflight insert");
        let after_inflight = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns_a,
            "cloud_llm",
        )
        .expect("after inflight");
        assert!(!Arc::ptr_eq(&s1, &after_inflight));
        assert!(
            after_inflight
                .indexed_paths_lower
                .iter()
                .any(|p| p.ends_with("inflight.rs")),
            "in-flight write on same checkout must be visible immediately: {:?}",
            after_inflight.indexed_paths_lower
        );
        drop(conn);

        // 3. After checkout drop bumps pool write_epoch, fresh checkout caches the new state.
        let conn2 = pool.acquire().expect("conn2");
        let post_drop_1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn2,
            ns_a,
            "cloud_llm",
        )
        .expect("post drop 1");
        let post_drop_2 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn2,
            ns_a,
            "cloud_llm",
        )
        .expect("post drop 2");
        assert!(Arc::ptr_eq(&post_drop_1, &post_drop_2));
        assert_eq!(post_drop_1.indexed_paths_lower.len(), 2);

        // 4. External SQL write from another connection invalidates via PRAGMA data_version.
        {
            let ext = rusqlite::Connection::open(&db_path).expect("ext open");
            ext.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, 'crates/cortex-cli/src/serve/external_added.rs', 'app external_added/ext_fn().', 'Function', 'ext_fn', NULL, 'shareable')",
                rusqlite::params![ns_a],
            )
            .expect("ext insert");
        }
        let after_ext = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn2,
            ns_a,
            "cloud_llm",
        )
        .expect("after ext");
        assert!(!Arc::ptr_eq(&post_drop_1, &after_ext));
        assert!(
            after_ext
                .indexed_paths_lower
                .iter()
                .any(|p| p.ends_with("external_added.rs")),
            "external SQLite write must invalidate cached path stats via data_version"
        );

        // 5. Bounded LRU capacity (`<= 32`): querying 33 distinct namespaces evicts the oldest.
        let first_evict = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn2,
            "ws:lru-00",
            "cloud_llm",
        )
        .expect("lru 0");
        for idx in 1..=32usize {
            let _ = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
                &conn2,
                &format!("ws:lru-{idx:02}"),
                "cloud_llm",
            )
            .expect("lru fill");
        }
        let reloaded_first = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn2,
            "ws:lru-00",
            "cloud_llm",
        )
        .expect("lru 0 reload");
        assert!(
            !Arc::ptr_eq(&first_evict, &reloaded_first),
            "33rd distinct namespace must evict the oldest LRU entry"
        );

        drop(conn2);
        drop(pool);

        // 6. Multi-connection per-conn `PRAGMA data_version` isolation: neither a newly spawned
        //    pooled connection nor a staggered existing pooled connection may hit another
        //    connection's stale cache after an external `local_only` sensitivity downgrade.
        let db_path_multi = dir.join("code_multi.sqlite");
        let multi_pool = SqlitePool::open_code(&db_path_multi, 2).expect("open multi pool");
        let ns_m = "ws:multi-conn-dv";
        {
            let seed_conn = multi_pool.acquire().expect("seed multi");
            upsert_scip_symbol_for_namespace(
                &seed_conn,
                ns_m,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/app/src/secret_drop.rs".to_string(),
                    symbol: "app secret_drop/drop_me().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "drop_me".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed secret_drop");
        }
        // (a) `conn_a` holds checkout with `secret_drop.rs` cached; external downgrade to
        //     `local_only` lands; newly spawned `conn_b` starts at `data_version = 1` and MUST
        //     NOT reuse `conn_a`'s stale entry.
        let conn_a = multi_pool.acquire().expect("conn_a");
        let a_v1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_a,
            ns_m,
            "cloud_llm",
        )
        .expect("a_v1");
        assert_eq!(a_v1.indexed_paths_lower, vec!["crates/app/src/secret_drop.rs"]);
        {
            let ext = rusqlite::Connection::open(&db_path_multi).expect("ext downgrade");
            ext.execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'crates/app/src/secret_drop.rs'",
                rusqlite::params![ns_m],
            )
            .expect("downgrade");
        }
        let conn_b = multi_pool.acquire().expect("conn_b");
        let b_v1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns_m,
            "cloud_llm",
        )
        .expect("b_v1");
        assert!(
            b_v1.indexed_paths_lower.is_empty(),
            "newly spawned conn_b must not inherit conn_a's stale shareable path: {:?}",
            b_v1.indexed_paths_lower
        );

        // (b) Both existing connections (`conn_a` and `conn_b`) are now live; external write #1
        //     adds `ext_staged.rs` as shareable -> `conn_a` reads (bumps conn_a dv); external
        //     write #2 downgrades `ext_staged.rs` to `local_only` -> `conn_b` reads (bumps conn_b
        //     dv to same integer as conn_a) and MUST NOT hit `conn_a`'s stale cached entry.
        {
            let ext = rusqlite::Connection::open(&db_path_multi).expect("ext w1");
            ext.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, 'crates/app/src/ext_staged.rs', 'app ext_staged/f().', 'Function', 'f', NULL, 'shareable')",
                rusqlite::params![ns_m],
            )
            .expect("ext w1 insert");
        }
        let a_v2 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_a,
            ns_m,
            "cloud_llm",
        )
        .expect("a_v2");
        assert_eq!(a_v2.indexed_paths_lower, vec!["crates/app/src/ext_staged.rs"]);
        {
            let ext = rusqlite::Connection::open(&db_path_multi).expect("ext w2");
            ext.execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'crates/app/src/ext_staged.rs'",
                rusqlite::params![ns_m],
            )
            .expect("ext w2 downgrade");
        }
        let b_v2 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns_m,
            "cloud_llm",
        )
        .expect("b_v2");
        assert!(
            b_v2.indexed_paths_lower.is_empty(),
            "staggered conn_b must not hit conn_a's stale dv cache after local_only downgrade: {:?}",
            b_v2.indexed_paths_lower
        );

        drop(conn_b);
        drop(conn_a);
        drop(multi_pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_witness_shares_across_conns_invalidates_on_truncate_and_guards_open_cursors_and_tx() {
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cx_shared_witness_{}_{uniq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("code_witness.sqlite");

        let pool = SqlitePool::open_code(&db_path, 3).expect("open witness pool");
        let ns = "ws:witness-guard";
        {
            let seed = pool.acquire().expect("seed conn");
            upsert_scip_symbol_for_namespace(
                &seed,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "crates/app/src/shared.rs".to_string(),
                    symbol: "app shared/shared_fn().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "shared_fn".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed shared");
        }

        // 1. Cross-connection sharing: two distinct pooled connections share the exact same Arc.
        let conn_a = pool.acquire().expect("conn_a");
        let conn_b = pool.acquire().expect("conn_b");
        assert_ne!(conn_a.conn_id(), conn_b.conn_id());
        let a1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_a,
            ns,
            "cloud_llm",
        )
        .expect("a1");
        let b1 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns,
            "cloud_llm",
        )
        .expect("b1");
        assert!(
            Arc::ptr_eq(&a1, &b1),
            "shared witness must share Arc<WorkspacePathStats> across distinct pooled connections"
        );
        assert_eq!(a1.indexed_paths_lower, vec!["crates/app/src/shared.rs"]);

        // 2. External local_only downgrade + PRAGMA wal_checkpoint(TRUNCATE) invalidates immediately.
        {
            let ext = rusqlite::Connection::open(&db_path).expect("ext open");
            ext.execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'crates/app/src/shared.rs'",
                rusqlite::params![ns],
            )
            .expect("ext downgrade");
            let _: (i64, i64, i64) = ext
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .expect("wal_checkpoint truncate");
        }
        let b2 = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns,
            "cloud_llm",
        )
        .expect("b2");
        assert!(
            b2.indexed_paths_lower.is_empty(),
            "downgrade + wal_checkpoint(TRUNCATE) must invalidate shared cache: {:?}",
            b2.indexed_paths_lower
        );

        // 3. Open Rows<'_> read cursor (SQLITE_TXN_READ with is_autocommit() == true) must bypass
        //    the shared witness cache and never poison another connection with a revoked path.
        {
            let ext = rusqlite::Connection::open(&db_path).expect("ext re-seed");
            ext.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES (?1, 'crates/app/src/secret.rs', 'app secret/secret_fn().', 'Function', 'secret_fn', NULL, 'shareable')",
                rusqlite::params![ns],
            )
            .expect("ext insert secret");
        }
        {
            let mut stmt = conn_a
                .prepare("SELECT file_path FROM scip_symbols WHERE namespace = ?1")
                .expect("prepare cursor");
            let mut rows = stmt.query(rusqlite::params![ns]).expect("open cursor");
            assert!(rows.next().expect("step cursor").is_some());
            assert!(conn_a.is_autocommit(), "open SELECT cursor remains in autocommit mode");
            assert_eq!(
                conn_a.transaction_state(None).expect("txn state"),
                rusqlite::TransactionState::Read
            );

            // External writer downgrades secret.rs to local_only while conn_a holds its read cursor.
            {
                let ext = rusqlite::Connection::open(&db_path).expect("ext downgrade secret");
                ext.execute(
                    "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'crates/app/src/secret.rs'",
                    rusqlite::params![ns],
                )
                .expect("downgrade secret");
            }

            // conn_a sees its older WAL snapshot (`secret.rs`), MUST bypass shared cache and NOT poison conn_b.
            let stale_view = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
                &conn_a,
                ns,
                "cloud_llm",
            )
            .expect("stale cursor stats");
            assert_eq!(stale_view.indexed_paths_lower, vec!["crates/app/src/secret.rs"]);

            let clean_b = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
                &conn_b,
                ns,
                "cloud_llm",
            )
            .expect("conn_b must not be poisoned by open cursor");
            assert!(
                clean_b.indexed_paths_lower.is_empty(),
                "conn_b must see empty cloud_llm paths after downgrade, got {:?}",
                clean_b.indexed_paths_lower
            );
        }

        // 4. Explicit BEGIN transaction on conn_a bypasses shared cache and never leaks uncommitted paths.
        conn_a.execute_batch("BEGIN;").expect("begin tx");
        upsert_scip_symbol_for_namespace(
            &conn_a,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "crates/app/src/uncommitted.rs".to_string(),
                symbol: "app uncommitted/tmp_fn().".to_string(),
                kind: "Function".to_string(),
                display_name: "tmp_fn".to_string(),
                doc_summary: None,
            },
        )
        .expect("insert inside tx");
        let tx_stats = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_a,
            ns,
            "cloud_llm",
        )
        .expect("tx stats");
        assert_eq!(tx_stats.indexed_paths_lower, vec!["crates/app/src/uncommitted.rs"]);
        let b_during_tx = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns,
            "cloud_llm",
        )
        .expect("conn_b during tx");
        assert!(
            b_during_tx.indexed_paths_lower.is_empty(),
            "uncommitted BEGIN transaction must not pollute conn_b: {:?}",
            b_during_tx.indexed_paths_lower
        );
        conn_a.execute_batch("ROLLBACK;").expect("rollback tx");

        // 5. Same-pool autocommit local_only downgrade BEFORE conn_a drops invalidates conn_b immediately.
        upsert_scip_symbol_for_namespace(
            &conn_a,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "crates/app/src/live_drop.rs".to_string(),
                symbol: "app live_drop/live_fn().".to_string(),
                kind: "Function".to_string(),
                display_name: "live_fn".to_string(),
                doc_summary: None,
            },
        )
        .expect("insert live_drop");
        let b_cached = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn_b,
            ns,
            "cloud_llm",
        )
        .expect("b caches live_drop");
        assert_eq!(b_cached.indexed_paths_lower, vec!["crates/app/src/live_drop.rs"]);

        conn_a
            .execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = ?1 AND file_path = 'crates/app/src/live_drop.rs'",
                rusqlite::params![ns],
            )
            .expect("same-pool downgrade before drop");
        let b_after_live_downgrade =
            crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
                &conn_b,
                ns,
                "cloud_llm",
            )
            .expect("b after live downgrade");
        assert!(
            b_after_live_downgrade.indexed_paths_lower.is_empty(),
            "same-pool autocommit downgrade before checkout drop must invalidate conn_b immediately: {:?}",
            b_after_live_downgrade.indexed_paths_lower
        );

        drop(conn_b);
        drop(conn_a);
        drop(pool);
        std::fs::remove_dir_all(&dir).expect("clean dir removal after pool drop");
    }

    #[test]
    fn multiword_natural_prose_skips_field_fallback_while_direct_field_identifier_recalls() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-field",
            Sensitivity::Public,
            &ScipSymbol {
                file_path: "crates/cortex-cli/src/ipc/protocol.rs".to_string(),
                symbol: "rust-analyzer cargo cli 1.0 ipc/protocol/IngestResp#duplicate_dropped."
                    .to_string(),
                kind: "Field".to_string(),
                display_name: "duplicate_dropped".to_string(),
                doc_summary: None,
            },
        )
        .expect("upsert field");

        let prose_hits = search_code_symbols(
            &conn,
            "ns-field",
            "cloud_llm",
            "What is the canonical unit equivalence policy that prevents rules from being silently dropped as duplicates?",
            8,
        )
        .expect("prose search");
        assert!(
            prose_hits.is_empty(),
            "multi-word natural prose must not fall back to Field rows: {prose_hits:?}"
        );

        let direct_hits =
            search_code_symbols(&conn, "ns-field", "cloud_llm", "duplicate_dropped", 8)
                .expect("direct field search");
        assert_eq!(direct_hits.len(), 1);
        assert_eq!(direct_hits[0].display_name, "duplicate_dropped");
    }

    #[test]
    fn exact_lookup_sql_demotes_sibling_tests_rs_and_top_level_tests_dir_before_limit() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-tests-demote";
        for i in 0..40 {
            let fp = if i % 2 == 0 {
                format!("crates/m{i:02}/src/tests.rs")
            } else {
                format!("__tests__/m{i:02}.ts")
            };
            let sym = if i % 2 == 0 {
                format!("rust-analyzer cargo m{i:02} 0.1.0 tests/verify_token().")
            } else {
                format!("scip-typescript npm app 1.0.0 `__tests__/m{i:02}.ts`/verify_token().")
            };
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: fp,
                    symbol: sym,
                    kind: "Function".to_string(),
                    display_name: "verify_token".to_string(),
                    doc_summary: Some("Test helper".to_string()),
                },
            )
            .expect("seed test symbol");
        }
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Public,
            &ScipSymbol {
                file_path: "src/auth.rs".to_string(),
                symbol: "rust-analyzer cargo app 0.1.0 auth/verify_token().".to_string(),
                kind: "Function".to_string(),
                display_name: "verify_token".to_string(),
                doc_summary: Some("Production token verifier".to_string()),
            },
        )
        .expect("seed production symbol");

        let concept_hits = lookup_scip_symbol_exact_or_query(
            &conn,
            ns,
            "cloud_llm",
            Some("verify_token"),
            "how does authentication work",
            8,
        )
        .expect("exact lookup with prose concept");
        assert_eq!(
            concept_hits.len(),
            1,
            "production symbol must win exclusively over 40 tests.rs/__tests__ rows: {concept_hits:?}"
        );
        assert_eq!(concept_hits[0].file_path, "src/auth.rs");

        let ident_hits = lookup_scip_symbol_exact_or_query(
            &conn,
            ns,
            "cloud_llm",
            Some("verify_token"),
            "verify_token",
            8,
        )
        .expect("exact lookup with identifier concept");
        assert_eq!(
            ident_hits[0].file_path, "src/auth.rs",
            "production symbol must occupy slot 0 ahead of 40 tests.rs/__tests__ rows: {ident_hits:?}"
        );
    }

    #[test]
    fn fts_cross_join_query_plans_drive_from_fts_virtual_table_without_analyze() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-plan-check";
        // Seed a realistic Reference-heavy ratio without running ANALYZE (zero sqlite_stat1).
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
        for i in 0..1000usize {
            let kind = if i < 120 { "Function" } else { "Reference" };
            let fp = format!("src/mod_{:02}/file_{:02}.rs", i % 20, i % 10);
            let sym = format!("rust-analyzer cargo app 1.0 mod_{:02}/sym_{i}().", i % 20);
            let dn = format!("sym_{i}");
            conn.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'shareable')",
                params![ns, fp, sym, kind, dn],
            )
            .expect("seed symbol");
        }
        conn.execute_batch("COMMIT;").expect("commit");

        let has_stat1: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'sqlite_stat1'",
                [],
                |r| r.get(0),
            )
            .expect("check sqlite_stat1");
        assert_eq!(has_stat1, 0, "test must verify query plans without ANALYZE");

        let collect_plan = |sql: &str, bind_count: usize| -> Vec<String> {
            let explain = format!("EXPLAIN QUERY PLAN {sql}");
            let mut stmt = conn.prepare(&explain).expect("prepare explain");
            let mapper = |r: &rusqlite::Row<'_>| r.get::<_, String>(3);
            let rows: Vec<String> = match bind_count {
                4 => stmt
                    .query_map(params!["\"sym_10\"", ns, "cloud_llm", 32i64], mapper)
                    .expect("query plan 4")
                    .map(|r| r.expect("plan row"))
                    .collect(),
                5 => stmt
                    .query_map(
                        params!["display_name : (\"sym_10\")", ns, "cloud_llm", "sym_10", 32i64],
                        mapper,
                    )
                    .expect("query plan 5")
                    .map(|r| r.expect("plan row"))
                    .collect(),
                _ => unreachable!(),
            };
            rows
        };

        for (label, sql, binds) in [
            ("FTS_PRIMARY_SQL", FTS_PRIMARY_SQL, 4),
            (
                "FTS_DEFS_FALLBACK_SQL",
                super::super::code_search_rank::FTS_DEFS_FALLBACK_SQL,
                4,
            ),
            (
                "SELECT_EXACT_BY_FTS_DISPLAY_NAME_SQL",
                super::super::code_search_exact::SELECT_EXACT_BY_FTS_DISPLAY_NAME_SQL,
                5,
            ),
        ] {
            let plan = collect_plan(sql, binds);
            let fts_pos = plan
                .iter()
                .position(|line| line.contains("SCAN f VIRTUAL TABLE INDEX"))
                .unwrap_or_else(|| panic!("{label} must drive from FTS virtual table: {plan:?}"));
            let pk_pos = plan
                .iter()
                .position(|line| line.contains("SEARCH s USING INTEGER PRIMARY KEY (rowid=?)"))
                .unwrap_or_else(|| panic!("{label} must probe scip_symbols by rowid PK: {plan:?}"));
            assert!(
                fts_pos < pk_pos,
                "{label} must scan FTS5 before probing scip_symbols PK: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("idx_scip_sym_ns_symbol")),
                "{label} must never invert join onto idx_scip_sym_ns_symbol: {plan:?}"
            );
        }
    }

    #[test]
    fn secondary_prose_prunes_ubiquitous_tokens_losslessly_when_one_rare_token_survives() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-sec-prose-lossless";
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
        for f in 0..30usize {
            let fp = format!("src/mod_{f:02}/svc.rs");
            for d in 0..8usize {
                let dn = format!("dispatch_handler_{f}_{d}");
                let sym = format!("rust-analyzer cargo app 1.0 mod_{f:02}/{dn}().");
                conn.execute(
                    "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                     VALUES (?1, ?2, ?3, 'Function', ?4, 'shareable')",
                    params![ns, fp, sym, dn],
                )
                .expect("seed ubiquitous handler");
            }
        }
        conn.execute(
            "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
             VALUES (?1, 'src/auth.rs', 'rust-analyzer cargo app 1.0 auth/auth_bootstrap().', 'Function', 'auth_bootstrap', 'shareable'),
                    (?1, 'src/quorum.rs', 'rust-analyzer cargo app 1.0 quorum/quorum_handler().', 'Function', 'quorum_handler', 'shareable')",
            params![ns],
        )
        .expect("seed target symbols");
        conn.execute_batch("COMMIT;").expect("commit");

        let stats = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns,
            "cloud_llm",
        )
        .expect("compute stats");
        assert!(stats.symbol_df_ready);
        assert!(
            stats.ubiquitous_symbol_tokens.contains("handler"),
            "fixture must mark 'handler' ubiquitous: {:?}",
            stats.ubiquitous_symbol_tokens
        );
        assert!(!stats.ubiquitous_symbol_tokens.contains("quorum"));

        let hits = search_code_symbols_for_paths_pooled(
            &conn,
            ns,
            "cloud_llm",
            "how does auth_bootstrap use quorum handler",
            &[],
            8,
        )
        .expect("compound search");
        assert!(
            hits.iter().any(|h| h.display_name == "auth_bootstrap"),
            "primary code token must match: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.display_name == "quorum_handler"),
            "secondary prose must prune ubiquitous 'handler' from FTS expression without dropping single surviving rare token 'quorum': {hits:?}"
        );
    }

    #[test]
    fn order_by_free_distinct_paths_and_large_repo_warm_lookup_stays_fast() {
        let dir = std::env::temp_dir().join(format!(
            "cx_code_large_warm_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex_code.sqlite");

        let pool = SqlitePool::open_code(&db_path, 2).expect("open code pool");
        let ns = "ns-large-warm";
        {
            let seed_conn = pool.acquire().expect("seed conn");
            seed_conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
            for i in 0..20_000usize {
                let file_idx = i % 400;
                let fp = format!("crates/pkg_{:02}/src/mod_{:03}.rs", file_idx % 10, file_idx);
                let kind = if i < 5_000 { "Function" } else { "Reference" };
                let dn = if i == 4_242 {
                    "reconcile_ledger_snapshot".to_string()
                } else {
                    format!("sym_entry_{i}")
                };
                let sym = format!("rust-analyzer cargo pkg 1.0 mod_{file_idx:03}/{dn}().");
                seed_conn
                    .execute(
                        "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                         VALUES (?1, ?2, ?3, ?4, ?5, 'shareable')",
                        params![ns, fp, sym, kind, dn],
                    )
                    .expect("seed large repo");
            }
            seed_conn.execute_batch("COMMIT;").expect("commit");
        }
        // Re-acquire after seeding so pool_write_epoch reflects the committed rows cleanly.
        let conn = pool.acquire().expect("conn");

        // Verify distinct path index is strictly sorted and deduplicated in Rust without SQL ORDER BY.
        let path_only =
            crate::db::code_search_paths::compute_workspace_path_index_only(&conn, ns, "cloud_llm")
                .expect("path index");
        assert_eq!(path_only.indexed_paths_lower.len(), 400);
        assert!(
            path_only
                .indexed_paths_lower
                .windows(2)
                .all(|w| w[0] < w[1]),
            "indexed_paths_lower must be strictly sorted and unique"
        );

        // Warm PathStatsLruCache, then run a budgeted lookup under a 40ms ceiling.
        let _ = crate::db::code_search_paths::compute_workspace_path_stats_for_pool(
            &conn,
            ns,
            "cloud_llm",
        )
        .expect("warm stats");
        let started = std::time::Instant::now();
        let (hits, timeout_cause, stats_complete, cache_state) =
            search_code_symbols_for_paths_pooled_budgeted_detailed(
                &conn,
                ns,
                "cloud_llm",
                "how does reconcile_ledger_snapshot validate journal entries",
                &[],
                8,
                Some(std::time::Instant::now() + std::time::Duration::from_millis(40)),
            )
            .expect("warm budgeted search");
        let elapsed = started.elapsed();
        assert!(
            timeout_cause.is_none(),
            "warm 20k-row lookup timed out ({timeout_cause:?}) in {elapsed:?}"
        );
        assert!(stats_complete);
        assert_eq!(
            cache_state,
            Some(crate::db::code_search_store::PathStatsCacheState::WarmReady)
        );
        assert!(
            hits.iter()
                .any(|h| h.display_name == "reconcile_ledger_snapshot"),
            "expected target symbol hit in {hits:?}"
        );

        drop(conn);
        drop(pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_scip_restricts_to_exact_symbols_and_unambiguous_paths_while_failing_open() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:stale-scip-precision";
        let indexed_sha = "1111111111111111111111111111111111111111";
        let newer_head = "2222222222222222222222222222222222222222";

        upsert_scip_meta_for_namespace(
            &conn,
            ns,
            "0.4.0",
            indexed_sha,
            "2026-12-27T00:00:00Z",
        )
        .expect("seed meta");
        for sym in [
            ScipSymbol {
                file_path: "crates/cortex-core/src/retrieval.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 1.0 retrieval/execute_hybrid_recall_for_paths()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "execute_hybrid_recall_for_paths".to_string(),
                doc_summary: Some("Hybrid recall retrieval paths".to_string()),
            },
            ScipSymbol {
                file_path: "crates/cortex-core/src/rcu.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 1.0 rcu/SnapshotRcuIndex#".to_string(),
                kind: "Struct".to_string(),
                display_name: "SnapshotRcuIndex".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-core/src/fs_safe.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 1.0 fs_safe/impl#[FsGuard]o_nofollow()."
                    .to_string(),
                kind: "Method".to_string(),
                display_name: "[FsGuard]o_nofollow".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-cli/src/ipc/protocol.rs".to_string(),
                symbol: "rust-analyzer cargo cli 1.0 ipc/protocol/IngestResp#duplicate_dropped."
                    .to_string(),
                kind: "Field".to_string(),
                display_name: "duplicate_dropped".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/app/src/config.rs".to_string(),
                symbol: "rust-analyzer cargo app 1.0 config/TIMEOUT.".to_string(),
                kind: "Constant".to_string(),
                display_name: "TIMEOUT".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-core/src/policy_ratchet.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 1.0 policy_ratchet/verify_policy_lock_nofollow()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "verify_policy_lock_nofollow".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/a/src/lib.rs".to_string(),
                symbol: "rust-analyzer cargo a 1.0 lib_alpha().".to_string(),
                kind: "Function".to_string(),
                display_name: "lib_alpha".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/b/src/lib.rs".to_string(),
                symbol: "rust-analyzer cargo b 1.0 lib_beta().".to_string(),
                kind: "Function".to_string(),
                display_name: "lib_beta".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-cli/src/xml_envelope.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 1.0 xml_envelope/render_cortex_context_xml_with_report()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "render_cortex_context_xml_with_report".to_string(),
                doc_summary: None,
            },
        ] {
            upsert_scip_symbol_for_namespace(&conn, ns, Sensitivity::Public, &sym)
                .expect("seed sym");
        }

        // Exact symbols, impl-prefixed methods, Fields, ALL-CAPS, dotted compound calls, and
        // unambiguous paths still recall when stale.
        let exact = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "inspect execute_hybrid_recall_for_paths",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale exact");
        assert!(exact.iter().any(|h| h.display_name == "execute_hybrid_recall_for_paths"));

        let impl_hit = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "check o_nofollow",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale impl");
        assert!(impl_hit.iter().any(|h| h.display_name == "[FsGuard]o_nofollow"));

        let field_hit = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "duplicate_dropped",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale field");
        assert!(field_hit.iter().any(|h| h.display_name == "duplicate_dropped"));

        let all_caps = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "what is TIMEOUT in config files",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale all-caps");
        assert!(all_caps.iter().any(|h| h.display_name == "TIMEOUT"));

        let dotted = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "check c.verify_policy_lock_nofollow",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale dotted");
        assert!(dotted.iter().any(|h| h.display_name == "verify_policy_lock_nofollow"));

        let unambig_path = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "inspect crates/cortex-core/src/retrieval.rs",
            &[],
            Some(newer_head),
            8,
        )
        .expect("stale path");
        assert!(unambig_path.iter().any(|h| h.display_name == "execute_hybrid_recall_for_paths"));

        // Ambiguous bare basename, prefix/substring approximations, and pure prose abstain when stale.
        for abstain_q in [
            "check lib.rs",
            "check execute_hybrid",
            "check RcuIndex",
            "please inspect hybrid recall retrieval paths",
        ] {
            let hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                abstain_q,
                &[],
                Some(newer_head),
                8,
            )
            .expect("stale abstain");
            assert!(
                hits.is_empty(),
                "stale SCIP must abstain on `{abstain_q}`, got {hits:?}"
            );
        }

        // Explicit active IDE tab (`StrictFilter`) still surfaces primary definitions when stale.
        let active_tab = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "refactor envelope budget formatting",
            &["crates/cortex-cli/src/xml_envelope.rs".to_string()],
            Some(newer_head),
            8,
        )
        .expect("stale active tab");
        assert!(
            active_tab
                .iter()
                .any(|h| h.display_name == "render_cortex_context_xml_with_report")
        );

        // Fresh HEAD, None HEAD, and non-hex HEAD fail open and allow normal prose recall.
        for fresh_or_open in [Some(indexed_sha), None, Some("   "), Some("not-a-sha")] {
            let prose = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "please inspect hybrid recall retrieval paths",
                &[],
                fresh_or_open,
                8,
            )
            .expect("fresh/open prose");
            assert!(
                prose
                    .iter()
                    .any(|h| h.display_name == "execute_hybrid_recall_for_paths"),
                "head={fresh_or_open:?} should fail open / match fresh prose"
            );
        }

        // "working-tree" scip_meta vs real hex HEAD evaluates as stale.
        upsert_scip_meta_for_namespace(
            &conn,
            ns,
            "0.4.0",
            "working-tree",
            "2026-12-27T00:01:00Z",
        )
        .expect("seed working-tree");
        let wt_prose = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "please inspect hybrid recall retrieval paths",
            &[],
            Some(newer_head),
            8,
        )
        .expect("working-tree stale prose");
        assert!(wt_prose.is_empty());
    }

    #[test]
    fn unindexed_structural_ident_blocks_weak_prose_and_module_path_traps_preserving_fields_and_brands() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:unindexed-ident-precision";
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        upsert_scip_meta_for_namespace(&conn, ns, "0.4.0", head, "2026-12-27T00:00:00Z")
            .expect("seed meta");

        for sym in [
            ScipSymbol {
                file_path: "crates/cortex-core/src/adr_frontmatter_lint.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 1.0 adr_frontmatter_lint/enforce_modified_sealed_lint()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "enforce_modified_sealed_lint".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/app/src/auth/session.rs".to_string(),
                symbol: "rust-analyzer cargo app 1.0 auth/session/reset_timer().".to_string(),
                kind: "Function".to_string(),
                display_name: "reset_timer".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/app/src/parser.rs".to_string(),
                symbol: "rust-analyzer cargo app 1.0 parser/enum_parser().".to_string(),
                kind: "Function".to_string(),
                display_name: "enum_parser".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-cli/src/ipc/protocol.rs".to_string(),
                symbol: "rust-analyzer cargo cli 1.0 ipc/protocol/IngestResp#duplicate_dropped."
                    .to_string(),
                kind: "Field".to_string(),
                display_name: "duplicate_dropped".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-cli/src/ipc/protocol.rs".to_string(),
                symbol: "rust-analyzer cargo cli 1.0 ipc/protocol/check_ingest_protocol()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "check_ingest_protocol".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cortex-cli/src/scip_runner/exec.rs".to_string(),
                symbol: "rust-analyzer cargo cli 1.0 scip_runner/exec/execute_macos_seatbelt_scip()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "execute_macos_seatbelt_scip".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/app/src/webhooks.rs".to_string(),
                symbol: "rust-analyzer cargo app 1.0 webhooks/verify_github_webhook_signature()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "verify_github_webhook_signature".to_string(),
                doc_summary: None,
            },
        ] {
            upsert_scip_symbol_for_namespace(&conn, ns, Sensitivity::Public, &sym)
                .expect("seed sym");
        }

        // Unindexed structural idents must NOT fall back to weak 1-symbol or module-path hits.
        for trap_q in [
            "enum MaintainersLookup",
            "how does MaintainersLookup affect sealed verification",
            "How does verify_session_token_v2 work for auth session?",
        ] {
            let hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                trap_q,
                &[],
                Some(head),
                8,
            )
            .expect("unindexed trap search");
            assert!(
                hits.is_empty(),
                "unindexed structural ident trap `{trap_q}` must abstain, got {hits:?}"
            );
        }

        // Indexed Field in a multi-word prompt must NOT be starved by prose Function hits.
        let field_hits = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "check ingest protocol field duplicate_dropped",
            &[],
            Some(head),
            8,
        )
        .expect("multi-word field search");
        assert!(
            field_hits.iter().any(|h| h.display_name == "duplicate_dropped"),
            "explicit Field must run before StrictUnindexedProse: {field_hits:?}"
        );

        // Strongly corroborated display_name prose (`>= 2` own identifier matches) still recalls.
        let strong_prose = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "check MaintainersLookup in how macos seatbelt executes scip indexing",
            &[],
            Some(head),
            8,
        )
        .expect("strong prose");
        assert!(
            strong_prose
                .iter()
                .any(|h| h.display_name == "execute_macos_seatbelt_scip")
        );

        // Shorter brand words (`GitHub`) and short alnum tags (`H12`) stay non-structural.
        let brand_hits = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "how does GitHub webhook signature verification work?",
            &[],
            Some(head),
            8,
        )
        .expect("brand query");
        assert!(
            brand_hits
                .iter()
                .any(|h| h.display_name == "verify_github_webhook_signature")
        );

        let tag_hits = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "how does H12 macos seatbelt scip work?",
            &[],
            Some(head),
            8,
        )
        .expect("tag query");
        assert!(
            tag_hits
                .iter()
                .any(|h| h.display_name == "execute_macos_seatbelt_scip")
        );
    }

    #[test]
    fn double_colon_digit_camel_mixed_explicit_and_single_token_inflection_edge_cases() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:edge-cases";
        let fresh_head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let stale_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        upsert_scip_meta_for_namespace(&conn, ns, "0.4.0", fresh_head, "2026-12-27T00:00:00Z")
            .expect("seed meta");

        // Seed 70 unrelated `acquire` methods and 70 unrelated `SqlitePool` methods to prove
        // `SqlitePool::acquire` never drowns outside SQL `fetch_cap` in large repos.
        for idx in 0..70usize {
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: format!("crates/other/src/m{idx}.rs"),
                    symbol: format!("rust-analyzer cargo other 1.0 m{idx}/OtherPool#acquire()."),
                    kind: "Method".to_string(),
                    display_name: "acquire".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed acquire decoy");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: "crates/db/src/pool.rs".to_string(),
                    symbol: format!("rust-analyzer cargo db 1.0 pool/SqlitePool#helper_{idx}()."),
                    kind: "Method".to_string(),
                    display_name: format!("helper_{idx}"),
                    doc_summary: None,
                },
            )
            .expect("seed pool decoy");
        }

        for sym in [
            ScipSymbol {
                file_path: "crates/db/src/pool.rs".to_string(),
                symbol: "rust-analyzer cargo db 1.0 pool/impl#[SqlitePool]acquire().".to_string(),
                kind: "Method".to_string(),
                display_name: "[SqlitePool]acquire".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/db/src/mod.rs".to_string(),
                symbol: "rust-analyzer cargo db 1.0 db/acquire().".to_string(),
                kind: "Function".to_string(),
                display_name: "acquire".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cfg/src/config.rs".to_string(),
                symbol: "rust-analyzer cargo cfg 1.0 config/config().".to_string(),
                kind: "Function".to_string(),
                display_name: "config".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cfg/src/other.rs".to_string(),
                symbol: "rust-analyzer cargo cfg 1.0 other/config().".to_string(),
                kind: "Function".to_string(),
                display_name: "config".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/net/src/runtime.rs".to_string(),
                symbol: "rust-analyzer cargo tokio 1.0 runtime/Runtime#spawn().".to_string(),
                kind: "Method".to_string(),
                display_name: "spawn".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/db/src/conn.rs".to_string(),
                symbol: "rust-analyzer cargo rusqlite 0.32 connection/Connection#open()."
                    .to_string(),
                kind: "Reference".to_string(),
                display_name: "open".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/cfg/src/const.rs".to_string(),
                symbol: "rust-analyzer cargo cfg 1.0 const/TIMEOUT.".to_string(),
                kind: "Constant".to_string(),
                display_name: "TIMEOUT".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/policy/src/lock.rs".to_string(),
                symbol: "rust-analyzer cargo policy 1.0 lock/verify_policy_lock_nofollow()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "verify_policy_lock_nofollow".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/policy/src/lint.rs".to_string(),
                symbol: "rust-analyzer cargo policy 1.0 lint/enforce_modified_sealed_lint()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "enforce_modified_sealed_lint".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/web/src/handlers.rs".to_string(),
                symbol: "rust-analyzer cargo web 1.0 handlers/handle_handler().".to_string(),
                kind: "Function".to_string(),
                display_name: "handle_handler".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/xml/src/envelope.rs".to_string(),
                symbol: "rust-analyzer cargo xml 1.0 envelope/render_xml().".to_string(),
                kind: "Function".to_string(),
                display_name: "render_xml".to_string(),
                doc_summary: None,
            },
            ScipSymbol {
                file_path: "crates/ipc/src/proto.rs".to_string(),
                symbol: "rust-analyzer cargo ipc 1.0 proto/Ingest#duplicate_dropped.".to_string(),
                kind: "Field".to_string(),
                display_name: "duplicate_dropped".to_string(),
                doc_summary: None,
            },
        ] {
            upsert_scip_symbol_for_namespace(&conn, ns, Sensitivity::Public, &sym)
                .expect("seed edge sym");
        }

        // 1. `::`-qualified single-word / TitleCase leaves work on BOTH fresh and stale indexes,
        //    never drown amid 70+ unrelated leaves, and never leak wrong-parent `other/config()`.
        for head in [fresh_head, stale_head] {
            let pool_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "call SqlitePool::acquire",
                &[],
                Some(head),
                8,
            )
            .expect("SqlitePool::acquire");
            assert!(
                pool_hits
                    .iter()
                    .any(|h| h.display_name == "[SqlitePool]acquire"),
                "SqlitePool::acquire must recall on head={head}: {pool_hits:?}"
            );
            assert!(
                !pool_hits.iter().any(|h| h.symbol.contains("OtherPool")),
                "SqlitePool::acquire must reject OtherPool decoys: {pool_hits:?}"
            );

            let db_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "call db::acquire",
                &[],
                Some(head),
                8,
            )
            .expect("db::acquire");
            assert_eq!(db_hits.len(), 1, "db::acquire on head={head}: {db_hits:?}");
            assert!(db_hits[0].symbol.contains("db/acquire"));

            let cfg_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "inspect Config::config",
                &[],
                Some(head),
                8,
            )
            .expect("Config::config");
            assert_eq!(cfg_hits.len(), 1, "Config::config on head={head}: {cfg_hits:?}");
            assert!(cfg_hits[0].symbol.contains("config/config"));

            let spawn_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "call tokio::Runtime::spawn",
                &[],
                Some(head),
                8,
            )
            .expect("tokio::Runtime::spawn");
            assert!(spawn_hits.iter().any(|h| h.display_name == "spawn"));

            // Mixed queries pairing an unindexed structural ident with an indexed ALL-CAPS
            // constant or compound dotted member must recall monotonically on fresh AND stale.
            let const_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "what is TIMEOUT in MissingStructName",
                &[],
                Some(head),
                8,
            )
            .expect("TIMEOUT + unindexed ident");
            assert!(
                const_hits.iter().any(|h| h.display_name == "TIMEOUT"),
                "TIMEOUT must recall monotonically on head={head}: {const_hits:?}"
            );

            let dotted_hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                "check c.verify_policy_lock_nofollow on MissingStructName",
                &[],
                Some(head),
                8,
            )
            .expect("dotted + unindexed ident");
            assert!(
                dotted_hits
                    .iter()
                    .any(|h| h.display_name == "verify_policy_lock_nofollow"),
                "dotted member must recall monotonically on head={head}: {dotted_hits:?}"
            );
        }

        // Fresh Reference-only `::` lookup (`rusqlite::Connection::open`) succeeds via exact
        // Reference lookup.
        let ref_hits = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "call rusqlite::Connection::open",
            &[],
            Some(fresh_head),
            8,
        )
        .expect("rusqlite::Connection::open");
        assert!(ref_hits.iter().any(|h| h.display_name == "open"));

        // 2. Digit-containing CamelCase structural idents (`Sha256Verifier`, `PolicyLockV2Verifier`)
        //    must block weak prose fallback on fresh indexes.
        for digit_camel_trap in [
            "enum Sha256Verifier",
            "how does PolicyLockV2Verifier affect sealed verification",
        ] {
            let hits = search_code_symbols_for_paths_with_head(
                &conn,
                ns,
                "cloud_llm",
                digit_camel_trap,
                &[],
                Some(fresh_head),
                8,
            )
            .expect("digit camel trap");
            assert!(
                hits.is_empty(),
                "digit-containing CamelCase trap `{digit_camel_trap}` must abstain: {hits:?}"
            );
        }

        // 3. Single inflected query token (`handlers`) must not satisfy StrictUnindexedProse
        //    by matching two own segments (`handle` + `handler`) from one query token.
        let inflect_hits = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "inspect handlers for MissingStructName request",
            &[],
            Some(fresh_head),
            8,
        )
        .expect("single-token inflection trap");
        assert!(
            inflect_hits.is_empty(),
            "single inflected token must not pass StrictUnindexedProse: {inflect_hits:?}"
        );

        // 4. Stale query naming BOTH an unambiguous indexed path and an explicit Field recalls both.
        let stale_path_and_field = search_code_symbols_for_paths_with_head(
            &conn,
            ns,
            "cloud_llm",
            "check envelope.rs and duplicate_dropped",
            &[],
            Some(stale_head),
            8,
        )
        .expect("stale path + field");
        assert!(
            stale_path_and_field
                .iter()
                .any(|h| h.display_name == "render_xml")
                && stale_path_and_field
                    .iter()
                    .any(|h| h.display_name == "duplicate_dropped"),
            "stale path + explicit Field must recall both: {stale_path_and_field:?}"
        );
    }
}
