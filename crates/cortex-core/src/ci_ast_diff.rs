//! 4-Rule AST Symbol Rename Reconciliation (`Jaccard >= 0.80`) & `Tier 1` Route-Guard AST
//! Evaluator (`AC-05.2`, Mimari Plan §6.3).
//!
//! Enforces the four frozen rename-reconciliation invariants:
//! 1. **Short-Wrapper Floor:** Functions/blocks with `ast_nodes < min_ast_nodes (15)` OR
//!    `normalized_tokens < min_normalized_tokens (25)` are unconditionally excluded from Jaccard
//!    rename exemption (deterministically blocking the `0.871` short-wrapper raw-SQL bypass).
//! 2. **1-to-1 Maximum-Weight Bipartite Matching:** Exact Kuhn-Munkres (Hungarian) solver over
//!    eligible `(BASE, HEAD)` function pairs with `Jaccard >= 0.80`.
//! 3. **Taint Source & Dangerous Sink Class Preservation:** `req.*`, `ctx.request.*`, `env.*` and
//!    `sql.*`, `exec.*`, `eval`, `query_raw` tokens are preserved as canonical class markers in
//!    `normalized_ast_tokens` and never abstracted into generic `$ID` placeholders.
//! 4. **Cross-File Moved Symbols:** Cross-file named pairs where the `BASE` symbol disappears
//!    from its original file with `Jaccard >= 0.95`, `normalized_tokens >= 30`, `lines >= 4`,
//!    and substantive non-punctuation `tokens >= 15` emit `[MOVED_SYMBOL_CANDIDATE]` telemetry
//!    warnings carrying exact 1-based line ranges.

use crate::ast_synthesis::{
    AstRuleViolation, CompiledAstPolicyRule, detect_ast_language_from_path,
    extract_enclosing_type_or_impl, extract_function_name_from_node, format_scoped_function_name,
    scan_source_with_ast_rules, scan_source_with_ast_rules_filtered, split_scoped_function_name,
};
use crate::critic::glob_matches_path;
use ast_grep_core::{Doc, Node};
use ast_grep_language::{Language, SupportLang};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

mod bipartite;
mod route_guard;
mod tokenizer;

pub use bipartite::match_renamed_functions_bipartite;
use route_guard::{evaluate_route_guard_removal_on_file, head_has_unguarded_routes};
use tokenizer::normalize_ast_tokens_from_cst_node;
pub use tokenizer::{
    is_hash_comment_language_path, normalize_ast_tokens_preserving_taint_sinks,
    normalize_ast_tokens_preserving_taint_sinks_for_path,
};

pub const DEFAULT_MIN_AST_NODES: usize = 15;
pub const DEFAULT_MIN_NORMALIZED_TOKENS: usize = 25;
pub const DEFAULT_MAX_FANOUT_FILES: usize = 200;
pub const MAX_BIPARTITE_DIM: usize = 1024;
pub const MIN_RENAME_JACCARD: f64 = 0.80;
pub const MOVED_SYMBOL_MIN_JACCARD: f64 = 0.95;
pub const MOVED_SYMBOL_MIN_TOKENS: usize = 30;
pub const MOVED_SYMBOL_MIN_LINES: usize = 4;
pub const MOVED_SYMBOL_MIN_SUBSTANTIVE_TOKENS: usize = 15;
pub const MOVED_SYMBOL_WARNING_TAG: &str = "[MOVED_SYMBOL_CANDIDATE]";

/// Frozen `Tier 1` route-protection target file globs (§6.3).
pub const ROUTE_GUARD_TARGET_GLOBS: &[&str] = &[
    "*routes*",
    "**/*routes*",
    "*router*",
    "**/*router*",
    "*middleware*",
    "**/*middleware*",
    "*.module.*",
    "**/*.module.*",
    "app/api/**/route.*",
    "**/app/api/**/route.*",
];

fn default_collect_moved_symbols_when_clean() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier1AstDiffConfig {
    pub min_ast_nodes: usize,
    pub min_normalized_tokens: usize,
    pub max_fanout_files: usize,
    pub min_rename_jaccard: f64,
    #[serde(default = "default_collect_moved_symbols_when_clean")]
    pub collect_moved_symbols_when_clean: bool,
}

impl Default for Tier1AstDiffConfig {
    fn default() -> Self {
        Self {
            min_ast_nodes: DEFAULT_MIN_AST_NODES,
            min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
            max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
            min_rename_jaccard: MIN_RENAME_JACCARD,
            collect_moved_symbols_when_clean: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedAstFunction {
    pub file_path: String,
    pub symbol_name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub ast_nodes: usize,
    pub normalized_tokens: Vec<String>,
    pub taint_and_sink_classes: BTreeSet<String>,
}

impl ExtractedAstFunction {
    #[inline]
    pub fn meets_short_wrapper_floor(&self, min_ast_nodes: usize, min_normalized_tokens: usize) -> bool {
        self.ast_nodes >= min_ast_nodes && self.normalized_tokens.len() >= min_normalized_tokens
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchedFunctionRename {
    pub base_file: String,
    pub base_symbol: String,
    pub head_file: String,
    pub head_symbol: String,
    pub jaccard: f64,
    pub base_ast_nodes: usize,
    pub head_ast_nodes: usize,
    pub head_normalized_tokens: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MovedSymbolCandidate {
    pub base_file: String,
    pub base_symbol: String,
    #[serde(default)]
    pub base_start_line: usize,
    #[serde(default)]
    pub base_end_line: usize,
    pub head_file: String,
    pub head_symbol: String,
    #[serde(default)]
    pub head_start_line: usize,
    #[serde(default)]
    pub head_end_line: usize,
    pub jaccard: f64,
    pub normalized_tokens: usize,
    pub warning_message: String,
}

#[derive(Debug, Clone, Default)]
pub struct Tier1ChangedFile {
    pub head_path: String,
    pub base_path: Option<String>,
    pub base_source: Option<String>,
    pub head_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier1AstDiffReport {
    pub blocking_violations: Vec<AstRuleViolation>,
    pub exempted_legacy_violations: Vec<AstRuleViolation>,
    pub matched_renames: Vec<MatchedFunctionRename>,
    pub moved_symbol_candidates: Vec<MovedSymbolCandidate>,
    pub short_wrapper_blocks: usize,
    pub route_files_evaluated: Vec<String>,
    pub skipped_unrelated_route_files: Vec<String>,
    pub fanout_limit_reached: bool,
}

fn validate_rename_map_path(raw_path: &str, record_idx: usize) -> Result<&str, String> {
    if raw_path.is_empty() || raw_path.trim().is_empty() {
        return Err(format!(
            "invalid rename-map at record {}: empty path column",
            record_idx
        ));
    }
    if raw_path.starts_with('"') || raw_path.ends_with('"') {
        return Err(format!(
            "invalid rename-map at record {}: quoted path `{raw_path}` rejected (generate with `git -c core.quotePath=false` or `-z`)",
            record_idx
        ));
    }
    if raw_path.chars().any(char::is_control) {
        return Err(format!(
            "invalid rename-map at record {}: control character in path `{raw_path}`",
            record_idx
        ));
    }
    Ok(raw_path)
}

fn is_valid_similarity_status(status: &str, prefix: char) -> bool {
    status.starts_with(prefix) && status[1..].chars().all(|c| c.is_ascii_digit())
}

fn is_valid_single_path_status(status: &str) -> bool {
    matches!(status, "A" | "M" | "D" | "T" | "U" | "X")
}

/// Parse two-endpoint `git -c core.quotePath=false diff -M70% --name-status --diff-filter=R <base> <head>`
/// TSV (or `-z` NUL-delimited) output into a `head_path -> base_path` lookup map.
///
/// Fails closed (`Err`) if any record is C-quoted (`starts_with('"')`), has an unexpected status
/// code, or has the wrong number of columns (`[SERAPH-S4-04]`).
pub fn parse_git_rename_map_tsv(raw_tsv: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    if raw_tsv.trim().is_empty() {
        return Ok(map);
    }

    if raw_tsv.contains('\0') {
        let mut fields: Vec<&str> = raw_tsv.split('\0').collect();
        if fields.last().copied() == Some("") {
            fields.pop();
        }
        let mut idx = 0usize;
        let mut rec_no = 1usize;
        while idx < fields.len() {
            let status = fields[idx];
            if status.starts_with('"') {
                return Err(format!(
                    "invalid rename-map (-z) at record {rec_no}: quoted status `{status}`"
                ));
            }
            if is_valid_similarity_status(status, 'R') || is_valid_similarity_status(status, 'C') {
                if idx + 2 >= fields.len() {
                    return Err(format!(
                        "invalid rename-map (-z) at record {rec_no}: `{status}` requires 2 path tokens"
                    ));
                }
                let old_path = validate_rename_map_path(fields[idx + 1], rec_no)?;
                let new_path = validate_rename_map_path(fields[idx + 2], rec_no)?;
                if status.starts_with('R') {
                    map.insert(new_path.to_string(), old_path.to_string());
                }
                idx += 3;
            } else if is_valid_single_path_status(status) {
                if idx + 1 >= fields.len() {
                    return Err(format!(
                        "invalid rename-map (-z) at record {rec_no}: `{status}` requires 1 path token"
                    ));
                }
                let _ = validate_rename_map_path(fields[idx + 1], rec_no)?;
                idx += 2;
            } else {
                return Err(format!(
                    "invalid rename-map (-z) at record {rec_no}: unexpected status token `{status}`"
                ));
            }
            rec_no += 1;
        }
        return Ok(map);
    }

    for (zero_idx, raw_line) in raw_tsv.split('\n').enumerate() {
        let line_no = zero_idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let status = cols[0];
        if status.starts_with('"') {
            return Err(format!(
                "invalid rename-map TSV at line {line_no}: quoted token `{status}`"
            ));
        }
        if is_valid_similarity_status(status, 'R') || is_valid_similarity_status(status, 'C') {
            if cols.len() != 3 {
                return Err(format!(
                    "invalid rename-map TSV at line {line_no}: `{status}` entry requires exactly 3 tab-separated columns, got {}",
                    cols.len()
                ));
            }
            let old_path = validate_rename_map_path(cols[1], line_no)?;
            let new_path = validate_rename_map_path(cols[2], line_no)?;
            if status.starts_with('R') {
                map.insert(new_path.to_string(), old_path.to_string());
            }
        } else if is_valid_single_path_status(status) {
            if cols.len() != 2 {
                return Err(format!(
                    "invalid rename-map TSV at line {line_no}: `{status}` entry requires exactly 2 tab-separated columns, got {}",
                    cols.len()
                ));
            }
            let _ = validate_rename_map_path(cols[1], line_no)?;
        } else {
            return Err(format!(
                "invalid rename-map TSV at line {line_no}: unexpected status or column layout in `{line}`"
            ));
        }
    }

    Ok(map)
}

/// Return `true` iff `file_path` matches one of the frozen `Tier 1` route-protection globs
/// (`*routes*`, `*router*`, `*middleware*`, `*.module.*`, `app/api/**/route.*`).
pub fn is_route_guard_target_path(file_path: &str) -> bool {
    ROUTE_GUARD_TARGET_GLOBS
        .iter()
        .any(|glob| glob_matches_path(glob, file_path))
}

fn count_named_ast_nodes<D: Doc>(node: &Node<'_, D>) -> usize {
    let mut count = usize::from(node.is_named());
    for child in node.children() {
        count += count_named_ast_nodes(&child);
    }
    count
}

pub(super) fn is_function_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_item"
            | "function_definition"
            | "method_definition"
            | "method_declaration"
            | "arrow_function"
            | "function_expression"
            | "closure_expression"
    )
}

fn collect_functions_recursive<D: Doc>(
    node: &Node<'_, D>,
    file_path: &str,
    lang: SupportLang,
    out: &mut Vec<ExtractedAstFunction>,
) {
    if is_function_node_kind(&node.kind()) {
        let start_line = node.start_pos().line() + 1;
        let end_line = (node.end_pos().line() + 1).max(start_line);
        let bare_name = extract_function_name_from_node(node)
            .unwrap_or_else(|| format!("<anon@{start_line}>"));
        let scope = extract_enclosing_type_or_impl(node);
        let symbol_name = format_scoped_function_name(scope.as_deref(), &bare_name);
        let ast_nodes = count_named_ast_nodes(node);
        let (normalized_tokens, taint_and_sink_classes) =
            normalize_ast_tokens_from_cst_node(node, lang);
        out.push(ExtractedAstFunction {
            file_path: file_path.to_string(),
            symbol_name,
            start_line,
            end_line,
            ast_nodes,
            normalized_tokens,
            taint_and_sink_classes,
        });
    }
    for child in node.children() {
        collect_functions_recursive(&child, file_path, lang, out);
    }
}

/// Extract all AST function/method definitions from `(file_path, source)` along with their
/// named AST node counts and taint/sink-preserving normalized token streams.
pub fn extract_ast_functions_from_source(
    file_path: &str,
    source: &str,
) -> Vec<ExtractedAstFunction> {
    let Some(lang) = detect_ast_language_from_path(file_path) else {
        return Vec::new();
    };
    let grep = lang.ast_grep(source);
    let mut out = Vec::new();
    collect_functions_recursive(&grep.root(), file_path, lang, &mut out);
    out
}

/// Compute multiset (bag) Jaccard similarity $\frac{\sum \min(c_A, c_B)}{\sum \max(c_A, c_B)} \in [0, 1]$.
pub fn compute_token_multiset_jaccard(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut counts_a: BTreeMap<&str, usize> = BTreeMap::new();
    let mut counts_b: BTreeMap<&str, usize> = BTreeMap::new();
    for tok in a {
        *counts_a.entry(tok.as_str()).or_insert(0) += 1;
    }
    for tok in b {
        *counts_b.entry(tok.as_str()).or_insert(0) += 1;
    }

    let mut intersection = 0usize;
    let mut union = 0usize;

    for (&k, &ca) in &counts_a {
        let cb = counts_b.get(k).copied().unwrap_or(0);
        intersection += ca.min(cb);
        union += ca.max(cb);
    }
    for (&k, &cb) in &counts_b {
        if !counts_a.contains_key(k) {
            union += cb;
        }
    }

    if union == 0 {
        0.0
    } else {
        (intersection as f64) / (union as f64)
    }
}

fn taint_or_sink_token_counts(tokens: &[String]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for tok in tokens {
        if tok.starts_with("TAINT_SOURCE:") || tok.starts_with("DANGEROUS_SINK:") {
            *counts.entry(tok.as_str()).or_insert(0) += 1;
        }
    }
    counts
}

fn head_escalates_taint_or_sink(base: &ExtractedAstFunction, head: &ExtractedAstFunction) -> bool {
    if head
        .taint_and_sink_classes
        .iter()
        .any(|cls| !base.taint_and_sink_classes.contains(cls))
    {
        return true;
    }
    let base_counts = taint_or_sink_token_counts(&base.normalized_tokens);
    let head_counts = taint_or_sink_token_counts(&head.normalized_tokens);
    head_counts
        .into_iter()
        .any(|(cls, head_cnt)| head_cnt > base_counts.get(cls).copied().unwrap_or(0))
}

/// Bounded `<= 4` thread Rayon pool with explicit `2 MiB` worker stacks so deep tree-sitter
/// AST traversals never hit macOS's `512 KiB` default pthread stack limit.
fn bounded_ast_diff_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(2)
            .clamp(2, 4);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(2 * 1024 * 1024)
            .thread_name(|idx| format!("cortex-ast-diff-{idx}"))
            .build()
            .ok()
    })
    .as_ref()
}

fn run_in_bounded_ast_pool<T: Send>(item_count: usize, work: impl FnOnce() -> T + Send) -> T {
    if item_count <= 1 {
        return work();
    }
    if let Some(pool) = bounded_ast_diff_pool() {
        pool.install(work)
    } else {
        work()
    }
}

/// Run `Tier 1` AST policy scanning, route-guard AST evaluation (`max_fanout_files`), and
/// 4-rule function rename reconciliation across `changed_files` (`AC-05.2`).
pub fn reconcile_tier1_ast_diff(
    changed_files: &[Tier1ChangedFile],
    policy_rules: &[CompiledAstPolicyRule],
    cfg: &Tier1AstDiffConfig,
) -> Tier1AstDiffReport {
    reconcile_tier1_ast_diff_lazy_base(changed_files, policy_rules, cfg, |_| None)
}

/// Two-phase `Tier 1` AST & route-guard reconciliation with on-demand `BASE` blob loading:
/// 1. Pre-assigns route-guard fanout slots sequentially and scans `HEAD` sources in parallel
///    (bounded `<= 4` threads, `2 MiB` stacks), fetching `BASE` for a route file only if `HEAD`
///    actually contains unguarded routes.
/// 2. Short-circuits immediately when `HEAD` has zero enclosing-function violations and
///    `!cfg.collect_moved_symbols_when_clean`, skipping all `BASE` extraction and bipartite matching.
/// 3. When reconciliation is needed, loads `BASE` across all changed/deleted same-language files
///    (preserving cross-file move exemptions) and scans `BASE` strictly against violated rule IDs.
pub fn reconcile_tier1_ast_diff_lazy_base<F>(
    changed_files: &[Tier1ChangedFile],
    policy_rules: &[CompiledAstPolicyRule],
    cfg: &Tier1AstDiffConfig,
    mut load_base: F,
) -> Tier1AstDiffReport
where
    F: FnMut(&str) -> Option<String>,
{
    let mut route_files_evaluated = Vec::new();
    let mut skipped_unrelated_route_files = Vec::new();
    let mut fanout_limit_reached = false;
    let mut active_entries: Vec<(usize, bool)> = Vec::new();
    let mut deleted_indices: Vec<usize> = Vec::new();

    for (idx, cf) in changed_files.iter().enumerate() {
        let Some(head_src) = cf.head_source.as_deref() else {
            deleted_indices.push(idx);
            continue;
        };
        if cf.base_source.as_deref() == Some(head_src)
            && cf.base_path.as_deref().unwrap_or(&cf.head_path) == cf.head_path
        {
            skipped_unrelated_route_files.push(cf.head_path.clone());
            continue;
        }
        let eval_route = if is_route_guard_target_path(&cf.head_path) {
            if route_files_evaluated.len() < cfg.max_fanout_files {
                route_files_evaluated.push(cf.head_path.clone());
                true
            } else {
                fanout_limit_reached = true;
                false
            }
        } else {
            skipped_unrelated_route_files.push(cf.head_path.clone());
            false
        };
        active_entries.push((idx, eval_route));
    }

    // First pass: head-only AST rule scan and fast unguarded-route check in parallel.
    struct HeadPhaseItem {
        idx: usize,
        violations: Vec<AstRuleViolation>,
        needs_lazy_route_base: bool,
    }
    let phase1_results: Vec<HeadPhaseItem> = run_in_bounded_ast_pool(active_entries.len(), || {
        active_entries
            .par_iter()
            .map(|&(idx, eval_route)| {
                let cf = &changed_files[idx];
                let head_src = cf.head_source.as_deref().unwrap_or("");
                let mut violations = scan_source_with_ast_rules(&cf.head_path, head_src, policy_rules);
                let mut needs_lazy_route_base = false;
                if eval_route {
                    if cf.base_source.is_some() || cf.base_path.is_none() {
                        violations.extend(evaluate_route_guard_removal_on_file(
                            &cf.head_path,
                            cf.base_source.as_deref(),
                            head_src,
                        ));
                    } else if head_has_unguarded_routes(&cf.head_path, head_src) {
                        needs_lazy_route_base = true;
                    }
                }
                HeadPhaseItem {
                    idx,
                    violations,
                    needs_lazy_route_base,
                }
            })
            .collect()
    });

    let mut lazy_base_cache: BTreeMap<usize, Option<String>> = BTreeMap::new();
    let mut raw_head_violations: Vec<AstRuleViolation> = Vec::new();
    for mut item in phase1_results {
        raw_head_violations.append(&mut item.violations);
        if item.needs_lazy_route_base {
            let cf = &changed_files[item.idx];
            let base_opt = cf.base_path.as_deref().and_then(&mut load_base);
            let head_src = cf.head_source.as_deref().unwrap_or("");
            raw_head_violations.extend(evaluate_route_guard_removal_on_file(
                &cf.head_path,
                base_opt.as_deref(),
                head_src,
            ));
            lazy_base_cache.insert(item.idx, base_opt);
        }
    }

    let lang_family = |lang: SupportLang| -> u8 {
        match lang {
            SupportLang::JavaScript | SupportLang::TypeScript | SupportLang::Tsx => 1,
            SupportLang::Rust => 2,
            SupportLang::Python => 3,
            SupportLang::Go => 4,
            SupportLang::Java | SupportLang::Kotlin => 5,
            SupportLang::C | SupportLang::Cpp => 6,
            _ => 7,
        }
    };
    let mut violated_rule_ids: BTreeSet<&str> = BTreeSet::new();
    let mut violated_lang_families: BTreeSet<u8> = BTreeSet::new();
    for v in &raw_head_violations {
        if v.enclosing_function.is_some() {
            violated_rule_ids.insert(v.rule_id.as_str());
            if let Some(lang) = detect_ast_language_from_path(&v.file_path) {
                violated_lang_families.insert(lang_family(lang));
            }
        }
    }

    if violated_rule_ids.is_empty() && !cfg.collect_moved_symbols_when_clean {
        return Tier1AstDiffReport {
            blocking_violations: raw_head_violations,
            exempted_legacy_violations: Vec::new(),
            matched_renames: Vec::new(),
            moved_symbol_candidates: Vec::new(),
            short_wrapper_blocks: 0,
            route_files_evaluated,
            skipped_unrelated_route_files,
            fanout_limit_reached,
        };
    }

    // Second pass: resolve needed `BASE` sources sequentially (preserving cross-file move coverage
    // across all changed/deleted same-family files), then extract functions & scan violated rules.
    let lang_in_scope = |path: &str| -> bool {
        cfg.collect_moved_symbols_when_clean
            || detect_ast_language_from_path(path)
                .is_some_and(|l| violated_lang_families.contains(&lang_family(l)))
    };

    let mut head_extract_indices: Vec<usize> = Vec::new();
    let mut base_extract_indices: Vec<usize> = Vec::new();
    for &(idx, _) in &active_entries {
        let cf = &changed_files[idx];
        if lang_in_scope(&cf.head_path) {
            head_extract_indices.push(idx);
        }
        let base_path = cf.base_path.as_deref().unwrap_or(&cf.head_path);
        if (cf.base_source.is_some() || cf.base_path.is_some()) && lang_in_scope(base_path) {
            if cf.base_source.is_none()
                && !lazy_base_cache.contains_key(&idx)
                && let Some(bp) = cf.base_path.as_deref()
            {
                lazy_base_cache.insert(idx, load_base(bp));
            }
            base_extract_indices.push(idx);
        }
    }
    for &idx in &deleted_indices {
        let cf = &changed_files[idx];
        if let Some(bp) = cf.base_path.as_deref()
            && lang_in_scope(bp)
        {
            if cf.base_source.is_none() && !lazy_base_cache.contains_key(&idx) {
                lazy_base_cache.insert(idx, load_base(bp));
            }
            base_extract_indices.push(idx);
        }
    }

    let resolve_base_src = |idx: usize| -> Option<&str> {
        changed_files[idx]
            .base_source
            .as_deref()
            .or_else(|| lazy_base_cache.get(&idx).and_then(|o| o.as_deref()))
    };

    let head_fn_batches: Vec<Vec<ExtractedAstFunction>> =
        run_in_bounded_ast_pool(head_extract_indices.len(), || {
            head_extract_indices
                .par_iter()
                .map(|&idx| {
                    let cf = &changed_files[idx];
                    cf.head_source
                        .as_deref()
                        .map(|hs| extract_ast_functions_from_source(&cf.head_path, hs))
                        .unwrap_or_default()
                })
                .collect()
        });
    let mut all_head_fns: Vec<ExtractedAstFunction> = Vec::new();
    for mut batch in head_fn_batches {
        all_head_fns.append(&mut batch);
    }

    let allowed_rules_opt = (!violated_rule_ids.is_empty()).then_some(&violated_rule_ids);
    let base_batches: Vec<(Vec<ExtractedAstFunction>, Vec<AstRuleViolation>)> =
        run_in_bounded_ast_pool(base_extract_indices.len(), || {
            base_extract_indices
                .par_iter()
                .map(|&idx| {
                    let cf = &changed_files[idx];
                    let base_path = cf.base_path.as_deref().unwrap_or(&cf.head_path);
                    let Some(bs) = resolve_base_src(idx) else {
                        return (Vec::new(), Vec::new());
                    };
                    let fns = extract_ast_functions_from_source(base_path, bs);
                    let viols = match allowed_rules_opt {
                        Some(ids) => scan_source_with_ast_rules_filtered(
                            base_path,
                            bs,
                            policy_rules,
                            Some(ids),
                        ),
                        None => Vec::new(),
                    };
                    (fns, viols)
                })
                .collect()
        });

    let mut all_base_fns: Vec<ExtractedAstFunction> = Vec::new();
    let mut base_fn_violation_counts: BTreeMap<(String, String, String, String), usize> =
        BTreeMap::new();
    for (mut fns, viols) in base_batches {
        all_base_fns.append(&mut fns);
        for v in viols {
            if let Some(fn_name) = v.enclosing_function {
                let (scope, method) = split_scoped_function_name(&fn_name);
                *base_fn_violation_counts
                    .entry((
                        v.file_path,
                        scope.to_string(),
                        method.to_string(),
                        v.rule_id,
                    ))
                    .or_insert(0) += 1;
            }
        }
    }

    let (bipartite_pairs, moved_symbol_candidates) =
        match_renamed_functions_bipartite(&all_base_fns, &all_head_fns, cfg);

    // Map `(head_file, enclosing_type_or_impl, method_name)` -> matched `(base_fn_idx, head_fn_idx, jaccard)` (`H16`)
    let mut head_to_base_match: BTreeMap<(String, String, String), (usize, usize, f64)> =
        BTreeMap::new();
    let mut matched_renames = Vec::new();
    for (bi, hi, jaccard) in bipartite_pairs {
        let bf = &all_base_fns[bi];
        let hf = &all_head_fns[hi];
        let (h_scope, h_method) = split_scoped_function_name(&hf.symbol_name);
        head_to_base_match.insert(
            (
                hf.file_path.clone(),
                h_scope.to_string(),
                h_method.to_string(),
            ),
            (bi, hi, jaccard),
        );
        matched_renames.push(MatchedFunctionRename {
            base_file: bf.file_path.clone(),
            base_symbol: bf.symbol_name.clone(),
            head_file: hf.file_path.clone(),
            head_symbol: hf.symbol_name.clone(),
            jaccard,
            base_ast_nodes: bf.ast_nodes,
            head_ast_nodes: hf.ast_nodes,
            head_normalized_tokens: hf.normalized_tokens.len(),
        });
    }

    // Lookup `(head_file, enclosing_type_or_impl, method_name)` -> `&ExtractedAstFunction` (`H16`).
    let head_fn_lookup: BTreeMap<(&str, &str, &str), &ExtractedAstFunction> = all_head_fns
        .iter()
        .map(|f| {
            let (scope, method) = split_scoped_function_name(&f.symbol_name);
            ((f.file_path.as_str(), scope, method), f)
        })
        .collect();

    let mut remaining_exempt_budget = base_fn_violation_counts;
    let mut blocking_violations = Vec::new();
    let mut exempted_legacy_violations = Vec::new();
    let mut short_wrapper_blocks = 0usize;

    for v in raw_head_violations {
        let Some(ref head_sym) = v.enclosing_function else {
            blocking_violations.push(v);
            continue;
        };
        let (head_scope, head_method) = split_scoped_function_name(head_sym);

        if let Some(hf) = head_fn_lookup.get(&(v.file_path.as_str(), head_scope, head_method))
            && !hf.meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens)
        {
            short_wrapper_blocks += 1;
            blocking_violations.push(v);
            continue;
        }

        let Some(&(bi, hi, _jaccard)) = head_to_base_match.get(&(
            v.file_path.clone(),
            head_scope.to_string(),
            head_method.to_string(),
        )) else {
            blocking_violations.push(v);
            continue;
        };

        let bf = &all_base_fns[bi];
        let hf = &all_head_fns[hi];

        // Rule 3 guard (`DF-314-36`): if `HEAD` introduced any new taint/sink class OR increased
        // the multiset count of any `TAINT_SOURCE:*` / `DANGEROUS_SINK:*` class over `BASE`,
        // forfeit legacy exemption!
        if head_escalates_taint_or_sink(bf, hf) {
            blocking_violations.push(v);
            continue;
        }

        let (base_scope, base_method) = split_scoped_function_name(&bf.symbol_name);
        let budget_key = (
            bf.file_path.clone(),
            base_scope.to_string(),
            base_method.to_string(),
            v.rule_id.clone(),
        );
        if let Some(rem) = remaining_exempt_budget.get_mut(&budget_key)
            && *rem > 0
        {
            *rem -= 1;
            exempted_legacy_violations.push(v);
            continue;
        }

        blocking_violations.push(v);
    }

    Tier1AstDiffReport {
        blocking_violations,
        exempted_legacy_violations,
        matched_renames,
        moved_symbol_candidates,
        short_wrapper_blocks,
        route_files_evaluated,
        skipped_unrelated_route_files,
        fanout_limit_reached,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_guard_ast_blocks_comment_and_string_literal_bypasses() {
        let base_src = r#"
router.get("/health", getHealth);
router.post("/orders", requireAuth, createOrder);
"#;
        // 1. Block comment bypass `/* requireAuth */` must NOT count as an auth guard.
        let head_comment_bypass = r#"
router.get("/health", getHealth);
router.post("/orders", /* requireAuth */ createOrder);
"#;
        let v_comment = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_comment_bypass,
        );
        assert_eq!(v_comment.len(), 1, "comment bypass must be caught");
        assert_eq!(v_comment[0].rule_id, "route-auth-guard-removed");

        // 2. URL string literal bypass `'/api/authenticate'` must NOT count as an auth guard.
        let head_url_bypass = r#"
router.get("/health", getHealth);
router.post('/api/authenticate', createOrder);
"#;
        let v_url = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_url_bypass,
        );
        assert_eq!(v_url.len(), 1, "URL string literal bypass must be caught");

        // 3. Inline handler dead-variable / string bypass must NOT count as an auth guard.
        let head_dead_var = r#"
router.post("/orders", (req, res) => { const requireAuth = "verifySession"; res.end(); });
"#;
        let v_dead = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_dead_var,
        );
        assert_eq!(v_dead.len(), 1, "inline dead-var bypass must be caught");

        // 4. Genuine middleware references, member expressions, wrappers, and inline guard calls pass cleanly.
        let head_legit = r#"
router.get("/health", getHealth);
router.post("/orders", auth.verifySession, createOrder);
router.delete("/orders/:id", requireRole("admin"), withAuth(deleteOrder));
router.patch("/orders/:id", async (req, res) => { await requireAuth(req, res); });
"#;
        let v_legit = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_legit,
        );
        assert!(v_legit.is_empty(), "legitimate guards must pass: {v_legit:?}");
    }

    #[test]
    fn route_guard_ast_blocks_object_key_negated_and_terminal_handler_bypasses() {
        let base_src = r#"
router.post("/orders", requireAuth, createOrder);
router.delete("/orders/:id", requireAuth, deleteOrder);
"#;
        // Negative 1: options object `{ requireAuth: false }` must NOT count as an auth guard.
        let head_obj_bypass = r#"
router.post("/orders", { requireAuth: false }, createOrder);
router.delete("/orders/:id", { verifySession: true }, deleteOrder);
"#;
        let v_obj = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_obj_bypass,
        );
        assert_eq!(v_obj.len(), 2, "object literal option keys must not satisfy auth guard: {v_obj:?}");

        // Negative 2: negated / substring identifiers in handler or middleware position must fail.
        let head_negated = r#"
router.post("/orders", skipAuthMiddleware, createOrder);
router.delete("/orders/:id", unauthenticatedDeleteOrder);
"#;
        let v_neg = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_negated,
        );
        assert_eq!(v_neg.len(), 2, "negated and unauthenticated handler names must be caught: {v_neg:?}");

        // Negative 3: bare terminal handler whose name contains a guard token without middleware.
        let head_bare_handler = r#"
router.post("/orders", authenticateAndCreateOrder);
router.delete("/orders/:id", noAuthDeleteOrder);
"#;
        let v_bare = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_bare_handler,
        );
        assert_eq!(v_bare.len(), 2, "bare terminal handler identifiers must not count as middleware: {v_bare:?}");

        // Positive: real middleware, router.use(requireAuth), array middleware, and wrapper calls pass.
        let head_valid = r#"
router.use(requireAuth);
router.post("/orders", [authenticateRequest, rateLimit], createOrder);
router.delete("/orders/:id", asyncHandler(withAuth(deleteOrder)));
"#;
        let v_valid = evaluate_route_guard_removal_on_file(
            "src/api/routes.ts",
            Some(base_src),
            head_valid,
        );
        assert!(v_valid.is_empty(), "genuine middleware & wrappers must pass: {v_valid:?}");
    }

    #[test]
    fn language_aware_comment_stripping_preserves_rust_raw_strings_and_js_private_fields() {
        // 1. Rust raw string `r#"..."#` must NOT be truncated at `#`, preserving SQL sink & trailing calls.
        let rust_src = r####"
pub fn run_query(conn: &Conn, id: &str) {
    let q = r#"SELECT * FROM "users" WHERE id = 1"#;
    conn.execute_raw(q, id);
}
"####;
        let (rs_tokens, rs_classes) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/db.rs", rust_src);
        assert!(
            rs_classes.contains("DANGEROUS_SINK:sql.*"),
            "Rust raw SQL string must be preserved: {rs_classes:?} / {rs_tokens:?}"
        );
        assert!(
            rs_classes.contains("DANGEROUS_SINK:query_raw"),
            "code after Rust r#\"...\"# on same/next lines must remain tokenized: {rs_classes:?}"
        );

        // 2. JS/TS private field `this.#db` must NOT treat `#db...` as a line comment!
        let ts_src = r#"
class Store {
    #db: any;
    run(req: any) { return this.#db.queryRaw(req.body.sql); }
}
"#;
        let (ts_tokens, ts_classes) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/store.ts", ts_src);
        assert!(
            ts_classes.contains("DANGEROUS_SINK:query_raw"),
            "JS/TS `this.#db.queryRaw` must not be truncated at `#`: {ts_classes:?} / {ts_tokens:?}"
        );
        assert!(
            ts_classes.contains("TAINT_SOURCE:req.*"),
            "JS/TS `req.body.sql` after `#db` on same line must be preserved: {ts_classes:?}"
        );

        // 3. Python unquoted `#...\n` IS stripped as a comment, while quoted `"#..."` stays a string.
        let py_src = r##"
def safe_fn(cur):
    # rawSqlQuery(req.body) should be stripped as a Python comment
    label = "#not_a_comment"
    return cur.fetch(label)
"##;
        let (_py_tokens, py_classes) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/safe.py", py_src);
        assert!(
            py_classes.is_empty(),
            "Python # comment must not contribute taint/sink classes: {py_classes:?}"
        );
        assert!(is_hash_comment_language_path("scripts/run.sh"));
        assert!(is_hash_comment_language_path("app/config.yaml"));
        assert!(is_hash_comment_language_path("Cargo.toml"));
        assert!(is_hash_comment_language_path("lib/worker.rb"));
        assert!(!is_hash_comment_language_path("src/lib.rs"));
        assert!(!is_hash_comment_language_path("src/app.ts"));
        assert!(!is_hash_comment_language_path("src/main.go"));
        assert!(!is_hash_comment_language_path("src/main.cpp"));
        assert!(!is_hash_comment_language_path("src/Main.java"));
    }

    #[test]
    fn scoped_method_keys_prevent_same_name_collision_across_classes_and_impl_blocks() {
        use crate::ast_synthesis::load_ast_rules_from_yaml_str;

        let ts_rules = load_ast_rules_from_yaml_str(
            r#"id: ban-raw-sql
language: TypeScript
severity: error
message: Raw SQL banned
rule:
  pattern: rawSqlQuery($$$ARGS)
"#,
            "ts.yml",
        )
        .expect("compile ts rule");

        let base_ts = r#"
class LegacyRepo {
    async execute(client: any, tenantKey: string, limitNum: number) {
        const normalizedKey = tenantKey.trim().toLowerCase();
        const boundedLimit = limitNum > 100 ? 100 : limitNum;
        if (normalizedKey.length === 0) {
            return [];
        }
        const tag = "legacy_audit";
        return await rawSqlQuery(client, normalizedKey, boundedLimit, tag);
    }
}
class CleanRepo {
    async execute(client: any, id: string) {
        return await client.findById(id);
    }
}
"#;
        let head_ts = r#"
class LegacyRepo {
    async execute(client: any, tenantKey: string, limitNum: number) {
        const normalizedKey = tenantKey.trim().toLowerCase();
        const boundedLimit = limitNum > 100 ? 100 : limitNum;
        if (normalizedKey.length === 0) {
            return [];
        }
        const tag = "legacy_audit_v2";
        return await rawSqlQuery(client, normalizedKey, boundedLimit, tag);
    }
}
class CleanRepo {
    async execute(client: any, id: string) {
        return await rawSqlQuery(client, id);
    }
}
"#;
        let report = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/repos.ts".to_string(),
                base_path: Some("src/repos.ts".to_string()),
                base_source: Some(base_ts.to_string()),
                head_source: Some(head_ts.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(
            report.exempted_legacy_violations.len(),
            1,
            "LegacyRepo::execute legacy debt exempted cleanly: {report:?}"
        );
        assert_eq!(
            report.exempted_legacy_violations[0]
                .enclosing_function
                .as_deref(),
            Some("LegacyRepo::execute")
        );
        assert_eq!(
            report.blocking_violations.len(),
            1,
            "CleanRepo::execute new violation must NOT collide with LegacyRepo::execute: {report:?}"
        );
        assert_eq!(
            report.blocking_violations[0].enclosing_function.as_deref(),
            Some("CleanRepo::execute")
        );

        // Rust `impl` blocks with identical method names must also remain distinct.
        let rust_src = r#"
impl AlphaStore {
    pub fn load(&self) { todo!() }
}
impl BetaStore {
    pub fn load(&self) { todo!() }
}
"#;
        let fns = extract_ast_functions_from_source("src/stores.rs", rust_src);
        let names: Vec<&str> = fns.iter().map(|f| f.symbol_name.as_str()).collect();
        assert_eq!(names, vec!["AlphaStore::load", "BetaStore::load"]);
    }

    #[test]
    fn brand_new_unauthenticated_route_file_emits_violation_while_guarded_and_probe_pass() {
        let unguarded_new = r#"
import { router } from "./http";
router.post("/admin/wipe", wipeDatabase);
"#;
        let violations =
            evaluate_route_guard_removal_on_file("src/api/admin_routes.ts", None, unguarded_new);
        assert_eq!(
            violations.len(),
            1,
            "brand-new unauthenticated route file must emit violation: {violations:?}"
        );
        assert_eq!(violations[0].rule_id, "route-auth-guard-removed");

        let guarded_new = r#"
import { router, requireAuth } from "./http";
router.get("/health", healthCheck);
router.post("/admin/wipe", requireAuth, wipeDatabase);
"#;
        let clean =
            evaluate_route_guard_removal_on_file("src/api/admin_routes.ts", None, guarded_new);
        assert!(
            clean.is_empty(),
            "brand-new guarded route file + /health probe must pass: {clean:?}"
        );
    }

    #[test]
    fn df314_36_rust_lifetimes_and_char_literals_preserve_intermediate_sinks_and_taints() {
        let rust_src = r#"
pub fn query_with_lifetimes<'a, 'b>(conn: &'a Conn, req: &'b Req) -> &'a str
where
    'a: 'b,
{
    let nl = '\n';
    let hex = '\x7f';
    let uni = '\u{1F600}';
    let ch = 'x';
    let esc_sq = '\'';
    let esc_bs = '\\';
    let byte_ch = b'z';
    'outer: loop {
        sql::raw(req.query.tenant_id);
        conn.execute_raw("SELECT * FROM users WHERE id = 1", nl, hex, uni, ch, esc_sq, esc_bs, byte_ch);
        break 'outer;
    }
    ""
}
"#;
        let (rs_tokens, rs_classes) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/db.rs", rust_src);
        let (gen_tokens, gen_classes) = normalize_ast_tokens_preserving_taint_sinks(rust_src);
        for (label, tokens, classes) in [
            ("rust-path", rs_tokens, rs_classes),
            ("generic-pathless", gen_tokens, gen_classes),
        ] {
            assert!(
                classes.contains("TAINT_SOURCE:req.*"),
                "[{label}] req.* between 'a and 'b must survive: {classes:?} / {tokens:?}"
            );
            assert!(
                classes.contains("DANGEROUS_SINK:sql.*"),
                "[{label}] sql.* between lifetimes must survive: {classes:?}"
            );
            assert!(
                classes.contains("DANGEROUS_SINK:sql.api"),
                "[{label}] sql::raw must emit sql.api subclass: {classes:?}"
            );
            assert!(
                classes.contains("DANGEROUS_SINK:query_raw"),
                "[{label}] conn.execute_raw after char literals must survive: {classes:?}"
            );
            assert!(
                tokens.iter().any(|t| t == "'lifetime"),
                "[{label}] lifetimes must emit canonical 'lifetime token: {tokens:?}"
            );
        }

        // Generic mode must STILL parse JS/Python `'select * from users'` after `+` as SQL string.
        let js_concat = r#"const q = prefix + 'select * from users where id = 1';"#;
        let (_js_toks, js_cls) = normalize_ast_tokens_preserving_taint_sinks(js_concat);
        assert!(
            js_cls.contains("DANGEROUS_SINK:sql.*"),
            "Generic mode must not misclassify JS `+ 'select ...'` as a Rust lifetime: {js_cls:?}"
        );
    }

    #[test]
    fn df314_36_python_triple_quoted_and_fstring_sql_detected() {
        let py_double = r####"
def fetch_users(cur, uid):
    # SELECT * FROM commented_out_table
    query = """
    SELECT
        id, email
    FROM
        users
    WHERE active = 1
    """
    return cur.execute(query)
"####;
        let (_toks_dq, cls_dq) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("app/repo.py", py_double);
        assert!(
            cls_dq.contains("DANGEROUS_SINK:sql.*"),
            "Python multiline \"\"\" SQL must emit DANGEROUS_SINK:sql.*: {cls_dq:?}"
        );
        assert!(
            !cls_dq.contains("DANGEROUS_SINK:sql.template_interp"),
            "Static triple-quoted SQL must not emit sql.template_interp: {cls_dq:?}"
        );

        let py_single = r#"
def delete_rows(cur):
    sql = '''
    DELETE FROM audit_logs
    WHERE archived = 1
    '''
    return cur.execute(sql)
"#;
        let (_toks_sq, cls_sq) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("app/repo.py", py_single);
        assert!(
            cls_sq.contains("DANGEROUS_SINK:sql.*"),
            "Python multiline ''' SQL must emit DANGEROUS_SINK:sql.*: {cls_sq:?}"
        );

        let py_fstring = r####"
def unsafe_lookup(cur, uid):
    query = f"""
    SELECT * FROM users
    WHERE id = {uid}
    """
    return cur.execute(query)
"####;
        let (_toks_f, cls_f) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("app/repo.py", py_fstring);
        assert!(
            cls_f.contains("DANGEROUS_SINK:sql.*")
                && cls_f.contains("DANGEROUS_SINK:sql.template_interp"),
            "Python f\"\"\" SQL must emit both sql.* and sql.template_interp: {cls_f:?}"
        );
    }

    #[test]
    fn df314_36_express_router_use_auth_inheritance_scoping_and_removal_blocks() {
        // 1. Standard router.use(requireAuth) + pathless non-auth middleware + downstream routes -> 0 FP.
        let guarded_router_use = r#"
import { router, requireAuth } from "./http";
router.use(express.json());
router.use(requireAuth);
router.post("/orders", createOrder);
router.use("/admin", adminSubRouter);
if (featureEnabled) {
    router.delete("/orders/:id", deleteOrder);
}
"#;
        let v_new_clean = evaluate_route_guard_removal_on_file(
            "src/api/orders_routes.ts",
            None,
            guarded_router_use,
        );
        assert!(
            v_new_clean.is_empty(),
            "router.use(requireAuth) must guard downstream & descendant routes with 0 FPs: {v_new_clean:?}"
        );

        // 2. Genuine removal of router.use(requireAuth) in HEAD MUST still block (`head_guarded < base_guarded`).
        let removed_router_use = r#"
import { router } from "./http";
router.use(express.json());
router.post("/orders", createOrder);
router.use("/admin", adminSubRouter);
"#;
        let v_removed = evaluate_route_guard_removal_on_file(
            "src/api/orders_routes.ts",
            Some(guarded_router_use),
            removed_router_use,
        );
        assert_eq!(
            v_removed.len(),
            2,
            "removing router.use(requireAuth) must flag both downstream route & path-mounted subRouter: {v_removed:?}"
        );
        assert!(v_removed.iter().all(|v| v.rule_id == "route-auth-guard-removed"));

        // 3. Conditional / sibling branch non-inheritance (if / braceless if-else / try / &&).
        let conditional_bypass = r#"
if (process.env.ENABLE_AUTH) {
    router.use(requireAuth);
}
router.post("/after-if", h1);

if (flag) router.use(requireAuth);
else router.post("/in-else", h2);

try {
    router.use(requireAuth);
} catch (e) {
    router.post("/in-catch", h3);
}

enableAuth && router.use(requireAuth);
router.post("/after-and", h4);
"#;
        let v_cond = evaluate_route_guard_removal_on_file(
            "src/api/cond_routes.ts",
            None,
            conditional_bypass,
        );
        assert_eq!(
            v_cond.len(),
            4,
            "routes must NEVER inherit router.use(requireAuth) from conditional/sibling branches: {v_cond:?}"
        );

        // 4. Mount prefix isolation, ordering, receiver isolation, and non-literal path filters.
        let scoped_cases = r#"
apiRouter.post("/before-guard", hBefore);
apiRouter.use("/admin", requireAuth);
apiRouter.get("/admin", hAdminRoot);
apiRouter.post("/admin/users", hAdminUsers);
apiRouter.post("/admin-public/leak", hPrefixBleed);
apiRouter.post("/orders", hOtherPath);
otherRouter.post("/admin/hijack", hOtherReceiver);
regexRouter.use(/^\/admin/, requireAuth);
regexRouter.post("/unmatched", hRegexMiss);
regexRouter.use(/^\/internal/, unguardedSubRouter);
"#;
        let v_scoped =
            evaluate_route_guard_removal_on_file("src/api/scoped_routes.ts", None, scoped_cases);
        assert_eq!(
            v_scoped.len(),
            6,
            "before-guard, /admin-public bleed, /orders, otherRouter, regex filter miss, and unguarded regex subRouter must block: {v_scoped:?}"
        );
        assert!(
            v_scoped.iter().all(|v| {
                !v.matched_snippet.contains("hAdminRoot")
                    && !v.matched_snippet.contains("hAdminUsers")
            }),
            "/admin and /admin/users must inherit apiRouter.use('/admin', requireAuth): {v_scoped:?}"
        );

        // 5. Pathless non-auth middleware-only file produces 0 FPs, and refactoring per-route auth to router.use passes.
        let middleware_only = r#"
app.use(express.json());
app.use(helmet());
"#;
        assert!(
            evaluate_route_guard_removal_on_file("src/api/middleware.ts", None, middleware_only)
                .is_empty(),
            "pathless non-auth middleware-only file must produce 0 FPs"
        );
        let base_per_route = r#"router.post("/orders", requireAuth, createOrder);"#;
        let head_router_level = "router.use(requireAuth);\nrouter.post(\"/orders\", createOrder);\n";
        assert!(
            evaluate_route_guard_removal_on_file(
                "src/api/orders_routes.ts",
                Some(base_per_route),
                head_router_level,
            )
            .is_empty(),
            "refactoring per-route auth to router.use(requireAuth) must pass cleanly"
        );

        // 6. Chained registrations (`router.use(requireAuth).get(...)` & `app.get(...).post(...)`).
        let chained_guarded = r#"
router.use(requireAuth).get("/billing", getBilling).post("/billing", createBilling);
"#;
        assert!(
            evaluate_route_guard_removal_on_file(
                "src/api/chained_routes.ts",
                None,
                chained_guarded,
            )
            .is_empty(),
            "chained router.use(requireAuth).get().post() must inherit auth cleanly"
        );
        let chained_unguarded = r#"
app.get("/a", requireAuth, h1).post("/b", h2);
"#;
        let v_chained =
            evaluate_route_guard_removal_on_file("src/api/chained_routes.ts", None, chained_unguarded);
        assert_eq!(
            v_chained.len(),
            1,
            "chained unguarded .post('/b', h2) after inline-guarded .get('/a') must block: {v_chained:?}"
        );
        assert!(v_chained[0].matched_snippet.contains("/b"));

        // 7. Callback-nested route mounts (`router.use("/v1", sub => { sub.get("/admin", h); })`).
        let callback_unguarded = r#"
router.use("/v1", sub => {
    sub.get("/admin", adminHandler);
});
"#;
        let v_cb_ung = evaluate_route_guard_removal_on_file(
            "src/api/nested_routes.ts",
            None,
            callback_unguarded,
        );
        assert_eq!(
            v_cb_ung.len(),
            1,
            "unguarded callback-nested sub.get('/admin') must block: {v_cb_ung:?}"
        );
        assert!(v_cb_ung[0].matched_snippet.contains("/admin"));

        let callback_guarded = r#"
router.use(requireAuth);
router.use("/v1", sub => {
    sub.get("/admin", adminHandler);
});
router.use("/v2", sub => {
    sub.use(verifySession);
    sub.post("/audit", auditHandler);
});
"#;
        assert!(
            evaluate_route_guard_removal_on_file(
                "src/api/nested_routes.ts",
                None,
                callback_guarded,
            )
            .is_empty(),
            "guarded callback-nested routes must produce 0 FPs"
        );

        // 8. Auth-guard inheritance bypasses MUST all be blocked:
        //    (a) non-`use` route handler nesting `app.get("/backdoor", h)`
        //    (b) single-param callback nesting an unrelated receiver `otherApp.get("/backdoor", h)`
        //    (c) multi-param middleware nesting `router.get("/backdoor", h)` outside `/v1` prefix
        let callback_inheritance_bypasses = r#"
router.get("/admin", requireAuth, (req, res) => {
    app.get("/backdoor-from-get", hBypass1);
});
router.use("/v1", requireAuth, sub => {
    sub.get("/allowed", hAllowed);
    otherApp.get("/backdoor-other-receiver", hBypass2);
});
router.use("/v1", requireAuth, (req, res, next) => {
    router.get("/backdoor-multi-param", hBypass3);
});
"#;
        let v_bypass = evaluate_route_guard_removal_on_file(
            "src/api/bypass_routes.ts",
            None,
            callback_inheritance_bypasses,
        );
        assert_eq!(
            v_bypass.len(),
            3,
            "all 3 callback auth-inheritance bypasses must block while sub.get('/allowed') passes: {v_bypass:?}"
        );
        assert!(
            v_bypass
                .iter()
                .all(|v| !v.matched_snippet.contains("hAllowed")),
            "bound callback receiver sub.get('/allowed') must still inherit auth: {v_bypass:?}"
        );

        // 9. Query-string mount prefix (`?`) and raw string literals (`r"/health"` / `r#"/health"#`).
        let query_prefix_guarded = r#"
router.use("/admin", requireAuth);
router.get("/admin?tab=audit", getAdminAudit);
"#;
        assert!(
            evaluate_route_guard_removal_on_file(
                "src/api/query_routes.ts",
                None,
                query_prefix_guarded,
            )
            .is_empty(),
            "mount prefix /admin must cover /admin?tab=audit"
        );
        let py_raw_probe = "router.get(r\"/health\", health_check)\n";
        assert!(
            evaluate_route_guard_removal_on_file("app/routes.py", None, py_raw_probe).is_empty(),
            "Python raw string probe literal r\"/health\" must remain exempt"
        );
    }

    #[test]
    fn df314_36_rule3_multiset_sink_escalation_and_sql_subclasses_forfeit_exemption() {
        use crate::ast_synthesis::load_ast_rules_from_yaml_str;

        let ts_rules = load_ast_rules_from_yaml_str(
            r#"id: ban-raw-sql
language: TypeScript
severity: error
message: Raw SQL banned
rule:
  pattern: rawSqlQuery($$$ARGS)
"#,
            "ts.yml",
        )
        .expect("compile ts rule");

        let base_ts = r#"
export async function fetchLegacyOrders(client: any, tenantKey: string, limitNum: number) {
    const cleanKey = tenantKey.trim().toLowerCase();
    const bounded = limitNum > 100 ? 100 : limitNum;
    if (cleanKey.length === 0) {
        return [];
    }
    const query = "SELECT id, total FROM orders WHERE active = 1";
    const auditTag = "orders_legacy";
    return await rawSqlQuery(client, query, cleanKey, bounded, auditTag);
}
"#;

        // 1. Legitimate rename with equal taint/sink multiset counts stays exempted.
        let head_legit_rename = r#"
export async function loadOrdersV2(dbClient: any, accountKey: string, maxRows: number) {
    const normKey = accountKey.trim().toLowerCase();
    const capped = maxRows > 100 ? 100 : maxRows;
    if (normKey.length === 0) {
        return [];
    }
    const query = "SELECT id, total FROM orders WHERE active = 1";
    const auditTag = "orders_v2";
    return await rawSqlQuery(dbClient, query, normKey, capped, auditTag);
}
"#;
        let r_legit = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_ts.to_string()),
                head_source: Some(head_legit_rename.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert!(
            r_legit.blocking_violations.is_empty() && r_legit.exempted_legacy_violations.len() == 1,
            "legitimate rename with equal sink counts must stay exempted: {r_legit:?}"
        );

        // 2. Upgrading static SQL literal to template-interpolated SQL emits `sql.template_interp` -> BLOCKED.
        let head_template_interp = r#"
export async function loadOrdersV2(dbClient: any, accountKey: string, maxRows: number) {
    const normKey = accountKey.trim().toLowerCase();
    const capped = maxRows > 100 ? 100 : maxRows;
    if (normKey.length === 0) {
        return [];
    }
    const query = `SELECT id, total FROM orders WHERE tenant = '${normKey}'`;
    const auditTag = "orders_v2";
    return await rawSqlQuery(dbClient, query, normKey, capped, auditTag);
}
"#;
        let r_interp = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_ts.to_string()),
                head_source: Some(head_template_interp.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(r_interp.matched_renames.len(), 1);
        assert_eq!(
            r_interp.blocking_violations.len(),
            1,
            "template-interpolated SQL must forfeit legacy exemption: {r_interp:?}"
        );
        assert!(r_interp.exempted_legacy_violations.is_empty());

        // 3. Introducing `sql.raw(...)` when static `sql.*` already existed emits `sql.api` -> BLOCKED.
        let head_sql_api = r#"
export async function loadOrdersV2(dbClient: any, accountKey: string, maxRows: number) {
    const normKey = accountKey.trim().toLowerCase();
    const capped = maxRows > 100 ? 100 : maxRows;
    if (normKey.length === 0) {
        return [];
    }
    const query = sql.raw(normKey);
    const auditTag = "orders_v2";
    return await rawSqlQuery(dbClient, query, normKey, capped, auditTag);
}
"#;
        let r_api = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_ts.to_string()),
                head_source: Some(head_sql_api.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(r_api.matched_renames.len(), 1);
        assert_eq!(
            r_api.blocking_violations.len(),
            1,
            "introducing sql.raw (`DANGEROUS_SINK:sql.api`) must forfeit legacy exemption: {r_api:?}"
        );
        assert!(r_api.exempted_legacy_violations.is_empty());

        // 4. Increasing multiset count of an existing sink class (`DANGEROUS_SINK:sql.*`: 1 -> 2) -> BLOCKED.
        let head_second_sink = r#"
export async function loadOrdersV2(dbClient: any, accountKey: string, maxRows: number) {
    const normKey = accountKey.trim().toLowerCase();
    const capped = maxRows > 100 ? 100 : maxRows;
    if (normKey.length === 0) {
        return [];
    }
    const query = "SELECT id, total FROM orders WHERE active = 1";
    const extra = "DELETE FROM orders WHERE archived = 1";
    return await rawSqlQuery(dbClient, query, normKey, capped, extra);
}
"#;
        let r_multiset = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_ts.to_string()),
                head_source: Some(head_second_sink.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(r_multiset.matched_renames.len(), 1);
        assert_eq!(
            r_multiset.blocking_violations.len(),
            1,
            "escalating DANGEROUS_SINK:sql.* count from 1 to 2 must forfeit legacy exemption: {r_multiset:?}"
        );
        assert!(r_multiset.exempted_legacy_violations.is_empty());

        // 5. Increasing multiset count of an existing taint class (`TAINT_SOURCE:req.*`: 1 -> 2) -> BLOCKED.
        let base_one_taint = r#"
export async function fetchTenantLegacy(req: any, client: any, limitNum: number) {
    const cleanKey = req.query.tenant.trim().toLowerCase();
    const bounded = limitNum > 100 ? 100 : limitNum;
    if (cleanKey.length === 0) {
        return [];
    }
    const auditTag = "orders_legacy";
    return await rawSqlQuery(client, cleanKey, bounded, auditTag);
}
"#;
        let head_two_taints = r#"
export async function fetchTenantV2(req: any, client: any, limitNum: number) {
    const cleanKey = req.query.tenant.trim().toLowerCase();
    const bounded = limitNum > 100 ? 100 : limitNum;
    if (cleanKey.length === 0) {
        return [];
    }
    const auditTag = req.body.tag;
    return await rawSqlQuery(client, cleanKey, bounded, auditTag);
}
"#;
        let r_taint_multiset = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_one_taint.to_string()),
                head_source: Some(head_two_taints.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(r_taint_multiset.matched_renames.len(), 1);
        assert_eq!(
            r_taint_multiset.blocking_violations.len(),
            1,
            "escalating TAINT_SOURCE:req.* count from 1 to 2 must forfeit legacy exemption: {r_taint_multiset:?}"
        );
        assert!(r_taint_multiset.exempted_legacy_violations.is_empty());

        // 6. Escalating template interpolation from local `${id}` to tainted `${req.params.id}` -> BLOCKED.
        let base_tpl_local = r#"
export async function fetchOrderTpl(req: any, client: any, tenantKey: string, limitNum: number) {
    const cleanKey = tenantKey.trim().toLowerCase();
    const bounded = limitNum > 100 ? 100 : limitNum;
    if (cleanKey.length === 0) {
        return [];
    }
    const query = `SELECT id, total FROM orders WHERE tenant = '${cleanKey}'`;
    const auditTag = "orders_legacy";
    return await rawSqlQuery(client, query, bounded, auditTag);
}
"#;
        let head_tpl_tainted = r#"
export async function fetchOrderTplV2(req: any, client: any, tenantKey: string, limitNum: number) {
    const cleanKey = tenantKey.trim().toLowerCase();
    const bounded = limitNum > 100 ? 100 : limitNum;
    if (cleanKey.length === 0) {
        return [];
    }
    const query = `SELECT id, total FROM orders WHERE tenant = '${req.params.id}'`;
    const auditTag = "orders_v2";
    return await rawSqlQuery(client, query, bounded, auditTag);
}
"#;
        let r_tpl_taint = reconcile_tier1_ast_diff(
            &[Tier1ChangedFile {
                head_path: "src/orders.ts".to_string(),
                base_path: Some("src/orders.ts".to_string()),
                base_source: Some(base_tpl_local.to_string()),
                head_source: Some(head_tpl_tainted.to_string()),
            }],
            &ts_rules,
            &Tier1AstDiffConfig::default(),
        );
        assert_eq!(r_tpl_taint.matched_renames.len(), 1);
        assert_eq!(
            r_tpl_taint.blocking_violations.len(),
            1,
            "escalating template interpolation from local id to req.params.id must forfeit legacy exemption: {r_tpl_taint:?}"
        );
        assert!(r_tpl_taint.exempted_legacy_violations.is_empty());
    }

    #[test]
    fn df314_36_cst_tokenizer_polyglot_languages_and_partial_snippets() {
        // 1. Go: raw backtick SQL is NOT JS template interpolation, `db.Exec` & `req.URL.Query` preserved, `//` stripped.
        let go_src = r#"
package repo
func run(db *sql.DB, req *http.Request) {
    // SELECT * FROM commented_table
    q := `SELECT * FROM users WHERE id = ${not_js_interp}`
    db.Exec(q, req.URL.Query())
}
"#;
        let (_go_toks, go_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("pkg/repo.go", go_src);
        assert!(go_cls.contains("DANGEROUS_SINK:sql.*"), "go raw SQL: {go_cls:?}");
        assert!(
            !go_cls.contains("DANGEROUS_SINK:sql.template_interp"),
            "Go raw backticks must not emit sql.template_interp: {go_cls:?}"
        );
        assert!(go_cls.contains("DANGEROUS_SINK:exec.*"), "go db.Exec: {go_cls:?}");
        assert!(go_cls.contains("TAINT_SOURCE:req.*"), "go req.URL.Query: {go_cls:?}");

        // 2. TSX & JS: static template string vs interpolated template string, plus comment inside member chain.
        let tsx_src = r#"
export function Panel({ req }: any) {
    const id = req /* inline comment */ .query.id;
    const q = `SELECT * FROM users WHERE id = '${id}'`;
    return <div>{rawSqlQuery(q)}</div>;
}
"#;
        let (_tsx_toks, tsx_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/Panel.tsx", tsx_src);
        assert!(tsx_cls.contains("TAINT_SOURCE:req.*"), "tsx comment-split req.*: {tsx_cls:?}");
        assert!(tsx_cls.contains("DANGEROUS_SINK:sql.*"), "tsx sql.*: {tsx_cls:?}");
        assert!(
            tsx_cls.contains("DANGEROUS_SINK:sql.template_interp"),
            "tsx template_substitution: {tsx_cls:?}"
        );
        assert!(tsx_cls.contains("DANGEROUS_SINK:query_raw"), "tsx query_raw: {tsx_cls:?}");

        let js_static_tpl = r#"const q = `SELECT * FROM users WHERE active = 1`;"#;
        let (_js_toks, js_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/q.js", js_static_tpl);
        assert!(js_cls.contains("DANGEROUS_SINK:sql.*"));
        assert!(
            !js_cls.contains("DANGEROUS_SINK:sql.template_interp"),
            "static JS backtick without ${{}} must not emit sql.template_interp: {js_cls:?}"
        );

        // 3. Python f-string with escaped braces `{{literal}}` must NOT emit `sql.template_interp`.
        let py_escaped_f = r#"
def safe_fmt(cur):
    q = f"SELECT * FROM users WHERE tag = '{{literal}}'"
    return cur.execute(q)
"#;
        let (_py_toks, py_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("app/q.py", py_escaped_f);
        assert!(py_cls.contains("DANGEROUS_SINK:sql.*"));
        assert!(
            !py_cls.contains("DANGEROUS_SINK:sql.template_interp"),
            "escaped Python f-string braces must not emit sql.template_interp: {py_cls:?}"
        );

        // 4. Partial Rust bare-statement snippet (outside `fn`) preserves raw SQL, `sql::raw`, and `req.*`.
        let rust_partial = r####"
let q = r#"SELECT * FROM users"#;
sql::raw(req.query.id);
"####;
        let (_rs_toks, rs_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/snippet.rs", rust_partial);
        assert!(rs_cls.contains("DANGEROUS_SINK:sql.*"), "partial rust SQL: {rs_cls:?}");
        assert!(rs_cls.contains("DANGEROUS_SINK:sql.api"), "partial rust sql.api: {rs_cls:?}");
        assert!(rs_cls.contains("TAINT_SOURCE:req.*"), "partial rust req.*: {rs_cls:?}");

        // 5. Nested taint sources & dangerous sinks inside JS/TS template substitutions & Python f-string interpolations.
        let js_interp_eval = r#"const msg = `hi ${eval(req.body.x)}`;"#;
        let (_js_eval_toks, js_eval_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("src/msg.ts", js_interp_eval);
        assert!(
            js_eval_cls.contains("DANGEROUS_SINK:eval")
                && js_eval_cls.contains("TAINT_SOURCE:req.*"),
            "JS/TS template_substitution must preserve nested eval & req.*: {js_eval_cls:?}"
        );
        let py_interp_exec = "def run(req):\n    return f\"cmd={os.system(req.body)}\"\n";
        let (_py_exec_toks, py_exec_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("app/run.py", py_interp_exec);
        assert!(
            py_exec_cls.contains("DANGEROUS_SINK:exec.*")
                && py_exec_cls.contains("TAINT_SOURCE:req.*"),
            "Python f-string interpolation must preserve nested os.system & req.*: {py_exec_cls:?}"
        );

        // 6. Unsupported extension fallback (`.rb` strips `#`, `.sql` strips `--`).
        let rb_src = "# rawSqlQuery(req.body)\nx = \"ok\"\n";
        let (_rb_toks, rb_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("lib/job.rb", rb_src);
        assert!(rb_cls.is_empty(), "Ruby # comment must be stripped: {rb_cls:?}");
        let sql_src = "-- eval(req.body)\nSELECT 1;\n";
        let (_sql_toks, sql_cls) =
            normalize_ast_tokens_preserving_taint_sinks_for_path("db/init.sql", sql_src);
        assert!(sql_cls.is_empty(), "SQL -- comment must be stripped: {sql_cls:?}");
    }

    #[test]
    fn lazy_base_skips_base_reads_when_clean_and_preserves_cross_file_move_exemption() {
        use crate::ast_synthesis::load_ast_rules_from_yaml_str;
        let rules = load_ast_rules_from_yaml_str(
            "id: no-eval\nlanguage: TypeScript\nseverity: error\nmessage: no eval\nrule:\n  pattern: eval($X)\n",
            "test-rule.yml",
        )
        .expect("compile rule");
        let cfg = Tier1AstDiffConfig {
            collect_moved_symbols_when_clean: false,
            max_fanout_files: 1,
            ..Tier1AstDiffConfig::default()
        };

        // 1. Clean HEAD (including guarded-only route files + fanout overflow) -> 0 base loads!
        let mut clean_loads = 0usize;
        let clean_files = vec![
            Tier1ChangedFile {
                head_path: "src/a_routes.ts".to_string(),
                base_path: Some("src/a_routes.ts".to_string()),
                base_source: None,
                head_source: Some("router.get('/ok', requireAuth, handler);".to_string()),
            },
            Tier1ChangedFile {
                head_path: "src/b_routes.ts".to_string(),
                base_path: Some("src/b_routes.ts".to_string()),
                base_source: None,
                head_source: Some("router.get('/ok2', requireAuth, handler2);".to_string()),
            },
            Tier1ChangedFile {
                head_path: "src/util.ts".to_string(),
                base_path: Some("src/util.ts".to_string()),
                base_source: None,
                head_source: Some("export function add(a: number, b: number) { return a + b; }".to_string()),
            },
        ];
        let clean_rep = reconcile_tier1_ast_diff_lazy_base(&clean_files, &rules, &cfg, |_| {
            clean_loads += 1;
            Some("".to_string())
        });
        assert_eq!(clean_loads, 0, "clean HEAD with guarded routes must perform 0 base loads");
        assert!(clean_rep.blocking_violations.is_empty());
        assert_eq!(clean_rep.route_files_evaluated, vec!["src/a_routes.ts"]);
        assert!(clean_rep.fanout_limit_reached, "fanout_limit_reached must stay populated");

        // 2. Cross-file move from a deleted TS file into a new TS file preserves legacy exemption
        //    under `collect_moved_symbols_when_clean = false` via lazy Phase-2 loading!
        let legacy_fn = r#"
export function runLegacyBatchJob(items: string[], tag: string, flag: boolean) {
    const out: string[] = [];
    for (let i = 0; i < items.length; i++) {
        const cur = items[i].trim();
        if (cur.length > 0 && flag) {
            out.push(tag + ":" + cur);
        }
    }
    const summary = out.join(",");
    return eval(summary);
}
"#;
        let moved_files = vec![
            Tier1ChangedFile {
                head_path: "src/old_batch.ts".to_string(),
                base_path: Some("src/old_batch.ts".to_string()),
                base_source: None,
                head_source: None,
            },
            Tier1ChangedFile {
                head_path: "src/new_batch.ts".to_string(),
                base_path: None,
                base_source: None,
                head_source: Some(legacy_fn.to_string()),
            },
        ];
        let mut loaded_paths = Vec::new();
        let moved_rep = reconcile_tier1_ast_diff_lazy_base(&moved_files, &rules, &cfg, |bp| {
            loaded_paths.push(bp.to_string());
            (bp == "src/old_batch.ts").then(|| legacy_fn.to_string())
        });
        assert_eq!(loaded_paths, vec!["src/old_batch.ts"]);
        assert!(
            moved_rep.blocking_violations.is_empty(),
            "moved legacy function must be exempted: {:?}",
            moved_rep.blocking_violations
        );
        assert_eq!(moved_rep.exempted_legacy_violations.len(), 1);
    }

    fn make_test_ast_fn(
        file: &str,
        symbol: &str,
        start_line: usize,
        end_line: usize,
        bucket: usize,
        extra_tokens: &[&str],
    ) -> ExtractedAstFunction {
        let mut normalized_tokens: Vec<String> = (0..32)
            .map(|k| format!("tok_{bucket}_{k}"))
            .collect();
        for tok in extra_tokens {
            normalized_tokens.push((*tok).to_string());
        }
        ExtractedAstFunction {
            file_path: file.to_string(),
            symbol_name: symbol.to_string(),
            start_line,
            end_line,
            ast_nodes: 24,
            normalized_tokens,
            taint_and_sink_classes: BTreeSet::new(),
        }
    }

    #[test]
    fn prematch_eliminates_asymmetric_eviction_over_1024_and_preserves_late_rename() {
        let cfg = Tier1AstDiffConfig::default();
        let mut base_fns = Vec::new();
        let mut head_fns = Vec::new();

        // Populate MAX_BIPARTITE_DIM - 2 (1022) unchanged functions in `cortex-a` and 42 in
        // `cortex-d`. Without same-file twin pre-matching, alphabetical truncation at 1024 keeps
        // `cortex-core` on BASE (slots 1022..1023) while keeping `cortex-cli` on HEAD and evicting
        // `cortex-core` from HEAD, triggering 2 false cross-crate moved-symbol pairs.
        for i in 0..(MAX_BIPARTITE_DIM - 2) {
            let f = make_test_ast_fn(
                &format!("crates/cortex-a/src/mod_{i:04}.rs"),
                &format!("unchanged_early_{i}"),
                10,
                25,
                i,
                &[],
            );
            base_fns.push(f.clone());
            head_fns.push(f);
        }
        for i in 0..42 {
            let f = make_test_ast_fn(
                &format!("crates/cortex-d/src/mod_{i:04}.rs"),
                &format!("unchanged_late_{i}"),
                10,
                25,
                50_000 + i,
                &[],
            );
            base_fns.push(f.clone());
            head_fns.push(f);
        }

        // Untouched function in `cortex-core` + identical brand-new function in `cortex-cli`.
        let helper_base_idx = base_fns.len();
        let helper_head_idx = head_fns.len();
        let untouched_helper = make_test_ast_fn(
            "crates/cortex-core/src/ast_synthesis.rs",
            "compact_scope_type_text",
            498,
            508,
            900_001,
            &[],
        );
        base_fns.push(untouched_helper.clone());
        head_fns.push(untouched_helper);

        let new_cli_helper_idx = head_fns.len();
        head_fns.push(make_test_ast_fn(
            "crates/cortex-cli/src/xml_envelope/symbols.rs",
            "one_line",
            192,
            202,
            900_001,
            &[],
        ));

        // Untouched line-shifted anonymous closure in `cortex-core` + identical closure in `cortex-cli`.
        let anon_base_idx = base_fns.len();
        let anon_head_idx = head_fns.len();
        base_fns.push(make_test_ast_fn(
            "crates/cortex-core/src/ast_synthesis.rs",
            "<anon@349>",
            349,
            356,
            900_002,
            &[],
        ));
        head_fns.push(make_test_ast_fn(
            "crates/cortex-core/src/ast_synthesis.rs",
            "<anon@355>",
            355,
            362,
            900_002,
            &[],
        ));
        let new_cli_anon_idx = head_fns.len();
        head_fns.push(make_test_ast_fn(
            "crates/cortex-cli/src/quality_metrics/hitl_stats.rs",
            "<anon@96>",
            96,
            103,
            900_002,
            &[],
        ));

        // Genuine ~0.86-similarity rename in a dead-last sorting crate (`cortex-z`) that must
        // never be starved out of exemption by >1024 untouched functions.
        let rename_base_idx = base_fns.len();
        let rename_head_idx = head_fns.len();
        base_fns.push(make_test_ast_fn(
            "crates/cortex-z/src/orders.rs",
            "legacy_process_orders",
            40,
            60,
            900_003,
            &[],
        ));
        head_fns.push(make_test_ast_fn(
            "crates/cortex-z/src/orders.rs",
            "process_orders_v2",
            40,
            62,
            900_003,
            &["e1", "e2", "e3", "e4", "e5"],
        ));

        let (pairs, moved) = match_renamed_functions_bipartite(&base_fns, &head_fns, &cfg);

        assert!(
            moved.is_empty(),
            "untouched functions and shifted closures must emit 0 moved-symbol false positives: {moved:?}"
        );
        assert!(
            pairs.iter().any(|&(bi, hi, _)| bi == helper_base_idx && hi == helper_head_idx),
            "untouched helper must pair with itself"
        );
        assert!(
            pairs.iter().any(|&(bi, hi, _)| bi == anon_base_idx && hi == anon_head_idx),
            "line-shifted anonymous closure must pair with itself in the same file"
        );
        assert!(
            pairs.iter().any(|&(bi, hi, j)| bi == rename_base_idx && hi == rename_head_idx && j >= 0.80),
            "genuine late-sorting rename must not be starved by >1024 untouched functions"
        );
        assert!(
            !pairs.iter().any(|&(_, hi, _)| hi == new_cli_helper_idx || hi == new_cli_anon_idx),
            "brand-new helpers in cortex-cli must remain unpaired"
        );
    }

    #[test]
    fn moved_symbol_enforces_live_symbol_trivial_body_anon_and_exact_line_spans() {
        let cfg = Tier1AstDiffConfig::default();

        // 1. Live-symbol guard: BASE symbol modified slightly in HEAD (still present in old file)
        //    with an identical copy added to a new file must NOT emit MovedSymbolCandidate,
        //    even though Rule-2 bipartite matching still pairs them.
        let base_live = vec![make_test_ast_fn(
            "src/old.rs",
            "compute_digest",
            10,
            24,
            101,
            &[],
        )];
        let head_live = vec![
            make_test_ast_fn(
                "src/old.rs",
                "compute_digest",
                10,
                26,
                101,
                &["x1", "x2", "x3", "x4"],
            ),
            make_test_ast_fn("src/new.rs", "compute_digest_copy", 30, 44, 101, &[]),
        ];
        let (live_pairs, live_moved) =
            match_renamed_functions_bipartite(&base_live, &head_live, &cfg);
        assert_eq!(live_pairs.len(), 1);
        assert!(
            live_moved.is_empty(),
            "live BASE symbol still present in HEAD must not emit MovedSymbolCandidate: {live_moved:?}"
        );

        // 2. Trivial-body guards: real 3-line Rust one-liner with >= 30 tokens stays in Rule-2
        //    pairs but does NOT emit MovedSymbolCandidate.
        let one_line_base = "\nfn compact_scope_type_text(raw: &str) -> String {\n    raw.split_whitespace().collect::<Vec<_>>().join(\" \")\n}\n";
        let one_line_head = "\nfn one_line(raw: &str) -> String {\n    raw.split_whitespace().collect::<Vec<_>>().join(\" \")\n}\n";
        let trivial_base_fns =
            extract_ast_functions_from_source("crates/cortex-core/src/ast_synthesis.rs", one_line_base);
        let trivial_head_fns =
            extract_ast_functions_from_source("crates/cortex-cli/src/xml_envelope/symbols.rs", one_line_head);
        assert_eq!(trivial_base_fns.len(), 1);
        assert_eq!(trivial_head_fns.len(), 1);
        assert!(
            trivial_base_fns[0].normalized_tokens.len() >= MOVED_SYMBOL_MIN_TOKENS,
            "fixture must exceed MOVED_SYMBOL_MIN_TOKENS so trivial-body guards are exercised"
        );
        let (trivial_pairs, trivial_moved) =
            match_renamed_functions_bipartite(&trivial_base_fns, &trivial_head_fns, &cfg);
        assert_eq!(trivial_pairs.len(), 1, "Rule-2 pairing must still match for legacy tracking");
        assert!(
            trivial_moved.is_empty(),
            "3-line punctuation-heavy helper must not emit MovedSymbolCandidate: {trivial_moved:?}"
        );

        // 2a. Line-span guard alone: >= 15 substantive tokens compressed into 3 lines (< 4) -> rejected.
        let short_lines_base = vec![make_test_ast_fn("src/old.rs", "compact_fn", 10, 12, 104, &[])];
        let short_lines_head = vec![make_test_ast_fn("src/new.rs", "compact_fn", 20, 22, 104, &[])];
        let (short_pairs, short_moved) =
            match_renamed_functions_bipartite(&short_lines_base, &short_lines_head, &cfg);
        assert_eq!(short_pairs.len(), 1);
        assert!(short_moved.is_empty(), "3-line function must not emit MovedSymbolCandidate");

        // 2b. Substantive-token guard alone: >= 4 lines and >= 30 total tokens, but < 15 substantive tokens -> rejected.
        let mut punct_tokens: Vec<String> = (0..10).map(|k| format!("tok_p_{k}")).collect();
        punct_tokens.extend((0..24).map(|_| "(".to_string()));
        let punct_base = vec![ExtractedAstFunction {
            file_path: "src/old.rs".to_string(),
            symbol_name: "wrapped_helper".to_string(),
            start_line: 10,
            end_line: 18,
            ast_nodes: 24,
            normalized_tokens: punct_tokens.clone(),
            taint_and_sink_classes: BTreeSet::new(),
        }];
        let punct_head = vec![ExtractedAstFunction {
            file_path: "src/new.rs".to_string(),
            symbol_name: "wrapped_helper_v2".to_string(),
            start_line: 20,
            end_line: 28,
            ast_nodes: 24,
            normalized_tokens: punct_tokens,
            taint_and_sink_classes: BTreeSet::new(),
        }];
        let (punct_pairs, punct_moved) =
            match_renamed_functions_bipartite(&punct_base, &punct_head, &cfg);
        assert_eq!(punct_pairs.len(), 1);
        assert!(
            punct_moved.is_empty(),
            "punctuation-heavy multi-line helper (<15 substantive tokens) must not emit MovedSymbolCandidate"
        );

        // 3. Anonymous-closure guard: both bare `<anon@...>` and scoped `Foo::<anon@...>` stay in
        //    Rule-2 pairs for legacy exemption but do not emit MovedSymbolCandidate; shifted
        //    closures pre-match only within the same enclosing scope.
        let anon_base = vec![
            make_test_ast_fn("src/old.rs", "<anon@20>", 20, 32, 202, &[]),
            make_test_ast_fn("src/old.rs", "Foo::<anon@40>", 40, 52, 203, &[]),
        ];
        let anon_head = vec![
            make_test_ast_fn("src/new.rs", "<anon@50>", 50, 62, 202, &[]),
            make_test_ast_fn("src/new.rs", "Bar::<anon@60>", 60, 72, 203, &[]),
        ];
        let (anon_pairs, anon_moved) =
            match_renamed_functions_bipartite(&anon_base, &anon_head, &cfg);
        assert_eq!(anon_pairs.len(), 2);
        assert!(
            anon_moved.is_empty(),
            "bare and scoped anonymous closures must not emit MovedSymbolCandidate: {anon_moved:?}"
        );

        // Same-file shifted scoped closure pairs with matching scope `Foo` over `Bar`.
        let scoped_base = vec![make_test_ast_fn("src/mod.rs", "Foo::<anon@10>", 10, 20, 204, &[])];
        let scoped_head = vec![
            make_test_ast_fn("src/mod.rs", "Bar::<anon@12>", 12, 22, 204, &[]),
            make_test_ast_fn("src/mod.rs", "Foo::<anon@16>", 16, 26, 204, &[]),
        ];
        let (scoped_pairs, scoped_moved) =
            match_renamed_functions_bipartite(&scoped_base, &scoped_head, &cfg);
        assert_eq!(scoped_pairs, vec![(0, 1, 1.0)]);
        assert!(scoped_moved.is_empty());

        // 4. Duplicate identical twins in the same file remain strictly 1-to-1.
        let dup_base = vec![
            make_test_ast_fn("src/dup.rs", "dup_fn", 10, 20, 205, &[]),
            make_test_ast_fn("src/dup.rs", "dup_fn", 30, 40, 205, &[]),
        ];
        let dup_head_one = vec![make_test_ast_fn("src/dup.rs", "dup_fn", 10, 20, 205, &[])];
        let (dup_pairs_one, _) =
            match_renamed_functions_bipartite(&dup_base, &dup_head_one, &cfg);
        assert_eq!(dup_pairs_one, vec![(0, 0, 1.0)]);

        let dup_head_three = vec![
            make_test_ast_fn("src/dup.rs", "dup_fn", 10, 20, 205, &[]),
            make_test_ast_fn("src/dup.rs", "dup_fn", 30, 40, 205, &[]),
            make_test_ast_fn("src/dup.rs", "dup_fn", 50, 60, 205, &[]),
        ];
        let (dup_pairs_three, _) =
            match_renamed_functions_bipartite(&dup_base, &dup_head_three, &cfg);
        assert_eq!(dup_pairs_three, vec![(0, 0, 1.0), (1, 1, 1.0)]);

        // 5. Genuine moved named function carries exact 1-based base & head line ranges.
        let real_base = vec![make_test_ast_fn("src/old.rs", "reconcile_rows", 12, 27, 303, &[])];
        let real_head = vec![make_test_ast_fn("src/new.rs", "reconcile_rows_v2", 45, 60, 303, &[])];
        let (_real_pairs, real_moved) =
            match_renamed_functions_bipartite(&real_base, &real_head, &cfg);
        assert_eq!(real_moved.len(), 1);
        assert_eq!(real_moved[0].base_start_line, 12);
        assert_eq!(real_moved[0].base_end_line, 27);
        assert_eq!(real_moved[0].head_start_line, 45);
        assert_eq!(real_moved[0].head_end_line, 60);

        // 6. Legacy JSON without line-span fields deserializes cleanly via #[serde(default)].
        let legacy_json = r#"{
            "base_file": "src/a.rs",
            "base_symbol": "foo",
            "head_file": "src/b.rs",
            "head_symbol": "bar",
            "jaccard": 1.0,
            "normalized_tokens": 40,
            "warning_message": "[MOVED_SYMBOL_CANDIDATE] `foo` (src/a.rs) -> `bar` (src/b.rs)"
        }"#;
        let decoded: MovedSymbolCandidate =
            serde_json::from_str(legacy_json).expect("legacy MovedSymbolCandidate JSON");
        assert_eq!(decoded.base_start_line, 0);
        assert_eq!(decoded.head_start_line, 0);

        // 7. Short-wrapper floor invariant & invalid min_rename_jaccard guards.
        let tiny = ExtractedAstFunction {
            file_path: "src/tiny.rs".to_string(),
            symbol_name: "tiny_wrap".to_string(),
            start_line: 1,
            end_line: 3,
            ast_nodes: 8,
            normalized_tokens: vec!["fn".to_string(); 10],
            taint_and_sink_classes: BTreeSet::new(),
        };
        let (tiny_pairs, tiny_moved) = match_renamed_functions_bipartite(
            std::slice::from_ref(&tiny),
            std::slice::from_ref(&tiny),
            &cfg,
        );
        assert!(
            tiny_pairs.is_empty() && tiny_moved.is_empty(),
            "short wrapper below floor must never be pre-matched"
        );

        let zero_cfg = Tier1AstDiffConfig {
            min_rename_jaccard: 0.0,
            ..Tier1AstDiffConfig::default()
        };
        let (zero_pairs, zero_moved) =
            match_renamed_functions_bipartite(&real_base, &real_head, &zero_cfg);
        assert!(
            zero_pairs.is_empty() && zero_moved.is_empty(),
            "non-positive min_rename_jaccard must return empty matches"
        );
    }

    #[test]
    fn clean_vs_dirty_cross_file_move_with_collect_moved_symbols_when_clean_false() {
        use crate::ast_synthesis::load_ast_rules_from_yaml_str;

        let rules = load_ast_rules_from_yaml_str(
            "id: no-eval\nlanguage: TypeScript\nseverity: error\nmessage: no eval\nrule:\n  pattern: eval($X)\n",
            "test-rule.yml",
        )
        .expect("compile rule");
        let cfg = Tier1AstDiffConfig {
            collect_moved_symbols_when_clean: false,
            ..Tier1AstDiffConfig::default()
        };

        let clean_fn = r#"
export function formatOrderRows(items: string[], tag: string, flag: boolean) {
    const out: string[] = [];
    for (let i = 0; i < items.length; i++) {
        const cur = items[i].trim();
        if (cur.length > 0 && flag) {
            out.push(tag + ":" + cur);
        }
    }
    return out.join(",");
}
"#;
        let clean_rep = reconcile_tier1_ast_diff(
            &[
                Tier1ChangedFile {
                    head_path: "src/old_fmt.ts".to_string(),
                    base_path: Some("src/old_fmt.ts".to_string()),
                    base_source: Some(clean_fn.to_string()),
                    head_source: None,
                },
                Tier1ChangedFile {
                    head_path: "src/new_fmt.ts".to_string(),
                    base_path: None,
                    base_source: None,
                    head_source: Some(clean_fn.to_string()),
                },
            ],
            &rules,
            &cfg,
        );
        assert!(clean_rep.blocking_violations.is_empty());
        assert!(
            clean_rep.moved_symbol_candidates.is_empty(),
            "clean cross-file move with collect_moved_symbols_when_clean=false must skip moved-symbol collection"
        );

        let dirty_fn = "\n\nexport function runLegacyAudit(items: string[], tag: string, flag: boolean) {\n    const out: string[] = [];\n    for (let i = 0; i < items.length; i++) {\n        const cur = items[i].trim();\n        if (cur.length > 0 && flag) {\n            out.push(tag + \":\" + cur);\n        }\n    }\n    const summary = out.join(\",\");\n    return eval(summary);\n}\n";
        let dirty_rep = reconcile_tier1_ast_diff(
            &[
                Tier1ChangedFile {
                    head_path: "src/old_audit.ts".to_string(),
                    base_path: Some("src/old_audit.ts".to_string()),
                    base_source: Some(dirty_fn.to_string()),
                    head_source: None,
                },
                Tier1ChangedFile {
                    head_path: "src/new_audit.ts".to_string(),
                    base_path: None,
                    base_source: None,
                    head_source: Some(format!("\n\n\n{dirty_fn}")),
                },
            ],
            &rules,
            &cfg,
        );
        assert!(dirty_rep.blocking_violations.is_empty());
        assert_eq!(dirty_rep.exempted_legacy_violations.len(), 1);
        assert_eq!(dirty_rep.moved_symbol_candidates.len(), 1);
        assert_eq!(dirty_rep.moved_symbol_candidates[0].base_start_line, 3);
        assert_eq!(dirty_rep.moved_symbol_candidates[0].base_end_line, 13);
        assert_eq!(dirty_rep.moved_symbol_candidates[0].head_start_line, 6);
        assert_eq!(dirty_rep.moved_symbol_candidates[0].head_end_line, 16);
    }

    #[test]
    fn route_guard_end_col_uses_char_count_and_does_not_overshoot_chained_or_utf8_routes() {
        let chained = "router.use(json()).post(\"/orders\", h)\n";
        let chained_v = evaluate_route_guard_removal_on_file("src/routes.ts", None, chained);
        assert_eq!(chained_v.len(), 1);
        let line_chars = chained.trim_end().chars().count();
        assert_eq!(chained_v[0].start_col, 20);
        assert_eq!(
            chained_v[0].end_col,
            line_chars + 1,
            "chained route end_col must match exclusive EOL column without counting synthetic dot"
        );

        let utf8_route = "router.post(\"/kullanıcı\", createOrder)\n";
        let utf8_v = evaluate_route_guard_removal_on_file("src/routes.ts", None, utf8_route);
        assert_eq!(utf8_v.len(), 1);
        assert_eq!(utf8_v[0].start_col, 1);
        assert_eq!(
            utf8_v[0].end_col,
            utf8_route.trim_end().chars().count() + 1,
            "UTF-8 route end_col must count Unicode scalar chars rather than UTF-8 bytes"
        );
    }
}
