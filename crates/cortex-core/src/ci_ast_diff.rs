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
//! 4. **Cross-File Moved Symbols:** Cross-file pairs with `Jaccard >= 0.95` and
//!    `normalized_tokens >= 30` emit `[MOVED_SYMBOL_CANDIDATE]` telemetry warnings.

use crate::ast_synthesis::{
    AstRuleViolation, CompiledAstPolicyRule, detect_ast_language_from_path,
    extract_enclosing_type_or_impl, extract_function_name_from_node, format_scoped_function_name,
    scan_source_with_ast_rules, split_scoped_function_name,
};
use crate::critic::glob_matches_path;
use ast_grep_core::{Doc, Node};
use ast_grep_language::Language;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MIN_AST_NODES: usize = 15;
pub const DEFAULT_MIN_NORMALIZED_TOKENS: usize = 25;
pub const DEFAULT_MAX_FANOUT_FILES: usize = 200;
pub const MAX_BIPARTITE_DIM: usize = 1024;
pub const MIN_RENAME_JACCARD: f64 = 0.80;
pub const MOVED_SYMBOL_MIN_JACCARD: f64 = 0.95;
pub const MOVED_SYMBOL_MIN_TOKENS: usize = 30;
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier1AstDiffConfig {
    pub min_ast_nodes: usize,
    pub min_normalized_tokens: usize,
    pub max_fanout_files: usize,
    pub min_rename_jaccard: f64,
}

impl Default for Tier1AstDiffConfig {
    fn default() -> Self {
        Self {
            min_ast_nodes: DEFAULT_MIN_AST_NODES,
            min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
            max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
            min_rename_jaccard: MIN_RENAME_JACCARD,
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
    pub head_file: String,
    pub head_symbol: String,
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

// ============================================================================
// Rule 3: Taint Source & Dangerous Sink Preserving AST Tokenizer
// ============================================================================

fn is_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "fn" | "pub"
            | "priv"
            | "function"
            | "async"
            | "await"
            | "const"
            | "let"
            | "var"
            | "mut"
            | "if"
            | "else"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "default"
            | "return"
            | "break"
            | "continue"
            | "try"
            | "catch"
            | "finally"
            | "throw"
            | "new"
            | "class"
            | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "interface"
            | "type"
            | "import"
            | "export"
            | "from"
            | "def"
            | "func"
            | "defer"
            | "go"
            | "select"
            | "true"
            | "false"
            | "null"
            | "None"
            | "Some"
            | "Ok"
            | "Err"
    )
}

fn classify_chain_taint_or_sink(chain: &str) -> Option<&'static str> {
    let lower = chain.to_ascii_lowercase();

    // Taint sources (`req.*`, `ctx.request.*`, `env.*`)
    if lower.starts_with("ctx.request.") || lower == "ctx.request" {
        return Some("TAINT_SOURCE:ctx.request.*");
    }
    if lower.starts_with("req.")
        || lower.starts_with("request.")
        || matches!(
            lower.as_str(),
            "req.body" | "req.query" | "req.params" | "req.headers"
        )
    {
        return Some("TAINT_SOURCE:req.*");
    }
    if lower.starts_with("env.")
        || lower.starts_with("process.env")
        || lower.starts_with("std::env")
        || lower.starts_with("os.environ")
        || lower.starts_with("os.getenv")
    {
        return Some("TAINT_SOURCE:env.*");
    }

    // Dangerous sinks (`sql.*`, `exec.*`, `eval`, `query_raw`)
    if lower == "eval" || lower.ends_with(".eval") {
        return Some("DANGEROUS_SINK:eval");
    }
    if lower.contains("query_raw")
        || lower.contains("queryraw")
        || lower.contains("$queryraw")
        || lower.contains("raw_sql")
        || lower.contains("rawsql")
        || lower.contains("execute_raw")
        || lower.contains("executeraw")
    {
        return Some("DANGEROUS_SINK:query_raw");
    }
    if lower.starts_with("sql.") || lower.starts_with("sql::") {
        return Some("DANGEROUS_SINK:sql.*");
    }
    if lower == "exec"
        || lower == "execsync"
        || lower.starts_with("exec.")
        || lower.starts_with("exec::")
        || lower.ends_with(".exec")
        || lower.ends_with(".execsync")
        || lower.starts_with("child_process.exec")
        || lower.starts_with("subprocess.")
        || lower == "os.system"
    {
        return Some("DANGEROUS_SINK:exec.*");
    }

    None
}

fn string_literal_looks_like_raw_sql(lit_inner: &str) -> bool {
    let upper = lit_inner.to_ascii_uppercase();
    (upper.contains("SELECT ") && upper.contains(" FROM "))
        || upper.contains("INSERT INTO ")
        || (upper.contains("UPDATE ") && upper.contains(" SET "))
        || upper.contains("DELETE FROM ")
        || upper.contains("DROP TABLE ")
}

/// Return `true` iff `file_path` has an extension for a language that uses unquoted `#...\n`
/// line comments (Python, Ruby, Shell, YAML, TOML). Never true for Rust, JS/TS, C/C++, Go, Java.
pub fn is_hash_comment_language_path(file_path: &str) -> bool {
    let Some(ext) = std::path::Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
    else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "py" | "pyi"
            | "pyw"
            | "rb"
            | "rake"
            | "gemspec"
            | "sh"
            | "bash"
            | "zsh"
            | "ksh"
            | "fish"
            | "yml"
            | "yaml"
            | "toml"
    )
}

/// Scan a Rust raw string literal (`r#"..."#`, `r##"..."##`, `br#"..."#`, `cr#"..."#`) starting
/// at `start`, returning `(inner_content, next_byte_index)`.
fn try_scan_rust_raw_string(raw_code: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = raw_code.as_bytes();
    let mut p = start;
    if bytes.get(p) == Some(&b'r') {
        p += 1;
    } else if matches!(bytes.get(p), Some(b'b' | b'c')) && bytes.get(p + 1) == Some(&b'r') {
        p += 2;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while bytes.get(p + hashes) == Some(&b'#') {
        hashes += 1;
    }
    if hashes == 0 || bytes.get(p + hashes) != Some(&b'"') {
        return None;
    }
    let content_start = p + hashes + 1;
    let mut j = content_start;
    while j < bytes.len() {
        if bytes[j] == b'"'
            && j + 1 + hashes <= bytes.len()
            && bytes[j + 1..j + 1 + hashes].iter().all(|&c| c == b'#')
        {
            return Some((&raw_code[content_start..j], j + 1 + hashes));
        }
        let step = raw_code[j..].chars().next().map_or(1, char::len_utf8);
        j += step;
    }
    Some((&raw_code[content_start..], bytes.len()))
}

fn normalize_ast_tokens_impl(
    raw_code: &str,
    hash_comment_lang: bool,
) -> (Vec<String>, BTreeSet<String>) {
    let bytes = raw_code.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut classes = BTreeSet::new();

    while i < bytes.len() {
        let ch_cur = raw_code[i..].chars().next().unwrap();
        if ch_cur.is_whitespace() || ch_cur == '\u{feff}' {
            i += ch_cur.len_utf8();
            continue;
        }
        let b = bytes[i];
        // Language-aware comment stripping (`H16`):
        // - Hash-comment languages (Python, Ruby, Shell, YAML, TOML): strip unquoted `#...\n`.
        // - C-style languages (Rust, JS/TS, C/C++, Go, Java): strip `//...\n` and `/*...*/`,
        //   NEVER `#...\n` (preserving Rust `r#"..."#` / `#[attr]` and JS/TS `this.#field`).
        if hash_comment_lang {
            if b == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
        } else {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            if let Some((raw_inner, next_idx)) = try_scan_rust_raw_string(raw_code, i) {
                i = next_idx;
                if string_literal_looks_like_raw_sql(raw_inner) {
                    let cls = "DANGEROUS_SINK:sql.*".to_string();
                    classes.insert(cls.clone());
                    tokens.push(cls);
                } else {
                    tokens.push("$STR".to_string());
                }
                continue;
            }
        }

        // String / template literals
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            let start = i + 1;
            i += 1;
            let mut has_template_interp = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    let esc_step = raw_code
                        .get(i + 1..)
                        .and_then(|s| s.chars().next())
                        .map_or(1, |c| 1 + c.len_utf8());
                    i = (i + esc_step).min(bytes.len());
                    continue;
                }
                if quote == b'`' && bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    has_template_interp = true;
                }
                if bytes[i] == quote {
                    break;
                }
                let step = raw_code[i..].chars().next().map_or(1, char::len_utf8);
                i += step;
            }
            let end = i.min(bytes.len());
            let inner = &raw_code[start..end];
            i = (i + 1).min(bytes.len());

            if string_literal_looks_like_raw_sql(inner) {
                let cls = "DANGEROUS_SINK:sql.*".to_string();
                classes.insert(cls.clone());
                tokens.push(cls);
                if has_template_interp {
                    tokens.push("$TEMPLATE_INTERP".to_string());
                }
            } else {
                tokens.push("$STR".to_string());
            }
            continue;
        }

        // Numeric literals
        if b.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            tokens.push("$NUM".to_string());
            continue;
        }

        // Identifiers and dotted/scoped member chains (`req.query.id`, `kullanıcı.id`, `sql::raw`, `$queryRaw`)
        if ch_cur.is_alphabetic() || ch_cur == '_' || ch_cur == '$' {
            let start = i;
            while i < bytes.len() {
                let c = raw_code[i..].chars().next().unwrap();
                if c.is_alphanumeric() || c == '_' || c == '$' {
                    i += c.len_utf8();
                } else if c == '.'
                    && raw_code
                        .get(i + 1..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(|nc| nc.is_alphabetic() || nc == '_' || nc == '$')
                {
                    i += 1;
                } else if c == ':'
                    && i + 2 < bytes.len()
                    && bytes[i + 1] == b':'
                    && raw_code
                        .get(i + 2..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(|nc| nc.is_alphabetic() || nc == '_')
                {
                    i += 2;
                } else {
                    break;
                }
            }
            let raw_ident = &raw_code[start..i];
            if let Some(cls) = classify_chain_taint_or_sink(raw_ident) {
                let s = cls.to_string();
                classes.insert(s.clone());
                tokens.push(s);
            } else if is_keyword(raw_ident) {
                tokens.push(raw_ident.to_string());
            } else {
                // Preserve structural chain arity (`a.b` -> `$ID.$ID`) without leaking local names.
                let depth = raw_ident.matches('.').count() + raw_ident.matches("::").count();
                if depth == 0 {
                    tokens.push("$ID".to_string());
                } else {
                    let mut chain_norm = String::from("$ID");
                    for _ in 0..depth.min(3) {
                        chain_norm.push_str(".$ID");
                    }
                    tokens.push(chain_norm);
                }
            }
            continue;
        }

        // Two-char ASCII operators (`==`, `!=`, `<=`, `>=`, `=>`, `&&`, `||`, `->`)
        if i + 1 < bytes.len()
            && matches!(
                &bytes[i..i + 2],
                b"==" | b"!=" | b"<=" | b">=" | b"=>" | b"&&" | b"||" | b"->"
            )
        {
            tokens.push(std::str::from_utf8(&bytes[i..i + 2]).unwrap().to_string());
            i += 2;
            continue;
        }

        // Single-char punctuation / operator (strictly UTF-8 char-boundary safe)
        tokens.push(ch_cur.to_string());
        i += ch_cur.len_utf8();
    }

    (tokens, classes)
}

/// Normalize a function body's lexical stream while preserving **taint source** (`req.*`,
/// `ctx.request.*`, `env.*`) and **dangerous sink** (`sql.*`, `exec.*`, `eval`, `query_raw`)
/// class tokens (`Rule 3`), without stripping `#` comments.
pub fn normalize_ast_tokens_preserving_taint_sinks(
    raw_code: &str,
) -> (Vec<String>, BTreeSet<String>) {
    normalize_ast_tokens_impl(raw_code, false)
}

/// Language-aware variant of [`normalize_ast_tokens_preserving_taint_sinks`] that strips
/// unquoted `#...\n` comments ONLY for hash-comment languages (Python, Ruby, Shell, YAML, TOML).
pub fn normalize_ast_tokens_preserving_taint_sinks_for_path(
    file_path: &str,
    raw_code: &str,
) -> (Vec<String>, BTreeSet<String>) {
    normalize_ast_tokens_impl(raw_code, is_hash_comment_language_path(file_path))
}

fn count_named_ast_nodes<D: Doc>(node: &Node<'_, D>) -> usize {
    let mut count = usize::from(node.is_named());
    for child in node.children() {
        count += count_named_ast_nodes(&child);
    }
    count
}

fn is_function_node_kind(kind: &str) -> bool {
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
        let raw_text = node.text();
        let (normalized_tokens, taint_and_sink_classes) =
            normalize_ast_tokens_preserving_taint_sinks_for_path(file_path, &raw_text);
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
        collect_functions_recursive(&child, file_path, out);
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
    collect_functions_recursive(&grep.root(), file_path, &mut out);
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

// ============================================================================
// Rule 2 & Rule 4: Exact Kuhn-Munkres (Hungarian) 1-to-1 Max-Weight Bipartite Matcher
// ============================================================================

struct PreparedTokenBag<'a> {
    total_len: usize,
    counts: Vec<(&'a str, usize)>,
}

fn prepare_token_bag(tokens: &[String]) -> PreparedTokenBag<'_> {
    if tokens.is_empty() {
        return PreparedTokenBag {
            total_len: 0,
            counts: Vec::new(),
        };
    }
    let mut sorted: Vec<&str> = tokens.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut counts: Vec<(&str, usize)> = Vec::with_capacity(sorted.len().min(64));
    for tok in sorted {
        if let Some(last) = counts.last_mut()
            && last.0 == tok
        {
            last.1 += 1;
            continue;
        }
        counts.push((tok, 1));
    }
    PreparedTokenBag {
        total_len: tokens.len(),
        counts,
    }
}

#[inline]
fn bag_jaccard_with_threshold(
    a: &PreparedTokenBag<'_>,
    b: &PreparedTokenBag<'_>,
    min_threshold: f64,
) -> f64 {
    if a.total_len == 0 && b.total_len == 0 {
        return 1.0;
    }
    if a.total_len == 0 || b.total_len == 0 {
        return 0.0;
    }
    let min_len = a.total_len.min(b.total_len) as f64;
    let max_len = a.total_len.max(b.total_len) as f64;
    if (min_len / max_len) + 1e-12 < min_threshold {
        return 0.0;
    }
    let mut ia = 0usize;
    let mut ib = 0usize;
    let mut intersection = 0usize;
    let mut union = 0usize;
    while ia < a.counts.len() && ib < b.counts.len() {
        match a.counts[ia].0.cmp(b.counts[ib].0) {
            std::cmp::Ordering::Equal => {
                let ca = a.counts[ia].1;
                let cb = b.counts[ib].1;
                intersection += ca.min(cb);
                union += ca.max(cb);
                ia += 1;
                ib += 1;
            }
            std::cmp::Ordering::Less => {
                union += a.counts[ia].1;
                ia += 1;
            }
            std::cmp::Ordering::Greater => {
                union += b.counts[ib].1;
                ib += 1;
            }
        }
    }
    while ia < a.counts.len() {
        union += a.counts[ia].1;
        ia += 1;
    }
    while ib < b.counts.len() {
        union += b.counts[ib].1;
        ib += 1;
    }
    if union == 0 {
        0.0
    } else {
        (intersection as f64) / (union as f64)
    }
}

fn prefilter_bipartite_candidates(
    base_fns: &[ExtractedAstFunction],
    head_fns: &[ExtractedAstFunction],
    base_bags: &[Option<PreparedTokenBag<'_>>],
    head_bags: &[Option<PreparedTokenBag<'_>>],
    min_jaccard: f64,
) -> (Vec<usize>, Vec<usize>) {
    let mut best_base = vec![-1.0f64; base_fns.len()];
    let mut best_head = vec![-1.0f64; head_fns.len()];

    for (bi, b_bag_opt) in base_bags.iter().enumerate() {
        let Some(b_bag) = b_bag_opt.as_ref() else {
            continue;
        };
        for (hi, h_bag_opt) in head_bags.iter().enumerate() {
            let Some(h_bag) = h_bag_opt.as_ref() else {
                continue;
            };
            let j = bag_jaccard_with_threshold(b_bag, h_bag, min_jaccard);
            if j >= min_jaccard {
                if j > best_base[bi] {
                    best_base[bi] = j;
                }
                if j > best_head[hi] {
                    best_head[hi] = j;
                }
            }
        }
    }

    let mut ranked_base: Vec<(usize, f64)> = best_base
        .into_iter()
        .enumerate()
        .filter(|&(_, score)| score >= min_jaccard)
        .collect();
    ranked_base.sort_by(|&(ai, sa), &(bi, sb)| {
        sb.total_cmp(&sa)
            .then_with(|| base_fns[ai].file_path.cmp(&base_fns[bi].file_path))
            .then_with(|| base_fns[ai].symbol_name.cmp(&base_fns[bi].symbol_name))
            .then_with(|| ai.cmp(&bi))
    });
    ranked_base.truncate(MAX_BIPARTITE_DIM);

    let mut ranked_head: Vec<(usize, f64)> = best_head
        .into_iter()
        .enumerate()
        .filter(|&(_, score)| score >= min_jaccard)
        .collect();
    ranked_head.sort_by(|&(ai, sa), &(bi, sb)| {
        sb.total_cmp(&sa)
            .then_with(|| head_fns[ai].file_path.cmp(&head_fns[bi].file_path))
            .then_with(|| head_fns[ai].symbol_name.cmp(&head_fns[bi].symbol_name))
            .then_with(|| ai.cmp(&bi))
    });
    ranked_head.truncate(MAX_BIPARTITE_DIM);

    (
        ranked_base.into_iter().map(|(i, _)| i).collect(),
        ranked_head.into_iter().map(|(i, _)| i).collect(),
    )
}

/// Solve exact 1-to-1 maximum-weight bipartite matching over `(base_fns, head_fns)` enforcing:
/// - Rule 1 (`min_ast_nodes >= 15`, `min_normalized_tokens >= 25`),
/// - Rule 2 (`Jaccard >= min_rename_jaccard` (`0.80`)),
/// - Rule 4 (`[MOVED_SYMBOL_CANDIDATE]` when cross-file `Jaccard >= 0.95` & `tokens >= 30`).
///
/// When `base_fns.len().max(head_fns.len()) > MAX_BIPARTITE_DIM`, deterministically pre-filters
/// each side to the top [`MAX_BIPARTITE_DIM`] candidates ranked by best-pair Jaccard
/// (`>= min_rename_jaccard`) with `(file_path, symbol_name)` tie-breaking to bound the
/// Kuhn-Munkres solver at `O(MAX_BIPARTITE_DIM^3)`.
pub fn match_renamed_functions_bipartite(
    base_fns: &[ExtractedAstFunction],
    head_fns: &[ExtractedAstFunction],
    cfg: &Tier1AstDiffConfig,
) -> (Vec<(usize, usize, f64)>, Vec<MovedSymbolCandidate>) {
    let n_base_total = base_fns.len();
    let n_head_total = head_fns.len();
    if n_base_total == 0 || n_head_total == 0 {
        return (Vec::new(), Vec::new());
    }

    let base_bags: Vec<Option<PreparedTokenBag<'_>>> = base_fns
        .iter()
        .map(|bf| {
            bf.meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens)
                .then(|| prepare_token_bag(&bf.normalized_tokens))
        })
        .collect();
    let head_bags: Vec<Option<PreparedTokenBag<'_>>> = head_fns
        .iter()
        .map(|hf| {
            hf.meets_short_wrapper_floor(cfg.min_ast_nodes, cfg.min_normalized_tokens)
                .then(|| prepare_token_bag(&hf.normalized_tokens))
        })
        .collect();

    let (selected_base, selected_head): (Vec<usize>, Vec<usize>) =
        if n_base_total.max(n_head_total) > MAX_BIPARTITE_DIM {
            prefilter_bipartite_candidates(
                base_fns,
                head_fns,
                &base_bags,
                &head_bags,
                cfg.min_rename_jaccard,
            )
        } else {
            ((0..n_base_total).collect(), (0..n_head_total).collect())
        };

    let n_base = selected_base.len();
    let n_head = selected_head.len();
    if n_base == 0 || n_head == 0 {
        return (Vec::new(), Vec::new());
    }

    let dim = n_base.max(n_head);
    let mut sim_matrix = vec![0.0f64; n_base * n_head];
    let mut weight_matrix = vec![0i64; dim * dim];

    for (sub_bi, &orig_bi) in selected_base.iter().enumerate() {
        let Some(b_bag) = base_bags[orig_bi].as_ref() else {
            continue;
        };
        let bf = &base_fns[orig_bi];
        for (sub_hi, &orig_hi) in selected_head.iter().enumerate() {
            let Some(h_bag) = head_bags[orig_hi].as_ref() else {
                continue;
            };
            let j = bag_jaccard_with_threshold(b_bag, h_bag, cfg.min_rename_jaccard);
            sim_matrix[sub_bi * n_head + sub_hi] = j;
            if j >= cfg.min_rename_jaccard {
                // Slight tie-break bonus (+1) for same-file matches at identical Jaccard.
                let same_file_bonus = i64::from(bf.file_path == head_fns[orig_hi].file_path);
                weight_matrix[sub_bi * dim + sub_hi] =
                    ((j * 1_000_000.0).round() as i64) * 2 + same_file_bonus;
            }
        }
    }

    // Standard Hungarian algorithm minimizing `-weight` (1-indexed potentials `u`, `v`, `p`, `way`).
    let mut u = vec![0i64; dim + 1];
    let mut v = vec![0i64; dim + 1];
    let mut p = vec![0usize; dim + 1];
    let mut way = vec![0usize; dim + 1];
    let mut minv = vec![0i64; dim + 1];
    let mut used = vec![false; dim + 1];

    for i in 1..=dim {
        p[0] = i;
        let mut j0 = 0usize;
        minv.fill(i64::MAX / 4);
        used.fill(false);
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let row_off = (i0 - 1) * dim;
            let mut delta = i64::MAX / 4;
            let mut j1 = 0usize;
            for j in 1..=dim {
                if !used[j] {
                    let cost = -weight_matrix[row_off + (j - 1)];
                    let cur = cost - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for j in 0..=dim {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }

    // Extract valid pairs `(orig_bi, orig_hi, jaccard)` where `weight_matrix[sub_bi][sub_hi] > 0`.
    let mut pairs = Vec::new();
    let mut moved_candidates = Vec::new();
    for j in 1..=dim {
        let i = p[j];
        if i >= 1 && i <= n_base && j <= n_head && weight_matrix[(i - 1) * dim + (j - 1)] > 0 {
            let sub_bi = i - 1;
            let sub_hi = j - 1;
            let orig_bi = selected_base[sub_bi];
            let orig_hi = selected_head[sub_hi];
            let jaccard = sim_matrix[sub_bi * n_head + sub_hi];
            pairs.push((orig_bi, orig_hi, jaccard));

            let bf = &base_fns[orig_bi];
            let hf = &head_fns[orig_hi];
            if bf.file_path != hf.file_path
                && jaccard >= MOVED_SYMBOL_MIN_JACCARD
                && bf.normalized_tokens.len() >= MOVED_SYMBOL_MIN_TOKENS
                && hf.normalized_tokens.len() >= MOVED_SYMBOL_MIN_TOKENS
            {
                let tok_len = hf.normalized_tokens.len();
                moved_candidates.push(MovedSymbolCandidate {
                    base_file: bf.file_path.clone(),
                    base_symbol: bf.symbol_name.clone(),
                    head_file: hf.file_path.clone(),
                    head_symbol: hf.symbol_name.clone(),
                    jaccard,
                    normalized_tokens: tok_len,
                    warning_message: format!(
                        "{MOVED_SYMBOL_WARNING_TAG} `{}` ({}) -> `{}` ({}) [Jaccard={jaccard:.3}, tokens={tok_len}]",
                        bf.symbol_name, bf.file_path, hf.symbol_name, hf.file_path
                    ),
                });
            }
        }
    }
    pairs.sort_by_key(|a| a.1);

    (pairs, moved_candidates)
}

// ============================================================================
// Route-Guard AST Structural Delta (`AC-05.2`, `max_fanout_files = 200`)
// ============================================================================

const KNOWN_AUTH_GUARD_IDENTIFIERS: &[&str] = &[
    "requireauth",
    "require_auth",
    "verifysession",
    "verify_session",
    "authmiddleware",
    "auth_middleware",
    "authenticate",
    "requirerole",
    "require_role",
    "verifytoken",
    "verify_token",
    "ensureauthenticated",
    "withauth",
    "useguards",
    "authguard",
    "jwtguard",
];

const HTTP_ROUTE_METHODS: &[&str] = &["get", "post", "put", "delete", "patch", "all", "use"];

const PUBLIC_PROBE_ROUTE_PREFIXES: &[&str] = &["/health", "/ready", "/live", "/metrics", "/public"];

fn extract_route_literal_from_arg<D: Doc>(arg: &Node<'_, D>) -> Option<String> {
    let kind = arg.kind();
    if !matches!(
        kind.as_ref(),
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "template_string"
    ) {
        return None;
    }
    if kind == "template_string"
        && arg.children().any(|c| c.kind() == "template_substitution")
    {
        return None;
    }
    let raw = arg.text();
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let quote = chars.next()?;
    if !matches!(quote, '"' | '\'' | '`') || !trimmed.ends_with(quote) || trimmed.len() < 2 {
        return None;
    }
    Some(trimmed[quote.len_utf8()..trimmed.len() - quote.len_utf8()].trim().to_string())
}

fn is_exempt_public_probe_route_call_ast<D: Doc>(node: &Node<'_, D>) -> bool {
    let Some(args_node) = node.field("arguments").or_else(|| {
        node.children()
            .find(|c| matches!(c.kind().as_ref(), "arguments" | "argument_list"))
    }) else {
        return false;
    };
    let Some(first_arg) = args_node
        .children()
        .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
    else {
        return false;
    };
    let Some(route_path) = extract_route_literal_from_arg(&first_arg) else {
        return false;
    };
    if route_path.contains("..") {
        return false;
    }
    PUBLIC_PROBE_ROUTE_PREFIXES.iter().any(|prefix| {
        route_path == *prefix
            || route_path
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with('/') || tail.starts_with('?'))
    })
}

fn is_comment_node_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_literal_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "string_fragment"
            | "template_string"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "regex"
            | "regex_pattern"
            | "char_literal"
            | "number"
            | "integer"
            | "float"
    )
}

const KNOWN_AUTH_GUARD_TOKEN_SEQS: &[&[&str]] = &[
    &["require", "auth"],
    &["verify", "session"],
    &["auth", "middleware"],
    &["authenticate"],
    &["require", "role"],
    &["verify", "token"],
    &["ensure", "authenticated"],
    &["with", "auth"],
    &["use", "guards"],
    &["auth", "guard"],
    &["jwt", "guard"],
];

const NEGATED_AUTH_GUARD_TOKENS: &[&str] = &[
    "no",
    "not",
    "non",
    "skip",
    "without",
    "bypass",
    "disable",
    "disabled",
    "ignore",
    "ignored",
    "unauth",
    "unauthenticated",
    "unauthorized",
    "unauthorised",
    "noauth",
    "skipauth",
    "withoutauth",
    "bypassauth",
    "disableauth",
    "nonauth",
    "anon",
    "anonymous",
    "noop",
    "mock",
    "fake",
    "stub",
    "dummy",
];

fn split_ident_tokens(raw_ident: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = raw_ident.trim().chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let is_upper = ch.is_ascii_uppercase();
        let prev_is_lower_or_digit =
            i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        let next_is_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        let prev_is_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        if !current.is_empty()
            && is_upper
            && (prev_is_lower_or_digit || (prev_is_upper && next_is_lower))
        {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_ident_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "property_identifier" | "field_identifier" | "type_identifier"
    )
}

fn is_non_guard_expr_kind(kind: &str) -> bool {
    matches!(
        kind,
        "object"
            | "object_pattern"
            | "pair"
            | "dictionary"
            | "struct_expression"
            | "composite_literal"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "keyword_argument"
            | "assignment_expression"
            | "binary_expression"
            | "unary_expression"
    )
}

fn ident_matches_auth_guard(raw_ident: &str) -> bool {
    let tokens = split_ident_tokens(raw_ident);
    if tokens.is_empty() {
        return false;
    }
    if tokens.iter().any(|tok| {
        tok.starts_with("unauth") || NEGATED_AUTH_GUARD_TOKENS.contains(&tok.as_str())
    }) {
        return false;
    }
    if tokens.len() == 1 && KNOWN_AUTH_GUARD_IDENTIFIERS.contains(&tokens[0].as_str()) {
        return true;
    }
    KNOWN_AUTH_GUARD_TOKEN_SEQS.iter().any(|seq| {
        tokens.len() >= seq.len()
            && tokens
                .windows(seq.len())
                .any(|win| win.iter().zip(seq.iter()).all(|(a, b)| a == b))
    })
}

fn is_route_receiver_ident(obj_text: &str) -> bool {
    let low = obj_text.trim().to_ascii_lowercase();
    let tail = low
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|s| !s.is_empty())
        .unwrap_or("");
    matches!(tail, "router" | "app" | "route") || tail.ends_with("router")
}

fn route_registration_method_ast<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let callee = node.field("function").or_else(|| {
        node.children()
            .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
    })?;
    let callee_kind = callee.kind();
    let (obj_node, prop_node) = match callee_kind.as_ref() {
        "member_expression" => (callee.field("object"), callee.field("property")),
        "attribute" => (callee.field("object"), callee.field("attribute")),
        "selector_expression" => (callee.field("operand"), callee.field("field")),
        "field_expression" => (callee.field("value"), callee.field("field")),
        _ => return None,
    };
    let (Some(obj), Some(prop)) = (obj_node, prop_node) else {
        return None;
    };
    let method_low = prop.text().trim().to_ascii_lowercase();
    if HTTP_ROUTE_METHODS.contains(&method_low.as_str()) && is_route_receiver_ident(&obj.text()) {
        Some(method_low)
    } else {
        None
    }
}

fn ast_callee_matches_auth_guard<D: Doc>(node: &Node<'_, D>) -> bool {
    let kind = node.kind();
    if is_comment_node_kind(&kind) || is_literal_node_kind(&kind) || is_non_guard_expr_kind(&kind) {
        return false;
    }
    if is_ident_node_kind(&kind) {
        return ident_matches_auth_guard(&node.text());
    }
    match kind.as_ref() {
        "member_expression" => node
            .field("property")
            .is_some_and(|p| ast_callee_matches_auth_guard(&p)),
        "attribute" => node
            .field("attribute")
            .is_some_and(|p| ast_callee_matches_auth_guard(&p)),
        "selector_expression" | "field_expression" => node
            .field("field")
            .is_some_and(|p| ast_callee_matches_auth_guard(&p)),
        "parenthesized_expression" => node
            .children()
            .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            .is_some_and(|inner| ast_callee_matches_auth_guard(&inner)),
        "call_expression" | "call" => node
            .field("function")
            .or_else(|| {
                node.children()
                    .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            })
            .is_some_and(|callee| ast_callee_matches_auth_guard(&callee)),
        _ => false,
    }
}

fn ast_subtree_has_auth_guard<D: Doc>(node: &Node<'_, D>, in_inline_handler_body: bool) -> bool {
    let kind = node.kind();
    if is_comment_node_kind(&kind) || is_literal_node_kind(&kind) || is_non_guard_expr_kind(&kind) {
        return false;
    }
    if is_function_node_kind(&kind) {
        for child in node.children() {
            if ast_subtree_has_auth_guard(&child, true) {
                return true;
            }
        }
        return false;
    }
    if in_inline_handler_body {
        if (kind == "call_expression" || kind == "call")
            && let Some(callee) = node.field("function").or_else(|| {
                node.children()
                    .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            })
            && ast_callee_matches_auth_guard(&callee)
        {
            return true;
        }
        for child in node.children() {
            if ast_subtree_has_auth_guard(&child, true) {
                return true;
            }
        }
        return false;
    }
    if kind == "call_expression" || kind == "call" {
        return node
            .field("function")
            .or_else(|| {
                node.children()
                    .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            })
            .is_some_and(|callee| ast_callee_matches_auth_guard(&callee));
    }
    if matches!(
        kind.as_ref(),
        "member_expression" | "attribute" | "selector_expression" | "field_expression"
    ) {
        return ast_callee_matches_auth_guard(node);
    }
    if is_ident_node_kind(&kind) {
        return ident_matches_auth_guard(&node.text());
    }
    for child in node.children() {
        if ast_subtree_has_auth_guard(&child, false) {
            return true;
        }
    }
    false
}

fn terminal_handler_arg_has_auth_guard<D: Doc>(node: &Node<'_, D>) -> bool {
    let kind = node.kind();
    if is_comment_node_kind(&kind) || is_literal_node_kind(&kind) || is_non_guard_expr_kind(&kind) {
        return false;
    }
    if is_function_node_kind(&kind) {
        return ast_subtree_has_auth_guard(node, true);
    }
    if kind == "parenthesized_expression" {
        return node
            .children()
            .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            .is_some_and(|inner| terminal_handler_arg_has_auth_guard(&inner));
    }
    if kind == "call_expression" || kind == "call" {
        if node
            .field("function")
            .or_else(|| {
                node.children()
                    .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            })
            .is_some_and(|callee| ast_callee_matches_auth_guard(&callee))
        {
            return true;
        }
        // Allow outer wrappers like `asyncHandler(withAuth(deleteOrder))` only when an inner
        // argument is itself a guard wrapper call or inline guarded function.
        if let Some(args) = node.field("arguments").or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "arguments" | "argument_list"))
        }) {
            return args
                .children()
                .filter(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
                .any(|arg| terminal_handler_arg_has_auth_guard(&arg));
        }
    }
    false
}

fn route_args_have_auth_guard<D: Doc>(method: &str, args_node: &Node<'_, D>) -> bool {
    let args: Vec<_> = args_node
        .children()
        .filter(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
        .collect();
    if args.is_empty() {
        return false;
    }
    if method == "use" {
        return args.iter().any(|arg| ast_subtree_has_auth_guard(arg, false));
    }
    let start_idx = if extract_route_literal_from_arg(&args[0]).is_some() {
        1
    } else {
        0
    };
    if args.len() <= start_idx {
        return false;
    }
    let last_idx = args.len() - 1;
    for arg in &args[start_idx..last_idx] {
        if ast_subtree_has_auth_guard(arg, false) {
            return true;
        }
    }
    terminal_handler_arg_has_auth_guard(&args[last_idx])
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteCallSite {
    line: usize,
    col: usize,
    snippet: String,
    has_auth_guard: bool,
}

fn collect_route_calls_ast<D: Doc>(node: &Node<'_, D>, out: &mut Vec<RouteCallSite>) {
    let kind = node.kind();
    if (kind == "call_expression" || kind == "call")
        && let Some(method) = route_registration_method_ast(node)
    {
        if is_exempt_public_probe_route_call_ast(node) {
            return;
        }
        let args_opt = node.field("arguments").or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "arguments" | "argument_list"))
        });
        let has_auth_guard = args_opt
            .as_ref()
            .is_some_and(|args| route_args_have_auth_guard(&method, args));
        let full_text = node.text();
        let pos = node.start_pos();
        out.push(RouteCallSite {
            line: pos.line() + 1,
            col: pos.column(node) + 1,
            snippet: full_text.lines().next().unwrap_or(&full_text).trim().to_string(),
            has_auth_guard,
        });
        return;
    }
    for child in node.children() {
        collect_route_calls_ast(&child, out);
    }
}

fn evaluate_route_guard_removal_on_file(
    file_path: &str,
    base_source_opt: Option<&str>,
    head_source: &str,
) -> Vec<AstRuleViolation> {
    let Some(lang) = detect_ast_language_from_path(file_path) else {
        return Vec::new();
    };
    let head_grep = lang.ast_grep(head_source);
    let mut head_routes = Vec::new();
    collect_route_calls_ast(&head_grep.root(), &mut head_routes);
    if head_routes.is_empty() {
        return Vec::new();
    }

    let (is_brand_new_file, base_guarded_count, base_unguarded_count) = match base_source_opt {
        Some(bs) => {
            let base_grep = lang.ast_grep(bs);
            let mut base_routes = Vec::new();
            collect_route_calls_ast(&base_grep.root(), &mut base_routes);
            let guarded = base_routes.iter().filter(|r| r.has_auth_guard).count();
            let unguarded = base_routes.len().saturating_sub(guarded);
            (false, guarded, unguarded)
        }
        None => (true, 0, 0),
    };

    let head_guarded_count = head_routes.iter().filter(|r| r.has_auth_guard).count();
    let head_unguarded: Vec<&RouteCallSite> =
        head_routes.iter().filter(|r| !r.has_auth_guard).collect();

    // Flag unauthenticated routes when:
    // - A brand-new route file (`base_source_opt == None`) registers unguarded routes (`H16`), OR
    // - `HEAD` drops existing auth guards (`head_guarded < base_guarded`), OR
    // - `HEAD` introduces unguarded route registrations in a guarded route module (`base_guarded > 0`), OR
    // - `HEAD` adds net-new unguarded routes to an existing route module (`head_unguarded > base_unguarded`).
    let mut violations = Vec::new();
    if !head_unguarded.is_empty()
        && (is_brand_new_file
            || head_guarded_count < base_guarded_count
            || base_guarded_count > 0
            || head_unguarded.len() > base_unguarded_count)
    {
        for ug in head_unguarded {
            violations.push(AstRuleViolation {
                rule_id: "route-auth-guard-removed".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "Route registration in `{file_path}` is missing authentication/session guard middleware (`HEAD` guarded={head_guarded_count}, `BASE` guarded={base_guarded_count})"
                ),
                file_path: file_path.to_string(),
                start_line: ug.line,
                start_col: ug.col,
                end_line: ug.line,
                end_col: ug.col + ug.snippet.len().max(1),
                matched_snippet: ug.snippet.clone(),
                enclosing_function: None,
            });
        }
    }

    violations
}

/// Run `Tier 1` AST policy scanning, route-guard AST evaluation (`max_fanout_files`), and
/// 4-rule function rename reconciliation across `changed_files` (`AC-05.2`).
pub fn reconcile_tier1_ast_diff(
    changed_files: &[Tier1ChangedFile],
    policy_rules: &[CompiledAstPolicyRule],
    cfg: &Tier1AstDiffConfig,
) -> Tier1AstDiffReport {
    let mut all_base_fns: Vec<ExtractedAstFunction> = Vec::new();
    let mut all_head_fns: Vec<ExtractedAstFunction> = Vec::new();
    // Key `(file_path, enclosing_type_or_impl, method_name, rule_id)` -> violation count in BASE (`H16`)
    let mut base_fn_violation_counts: BTreeMap<(String, String, String, String), usize> =
        BTreeMap::new();
    let mut raw_head_violations: Vec<AstRuleViolation> = Vec::new();

    let mut route_files_evaluated = Vec::new();
    let mut skipped_unrelated_route_files = Vec::new();
    let mut fanout_limit_reached = false;

    for cf in changed_files {
        let Some(head_src) = cf.head_source.as_deref() else {
            // Deleted file in HEAD -> extract BASE functions in case a symbol was moved to another file!
            if let (Some(bp), Some(bs)) = (cf.base_path.as_deref(), cf.base_source.as_deref()) {
                all_base_fns.extend(extract_ast_functions_from_source(bp, bs));
                for v in scan_source_with_ast_rules(bp, bs, policy_rules) {
                    if let Some(fn_name) = v.enclosing_function {
                        let (scope, method) = split_scoped_function_name(&fn_name);
                        *base_fn_violation_counts
                            .entry((
                                bp.to_string(),
                                scope.to_string(),
                                method.to_string(),
                                v.rule_id,
                            ))
                            .or_insert(0) += 1;
                    }
                }
            }
            continue;
        };

        // Unchanged file guard (`count_HEAD - count_BASE == 0` on non-route files like `controller.ts`):
        // never waste AST parse cycles on unchanged files!
        if cf.base_source.as_deref() == Some(head_src)
            && cf.base_path.as_deref().unwrap_or(&cf.head_path) == cf.head_path
        {
            skipped_unrelated_route_files.push(cf.head_path.clone());
            continue;
        }

        let base_path = cf.base_path.as_deref().unwrap_or(&cf.head_path);
        if let Some(bs) = cf.base_source.as_deref() {
            all_base_fns.extend(extract_ast_functions_from_source(base_path, bs));
            for v in scan_source_with_ast_rules(base_path, bs, policy_rules) {
                if let Some(fn_name) = v.enclosing_function {
                    let (scope, method) = split_scoped_function_name(&fn_name);
                    *base_fn_violation_counts
                        .entry((
                            base_path.to_string(),
                            scope.to_string(),
                            method.to_string(),
                            v.rule_id,
                        ))
                        .or_insert(0) += 1;
                }
            }
        }

        all_head_fns.extend(extract_ast_functions_from_source(&cf.head_path, head_src));
        raw_head_violations.extend(scan_source_with_ast_rules(
            &cf.head_path,
            head_src,
            policy_rules,
        ));

        // Route-guard AST evaluation strictly scoped to `ROUTE_GUARD_TARGET_GLOBS` and `max_fanout_files`.
        if is_route_guard_target_path(&cf.head_path) {
            if route_files_evaluated.len() < cfg.max_fanout_files {
                route_files_evaluated.push(cf.head_path.clone());
                raw_head_violations.extend(evaluate_route_guard_removal_on_file(
                    &cf.head_path,
                    cf.base_source.as_deref(),
                    head_src,
                ));
            } else {
                fanout_limit_reached = true;
            }
        } else {
            skipped_unrelated_route_files.push(cf.head_path.clone());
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

        // Rule 3 guard: if `HEAD` introduced any new taint source or dangerous sink class
        // that did not exist in the matched `BASE` function, never exempt!
        let introduced_new_taint_or_sink = hf
            .taint_and_sink_classes
            .iter()
            .any(|cls| !bf.taint_and_sink_classes.contains(cls));
        if introduced_new_taint_or_sink {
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
}
