//! Rule 3: Taint Source & Dangerous Sink Preserving AST Tokenizer (`AC-05.2`, `DF-314-36`).
//!
//! Uses a tree-sitter CST walk (`ast_grep_language::SupportLang`) for supported languages
//! (`Rust`, `TypeScript`, `Tsx`, `JavaScript`, `Python`, `Go`) so comments, Rust lifetimes/char
//! literals/raw strings, Python triple-quoted/f-strings, JS/TS template literals & private fields,
//! and dotted/`::` member chains are handled structurally, with a lean lexical fallback for
//! path-less `Generic` inputs and unsupported extensions.

#![forbid(unsafe_code)]

use crate::ast_synthesis::detect_ast_language_from_path;
use crate::suppression_scan::{
    ScanLanguage, find_rust_raw_string_close, is_rust_lifetime_start, parse_rust_raw_string_open,
};
use ast_grep_core::{Doc, Node};
use ast_grep_language::{Language, SupportLang};
use std::collections::BTreeSet;

const QUERY_RAW_SUBSTRINGS: &[&str] = &[
    "query_raw",
    "queryraw",
    "$queryraw",
    "raw_sql",
    "rawsql",
    "execute_raw",
    "executeraw",
];

const ENV_PREFIXES: &[&str] = &["env.", "process.env", "std::env", "os.environ", "os.getenv"];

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

fn is_string_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "byte_string_literal"
            | "raw_byte_string_literal"
            | "c_string_literal"
            | "raw_c_string_literal"
            | "template_string"
            | "interpreted_string_literal"
    )
}

fn is_numeric_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "number"
            | "integer"
            | "float"
            | "integer_literal"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
    )
}

fn is_chain_leaf_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "property_identifier"
            | "private_property_identifier"
            | "field_identifier"
            | "type_identifier"
            | "package_identifier"
            | "this"
            | "self"
            | "super"
            | "crate"
            | "metavariable"
    )
}

#[derive(Default)]
struct TokenAcc {
    tokens: Vec<String>,
    classes: BTreeSet<String>,
}

impl TokenAcc {
    fn push_class(&mut self, cls: &str) {
        let s = cls.to_string();
        self.classes.insert(s.clone());
        self.tokens.push(s);
    }

    fn emit_string(&mut self, inner: &str, has_template_interp: bool) {
        if string_literal_looks_like_raw_sql(inner) {
            self.push_class("DANGEROUS_SINK:sql.*");
            if has_template_interp {
                self.push_class("DANGEROUS_SINK:sql.template_interp");
            }
        } else {
            self.tokens.push("$STR".to_string());
        }
    }

    fn emit_ident(&mut self, raw_ident: &str) {
        let sink_classes = classify_chain_taint_or_sink(raw_ident);
        if !sink_classes.is_empty() {
            for &cls in sink_classes {
                self.push_class(cls);
            }
        } else if is_keyword(raw_ident) {
            self.tokens.push(raw_ident.to_string());
        } else {
            let depth = raw_ident.matches('.').count() + raw_ident.matches("::").count();
            let mut chain_norm = String::from("$ID");
            for _ in 0..depth.min(3) {
                chain_norm.push_str(".$ID");
            }
            self.tokens.push(chain_norm);
        }
    }
}

fn classify_chain_taint_or_sink(chain: &str) -> &'static [&'static str] {
    let lower = chain.to_ascii_lowercase();
    if lower.starts_with("ctx.request.") || lower == "ctx.request" {
        return &["TAINT_SOURCE:ctx.request.*"];
    }
    if lower.starts_with("req.") || lower.starts_with("request.") {
        return &["TAINT_SOURCE:req.*"];
    }
    if ENV_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return &["TAINT_SOURCE:env.*"];
    }
    if lower == "eval" || lower.ends_with(".eval") {
        return &["DANGEROUS_SINK:eval"];
    }
    if QUERY_RAW_SUBSTRINGS.iter().any(|s| lower.contains(s)) {
        return &["DANGEROUS_SINK:query_raw"];
    }
    if lower.starts_with("sql.") || lower.starts_with("sql::") {
        return &["DANGEROUS_SINK:sql.*", "DANGEROUS_SINK:sql.api"];
    }
    if matches!(lower.as_str(), "exec" | "execsync" | "os.system")
        || lower.starts_with("exec.")
        || lower.starts_with("exec::")
        || lower.ends_with(".exec")
        || lower.ends_with(".execsync")
        || lower.starts_with("child_process.exec")
        || lower.starts_with("subprocess.")
    {
        return &["DANGEROUS_SINK:exec.*"];
    }
    &[]
}

fn string_literal_looks_like_raw_sql(lit_inner: &str) -> bool {
    let mut norm = String::with_capacity(lit_inner.len() + 2);
    norm.push(' ');
    for part in lit_inner.split_whitespace() {
        norm.push_str(&part.to_ascii_uppercase());
        norm.push(' ');
    }
    (norm.contains("SELECT ") && norm.contains(" FROM "))
        || norm.contains("INSERT INTO ")
        || (norm.contains("UPDATE ") && norm.contains(" SET "))
        || norm.contains("DELETE FROM ")
        || norm.contains("DROP TABLE ")
}

/// Return `true` iff `file_path` has an extension for a language that uses unquoted `#...\n`
/// line comments (Python, Ruby, Shell, YAML, TOML). Never true for Rust, JS/TS, C/C++, Go, Java.
pub fn is_hash_comment_language_path(file_path: &str) -> bool {
    matches!(
        ScanLanguage::from_path(file_path),
        ScanLanguage::Python | ScanLanguage::HashComment
    ) || std::path::Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "pyw" | "rake" | "gemspec" | "ksh" | "fish"
            )
        })
}

// ============================================================================
// Tree-Sitter CST Tokenizer (Rust, TypeScript, Tsx, JavaScript, Python, Go)
// ============================================================================

fn support_lang_for_path(file_path: &str) -> Option<SupportLang> {
    detect_ast_language_from_path(file_path).or_else(|| {
        file_path
            .to_ascii_lowercase()
            .ends_with(".pyw")
            .then_some(SupportLang::Python)
    })
}

pub(super) fn try_strip_string_delimiters(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let rest = trimmed.trim_start_matches(|c: char| {
        matches!(c.to_ascii_lowercase(), 'r' | 'b' | 'c' | 'f' | 'u')
    });
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if hashes > 0 && rest.as_bytes().get(hashes) == Some(&b'"') {
        let end = rest.len().checked_sub(hashes + 1)?;
        if end > hashes
            && rest.as_bytes().get(end) == Some(&b'"')
            && rest.as_bytes()[end + 1..].iter().all(|&b| b == b'#')
        {
            return rest.get(hashes + 1..end);
        }
        return None;
    }
    for delim in ["\"\"\"", "'''", "\"", "'", "`"] {
        if let Some(inner) = rest.strip_prefix(delim).and_then(|s| s.strip_suffix(delim)) {
            return Some(inner);
        }
    }
    None
}

fn strip_string_delimiters(raw: &str) -> &str {
    try_strip_string_delimiters(raw).unwrap_or(raw)
}

fn subtree_has_kind<D: Doc>(node: &Node<'_, D>, target: &str) -> bool {
    node.kind() == target
        || node
            .children()
            .any(|child| subtree_has_kind(&child, target))
}

fn extract_pure_member_chain<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let (lhs, sep, rhs) = match node.kind().as_ref() {
        "member_expression" => (node.field("object")?, ".", node.field("property")?),
        "field_expression" => (node.field("value")?, ".", node.field("field")?),
        "scoped_identifier" | "scoped_type_identifier" => {
            (node.field("path")?, "::", node.field("name")?)
        }
        "attribute" => (node.field("object")?, ".", node.field("attribute")?),
        "selector_expression" => (node.field("operand")?, ".", node.field("field")?),
        _ => return None,
    };
    if !is_chain_leaf_kind(&rhs.kind()) {
        return None;
    }
    let lhs_str = if is_chain_leaf_kind(&lhs.kind()) {
        lhs.text().trim().to_string()
    } else {
        extract_pure_member_chain(&lhs)?
    };
    Some(format!("{lhs_str}{sep}{}", rhs.text().trim()))
}

fn walk_interpolation_subtrees<D: Doc>(
    node: &Node<'_, D>,
    target_kind: &str,
    lang: SupportLang,
    acc: &mut TokenAcc,
) {
    for child in node.children() {
        if child.kind() == target_kind {
            walk_cst_node(&child, lang, acc);
        } else {
            walk_interpolation_subtrees(&child, target_kind, lang, acc);
        }
    }
}

fn walk_cst_node<D: Doc>(node: &Node<'_, D>, lang: SupportLang, acc: &mut TokenAcc) {
    let kind = node.kind();
    match kind.as_ref() {
        "comment" | "line_comment" | "block_comment" => return,
        "char_literal" | "byte_literal" | "rune_literal" => {
            acc.tokens.push("$STR".to_string());
            return;
        }
        "lifetime" if lang == SupportLang::Rust => {
            acc.tokens.push("'lifetime".to_string());
            return;
        }
        "label" | "loop_label" if lang == SupportLang::Rust && node.text().starts_with('\'') => {
            acc.tokens.push("'lifetime".to_string());
            return;
        }
        k if is_string_node_kind(k) => {
            let raw = node.text();
            let interp_kind = match lang {
                SupportLang::TypeScript | SupportLang::Tsx | SupportLang::JavaScript
                    if k == "template_string" =>
                {
                    Some("template_substitution")
                }
                SupportLang::Python => Some("interpolation"),
                _ => None,
            };
            let active_interp = interp_kind.filter(|tk| subtree_has_kind(node, tk));
            acc.emit_string(strip_string_delimiters(&raw), active_interp.is_some());
            if let Some(tk) = active_interp {
                walk_interpolation_subtrees(node, tk, lang, acc);
            }
            return;
        }
        k if is_numeric_node_kind(k) => {
            acc.tokens.push("$NUM".to_string());
            return;
        }
        _ => {}
    }
    if let Some(chain) = extract_pure_member_chain(node) {
        acc.emit_ident(&chain);
        return;
    }
    if node.children().next().is_some() {
        for child in node.children() {
            walk_cst_node(&child, lang, acc);
        }
        return;
    }
    let raw = node.text();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if kind == "ERROR" {
        let fb_lang = match lang {
            SupportLang::Rust => ScanLanguage::Rust,
            SupportLang::Python => ScanLanguage::Python,
            SupportLang::Go => ScanLanguage::Go,
            _ => ScanLanguage::JsTs,
        };
        lex_generic_fallback_into(trimmed, fb_lang, acc);
    } else if is_ident_cont_at(trimmed, 0, true) {
        acc.emit_ident(trimmed);
    } else {
        acc.tokens.push(trimmed.to_string());
    }
}

pub(super) fn normalize_ast_tokens_from_cst_node<D: Doc>(
    node: &Node<'_, D>,
    lang: SupportLang,
) -> (Vec<String>, BTreeSet<String>) {
    let mut acc = TokenAcc::default();
    walk_cst_node(node, lang, &mut acc);
    (acc.tokens, acc.classes)
}

// ============================================================================
// Lean Generic Lexical Fallback (path-less `Generic` & unsupported extensions)
// ============================================================================

fn step_quoted_byte(raw_code: &str, i: usize) -> usize {
    let next_len = |idx: usize| {
        raw_code
            .get(idx..)
            .and_then(|s| s.chars().next())
            .map_or(0, char::len_utf8)
    };
    if raw_code.as_bytes().get(i) == Some(&b'\\') {
        1 + next_len(i + 1)
    } else {
        next_len(i).max(1)
    }
}

fn is_ident_cont_at(raw_code: &str, idx: usize, allow_dollar: bool) -> bool {
    raw_code
        .get(idx..)
        .and_then(|s| s.chars().next())
        .is_some_and(|n| n.is_alphabetic() || n == '_' || (allow_dollar && n == '$'))
}

fn scan_generic_lifetime_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let rest = bytes.get(pos + 1..)?;
    if !rest
        .first()
        .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_')
    {
        return None;
    }
    let len = rest
        .iter()
        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || **c == b'_')
        .count();
    let j = pos + 1 + len;
    if bytes.get(j) == Some(&b'\'') {
        return None;
    }
    let prev = bytes[..pos].trim_ascii_end();
    if prev.ends_with(b"+") {
        let next = bytes[j..]
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace());
        return matches!(
            next,
            Some(b'>' | b'+' | b',' | b')' | b'{' | b';' | b'=' | b']')
        )
        .then_some(j);
    }
    let after_lifetime_colon = prev
        .strip_suffix(b":")
        .map(|p| p.trim_ascii_end())
        .is_some_and(|b| {
            let s = b
                .iter()
                .rposition(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                .map_or(0, |x| x + 1);
            s > 0 && s < b.len() && b[s - 1] == b'\''
        });
    (after_lifetime_colon || is_rust_lifetime_start(bytes, pos)).then_some(j)
}

fn lex_generic_fallback_into(raw_code: &str, lang: ScanLanguage, acc: &mut TokenAcc) {
    let bytes = raw_code.as_bytes();
    let mut i = 0usize;
    let strip_hash = matches!(lang, ScanLanguage::Python | ScanLanguage::HashComment);
    let strip_slash = !matches!(
        lang,
        ScanLanguage::Python | ScanLanguage::HashComment | ScanLanguage::SqlDash
    );
    let allow_lifetime = matches!(lang, ScanLanguage::Rust | ScanLanguage::Generic);

    while let Some(ch_cur) = raw_code[i..].chars().next() {
        if ch_cur.is_whitespace() || ch_cur == '\u{feff}' {
            i += ch_cur.len_utf8();
            continue;
        }
        let b = bytes[i];
        if (strip_hash && b == b'#')
            || (strip_slash && bytes[i..].starts_with(b"//"))
            || (lang == ScanLanguage::SqlDash && bytes[i..].starts_with(b"--"))
        {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if strip_slash && bytes[i..].starts_with(b"/*") {
            i += 2;
            while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if allow_lifetime
            && let Some((hashes, content_start)) = parse_rust_raw_string_open(bytes, i)
            && hashes > 0
        {
            let (inner_end, next_idx) =
                match find_rust_raw_string_close(bytes, content_start, hashes) {
                    Some(end) => (end - hashes - 1, end),
                    None => (bytes.len(), bytes.len()),
                };
            acc.emit_string(&raw_code[content_start..inner_end], false);
            i = next_idx;
            continue;
        }
        if allow_lifetime
            && b == b'\''
            && let Some(end_idx) = scan_generic_lifetime_end(bytes, i)
        {
            acc.tokens.push("'lifetime".to_string());
            i = end_idx;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let triple = matches!(b, b'"' | b'\'') && bytes[i..].starts_with(&[b, b, b]);
            let delim_len = if triple { 3 } else { 1 };
            let start = i + delim_len;
            i = start;
            let mut has_interp = false;
            while i < bytes.len() && !bytes[i..].starts_with(&[b, b, b][..delim_len]) {
                if !triple && b == b'`' && bytes[i..].starts_with(b"${") {
                    has_interp = true;
                }
                i += step_quoted_byte(raw_code, i);
            }
            acc.emit_string(&raw_code[start..i.min(bytes.len())], has_interp);
            i = (i + delim_len).min(bytes.len());
            continue;
        }
        if b.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            acc.tokens.push("$NUM".to_string());
            continue;
        }
        if ch_cur.is_alphabetic() || ch_cur == '_' || ch_cur == '$' {
            let start = i;
            while let Some(c) = raw_code[i..].chars().next() {
                if c.is_alphanumeric() || c == '_' || c == '$' {
                    i += c.len_utf8();
                } else if c == '.' && is_ident_cont_at(raw_code, i + 1, true) {
                    i += 1;
                } else if c == ':'
                    && bytes.get(i + 1) == Some(&b':')
                    && is_ident_cont_at(raw_code, i + 2, false)
                {
                    i += 2;
                } else {
                    break;
                }
            }
            acc.emit_ident(&raw_code[start..i]);
            continue;
        }
        if let Some(pair) = bytes.get(i..i + 2)
            && matches!(
                pair,
                b"==" | b"!=" | b"<=" | b">=" | b"=>" | b"&&" | b"||" | b"->"
            )
            && let Ok(op) = std::str::from_utf8(pair)
        {
            acc.tokens.push(op.to_string());
            i += 2;
            continue;
        }
        acc.tokens.push(ch_cur.to_string());
        i += ch_cur.len_utf8();
    }
}

/// Normalize a function body's lexical stream while preserving **taint source** (`req.*`,
/// `ctx.request.*`, `env.*`) and **dangerous sink** (`sql.*`, `exec.*`, `eval`, `query_raw`)
/// class tokens (`Rule 3`), without stripping `#` comments.
pub fn normalize_ast_tokens_preserving_taint_sinks(
    raw_code: &str,
) -> (Vec<String>, BTreeSet<String>) {
    let mut acc = TokenAcc::default();
    lex_generic_fallback_into(raw_code, ScanLanguage::Generic, &mut acc);
    (acc.tokens, acc.classes)
}

/// Language-aware variant of [`normalize_ast_tokens_preserving_taint_sinks`] using a tree-sitter
/// CST walk for supported languages (`Rust`, `TypeScript`, `Tsx`, `JavaScript`, `Python`, `Go`)
/// and a lean [`ScanLanguage`] lexical fallback for other extensions.
pub fn normalize_ast_tokens_preserving_taint_sinks_for_path(
    file_path: &str,
    raw_code: &str,
) -> (Vec<String>, BTreeSet<String>) {
    if let Some(lang) = support_lang_for_path(file_path) {
        let grep = lang.ast_grep(raw_code);
        return normalize_ast_tokens_from_cst_node(&grep.root(), lang);
    }
    let fallback_lang = match ScanLanguage::from_path(file_path) {
        ScanLanguage::Generic if is_hash_comment_language_path(file_path) => {
            ScanLanguage::HashComment
        }
        other => other,
    };
    let mut acc = TokenAcc::default();
    lex_generic_fallback_into(raw_code, fallback_lang, &mut acc);
    (acc.tokens, acc.classes)
}
