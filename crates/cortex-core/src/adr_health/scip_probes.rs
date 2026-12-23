//! Polyglot normative backticked SCIP symbol probe extraction for `adr_health` and Steelman
//! drift auditing (`Owner::member`, `Owner.member`, `path/to/file.ext::Symbol`, and file-paired
//! call-form `fn_name()`).

#![forbid(unsafe_code)]

use super::citations::{
    extract_anchored_file_citation_with_dirs, for_each_inline_backtick_span,
    is_polyglot_file_extension,
};
use crate::adr_registry::is_valid_adr_uid;
use crate::scip_query::analyze_code_search_query;
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SymbolProbe {
    /// Qualified `Owner::member` or `Owner.member` (only verified if `owner` is workspace-defined).
    Qualified {
        display: String,
        owner_lower: String,
        member_lower: String,
        has_outer_path_prefix: bool,
    },
    /// Explicitly file-anchored `path/to/file.ext::Symbol` or `path/to/file.ext::Owner::member`.
    FileAnchored {
        display: String,
        file_path: String,
        owner_lower: Option<String>,
        ident_lower: String,
    },
    /// File-paired call-form function identifier (`fn_name()`).
    Direct { display: String, ident_lower: String },
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_all_caps_or_uid(s: &str) -> bool {
    if is_valid_adr_uid(s) && s.contains('-') {
        return true;
    }
    let has_alpha = s.chars().any(|c| c.is_ascii_alphabetic());
    has_alpha && !s.chars().any(|c| c.is_ascii_lowercase())
}

fn is_snake_or_camel_callable(ident: &str) -> bool {
    if ident.len() < 6 || is_all_caps_or_uid(ident) || !is_valid_ident(ident) {
        return false;
    }
    let has_lower = ident.chars().any(|c| c.is_ascii_lowercase());
    if !has_lower {
        return false;
    }
    if ident.contains('_') {
        return !ident.starts_with('_') && !ident.ends_with('_');
    }
    // Lowercase-leading camelCase (`verifySession`, `globMatchesPath`).
    ident.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && ident.chars().skip(1).any(|c| c.is_ascii_uppercase())
}

fn strip_call_parens(span: &str) -> (&str, bool) {
    let trimmed = span.trim();
    if let Some(open) = trimmed.find('(')
        && trimmed.ends_with(')')
    {
        // Reject whitespace before `(` (prose parentheticals like `token (deprecated)`) and
        // compound expressions (`foo() && bar()`) where parens close before end-of-span.
        let callee = &trimmed[..open];
        if !callee.is_empty() && !callee.chars().any(char::is_whitespace) {
            let mut depth = 0usize;
            for (idx, b) in trimmed.as_bytes().iter().enumerate().skip(open) {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return if idx + 1 == trimmed.len() {
                                (callee, true)
                            } else {
                                (trimmed, false)
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (trimmed, false)
}

fn strip_balanced_generics(seg: &str) -> Option<&str> {
    let Some(open) = seg.find('<') else {
        return Some(seg);
    };
    if !seg.ends_with('>') {
        return None;
    }
    let mut depth = 0usize;
    for (idx, b) in seg.as_bytes().iter().enumerate().skip(open) {
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + 1 != seg.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(&seg[..open])
}

fn parse_file_anchored_symbol(sym_clean: &str) -> Option<(Option<String>, &str)> {
    if sym_clean.is_empty()
        || sym_clean.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | '"' | '\'' | '[' | ']' | '{' | '}' | '=' | '$' | ';'
                )
        })
    {
        return None;
    }
    if sym_clean.contains("::") {
        let segs: Vec<&str> = sym_clean.split("::").collect();
        let leaf = *segs.last()?;
        if !is_valid_ident(leaf) || leaf.len() < 4 || is_all_caps_or_uid(leaf) {
            return None;
        }
        let mut last_owner: Option<String> = None;
        for &seg in &segs[..segs.len() - 1] {
            let base = strip_balanced_generics(seg)?;
            if !is_valid_ident(base) || base.len() < 2 {
                return None;
            }
            last_owner = Some(base.to_ascii_lowercase());
        }
        return Some((last_owner, leaf));
    }
    if let Some((lhs, rhs)) = sym_clean.rsplit_once('.') {
        let base_owner = strip_balanced_generics(lhs.rsplit('.').next().unwrap_or(lhs))?;
        let owner_pascal = base_owner
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase())
            && base_owner.chars().any(|c| c.is_ascii_lowercase());
        if owner_pascal
            && !is_polyglot_file_extension(rhs)
            && is_valid_ident(base_owner)
            && is_valid_ident(rhs)
            && base_owner.len() >= 2
            && rhs.len() >= 4
            && !is_all_caps_or_uid(rhs)
        {
            return Some((Some(base_owner.to_ascii_lowercase()), rhs));
        }
        return None;
    }
    if is_valid_ident(sym_clean) && sym_clean.len() >= 4 && !is_all_caps_or_uid(sym_clean) {
        return Some((None, sym_clean));
    }
    None
}

pub(super) fn extract_symbol_probes_from_line_with_dirs(
    line: &str,
    tracked_top_dirs: &HashSet<String>,
    tracked_dirs: &HashSet<String>,
    out: &mut BTreeSet<SymbolProbe>,
) {
    let mut spans: Vec<&str> = Vec::new();
    for_each_inline_backtick_span(line, |s| spans.push(s));
    let mut has_verified_file_on_line = false;

    for &raw_span in &spans {
        let trimmed = raw_span.trim();
        if trimmed.is_empty() || trimmed.len() > 160 {
            continue;
        }
        // Check `path/to/file.ext::SymbolName`, `::Owner::member`, or `::Class.method` syntax first.
        if let Some((path_part, sym_part)) = trimmed.split_once("::")
            && path_part.contains('/')
            && let Some(norm_path) =
                extract_anchored_file_citation_with_dirs(path_part, tracked_top_dirs, tracked_dirs)
        {
            has_verified_file_on_line = true;
            let (sym_clean, _) = strip_call_parens(sym_part);
            if let Some((owner_lower, leaf)) = parse_file_anchored_symbol(sym_clean) {
                out.insert(SymbolProbe::FileAnchored {
                    display: format!("{norm_path}::{sym_clean}"),
                    file_path: norm_path,
                    owner_lower,
                    ident_lower: leaf.to_ascii_lowercase(),
                });
            }
            continue;
        }
        if extract_anchored_file_citation_with_dirs(trimmed, tracked_top_dirs, tracked_dirs)
            .is_some()
        {
            has_verified_file_on_line = true;
            continue;
        }
        // Skip paths, flags, attributes, YAML key-values, quotes, and multi-word prose/CLI commands.
        let (core, is_call) = strip_call_parens(trimmed);
        if core.contains('/')
            || core.contains('\\')
            || core.starts_with('-')
            || core.starts_with('#')
            || core.starts_with('@')
            || core.chars().any(|c| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | '<' | '>' | '[' | ']' | '{' | '}' | '=' | '$' | ';'
                    )
            })
        {
            continue;
        }

        // Analyze shape via `scip_query::analyze_code_search_query`.
        let spec = analyze_code_search_query(core, &[]);
        if spec.code_shaped_cores.is_empty()
            && spec.explicit_code_idents.is_empty()
            && spec.camel_code_idents.is_empty()
        {
            continue;
        }

        // 1. Qualified `Owner::member` (Rust/C++) or `Owner.member` (TS/JS/Java/Py/Go/C#).
        if let Some((lhs, rhs)) = core.rsplit_once("::") {
            let has_outer_path_prefix = lhs.contains("::");
            let owner = lhs.rsplit("::").next().unwrap_or(lhs);
            if is_valid_ident(owner)
                && is_valid_ident(rhs)
                && owner.len() >= 3
                && rhs.len() >= 4
                && !is_all_caps_or_uid(rhs)
            {
                out.insert(SymbolProbe::Qualified {
                    display: format!("{owner}::{rhs}"),
                    owner_lower: owner.to_ascii_lowercase(),
                    member_lower: rhs.to_ascii_lowercase(),
                    has_outer_path_prefix,
                });
            }
            continue;
        }
        if let Some((lhs, rhs)) = core.rsplit_once('.') {
            let has_outer_path_prefix = lhs.contains('.');
            let owner = lhs.rsplit('.').next().unwrap_or(lhs);
            // Require a PascalCase Type/Class owner (excluding lowercase local receivers like
            // `body.trim()` or `meta.is_file()`) and exclude filenames like `Cargo.toml`.
            let owner_pascal = owner.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && owner.chars().any(|c| c.is_ascii_lowercase());
            if owner_pascal
                && !is_polyglot_file_extension(rhs)
                && is_valid_ident(owner)
                && is_valid_ident(rhs)
                && owner.len() >= 3
                && rhs.len() >= 4
                && !is_all_caps_or_uid(rhs)
            {
                out.insert(SymbolProbe::Qualified {
                    display: format!("{owner}.{rhs}"),
                    owner_lower: owner.to_ascii_lowercase(),
                    member_lower: rhs.to_ascii_lowercase(),
                    has_outer_path_prefix,
                });
            }
            continue;
        }

        // 2. File-paired call-form function (`fn_name(...)` on a line that cites a verified
        // workspace file). Unanchored standalone calls (`starts_with()`, `current_dir()`) and
        // bare non-call prose/config tokens (`cloud_llm`, `denyWrite`) are skipped to avoid
        // stdlib and schema-value false positives.
        if has_verified_file_on_line && is_call && is_snake_or_camel_callable(core) {
            out.insert(SymbolProbe::Direct {
                display: format!("{core}()"),
                ident_lower: core.to_ascii_lowercase(),
            });
        }
    }
}
