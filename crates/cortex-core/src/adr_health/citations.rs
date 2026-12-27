//! Polyglot normative decision-section backticked file-citation extractor and verifier.

#![forbid(unsafe_code)]

use super::workspace_files::{
    WorkspaceContext, path_is_secret_or_git, regular_file_exists_under_ws_nofollow,
};
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_ADR_BROKEN_FILE_CITATION, ParsedLocalAdr,
    is_strict_normative_decision_heading,
};
use crate::bpe_budget::is_markdown_table_or_rule;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

const MAX_BROKEN_CITATIONS_REPORTED: usize = 10;

/// JS/TS module extensions eligible for `<stem>.<ext>` -> `<stem>/index.<ext>` split resolution.
const JS_TS_MODULE_EXTENSIONS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Canonical polyglot code, config, schema, and documentation extensions.
const POLYGLOT_FILE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt",
    "kts", "scala", "cs", "fs", "rb", "php", "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "swift",
    "m", "mm", "zig", "nim", "ex", "exs", "erl", "hs", "ml", "mli", "lua", "r", "jl", "dart",
    "vue", "svelte", "astro", "sql", "proto", "graphql", "gql", "avsc", "thrift", "tf", "tfvars",
    "hcl", "yaml", "yml", "toml", "json", "jsonc", "xml", "ini", "cfg", "conf", "sh", "bash",
    "zsh", "ps1", "sb", "md", "mdx", "mdc", "html", "css", "scss", "less", "lock",
];

const EXTENSIONLESS_REPO_FILENAMES: &[&str] = &[
    "Dockerfile",
    "Makefile",
    "BUILD",
    "WORKSPACE",
    "Justfile",
    "Gemfile",
    "Procfile",
];

/// Mode-optional singleton CORTEX governance manifests whose absence is a valid operational
/// state (solo repository, zero lifecycle overrides, zero external ADR imports, zero installed
/// rule packs, or unbootstrapped template lockfile).
const OPTIONAL_CORTEX_GOVERNANCE_ARTIFACTS: &[&str] = &[
    "_genesis/maintainers.toml",
    "_cortex/adr_lifecycle.json",
    "_cortex/adr.lock",
    "_cortex/pack-receipt.json",
    ".cortex/managed.lock.json",
];

/// Return `true` when `norm` matches a canonical mode-optional singleton CORTEX governance
/// manifest (ASCII case-insensitive).
pub(crate) fn is_optional_cortex_governance_artifact(norm: &str) -> bool {
    OPTIONAL_CORTEX_GOVERNANCE_ARTIFACTS
        .iter()
        .any(|artifact| norm.eq_ignore_ascii_case(artifact))
}

/// Return `true` when `ext` matches a known polyglot source/config/doc file extension.
pub(crate) fn is_polyglot_file_extension(ext: &str) -> bool {
    POLYGLOT_FILE_EXTENSIONS
        .iter()
        .any(|e| e.eq_ignore_ascii_case(ext))
}

fn fence_marker(trimmed: &str) -> Option<(u8, usize)> {
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = bytes.iter().take_while(|&&b| b == first).count();
    if len < 3 {
        return None;
    }
    // CommonMark §4.5: backtick code fence info strings cannot contain backticks (prevents
    // line-leading inline code spans such as ```foo.rs``` from opening an unclosed fence).
    if first == b'`' && trimmed[len..].contains('`') {
        return None;
    }
    Some((first, len))
}

/// Extract non-fence, non-table lines strictly inside normative decision sections.
pub(crate) fn extract_decision_lines(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_decision = false;
    let mut open_fence: Option<(u8, usize)> = None;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => open_fence = Some((ch, len)),
                Some((open_ch, open_len))
                    if open_ch == ch
                        && len >= open_len
                        && trimmed[len..].trim().is_empty() =>
                {
                    open_fence = None;
                }
                Some(_) => {}
            }
            continue;
        }
        if open_fence.is_some() {
            continue;
        }
        if trimmed.starts_with("## ") {
            in_decision = is_strict_normative_decision_heading(trimmed);
            continue;
        }
        if !in_decision || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
            continue;
        }
        out.push(raw_line);
    }
    out
}

/// Extract all non-fence, non-table lines across an entire ADR Markdown body (used in vanilla mode).
pub(crate) fn extract_all_body_non_fenced_lines(body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut open_fence: Option<(u8, usize)> = None;

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => open_fence = Some((ch, len)),
                Some((open_ch, open_len))
                    if open_ch == ch
                        && len >= open_len
                        && trimmed[len..].trim().is_empty() =>
                {
                    open_fence = None;
                }
                Some(_) => {}
            }
            continue;
        }
        if open_fence.is_some() || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
            continue;
        }
        out.push(raw_line);
    }
    out
}

/// Invoke `f` for every closed inline backtick code span on `line`.
pub(crate) fn for_each_inline_backtick_span<'a>(line: &'a str, mut f: impl FnMut(&'a str)) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && bytes[i] == b'`' {
            i += 1;
        }
        let run_len = i - run_start;
        let mut scan = i;
        let mut closed = None;
        while scan < bytes.len() {
            if bytes[scan] == b'`' {
                let cstart = scan;
                while scan < bytes.len() && bytes[scan] == b'`' {
                    scan += 1;
                }
                if scan - cstart == run_len {
                    closed = Some((cstart, scan));
                    break;
                }
            } else {
                scan += 1;
            }
        }
        if let Some((cstart, cend)) = closed {
            f(&line[i..cstart]);
            i = cend;
        } else {
            break;
        }
    }
}

fn strip_line_col_anchor(raw: &str) -> &str {
    let mut s = raw;
    if let Some((base, anchor)) = s.rsplit_once('#')
        && !base.is_empty()
        && let Some(rest) = anchor.strip_prefix('L')
    {
        let valid = match rest.split_once("-L") {
            Some((a, b)) => {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().all(|x| x.is_ascii_digit())
                    && b.bytes().all(|x| x.is_ascii_digit())
            }
            None => !rest.is_empty() && rest.bytes().all(|x| x.is_ascii_digit()),
        };
        if valid {
            s = base;
        }
    }
    for _ in 0..2 {
        if let Some((base, num)) = s.rsplit_once(':')
            && !base.is_empty()
            && !base.ends_with(':')
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            s = base;
        } else {
            break;
        }
    }
    s
}

fn has_recognized_file_name(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    if leaf.is_empty() || leaf.starts_with('.') && !leaf[1..].contains('.') {
        return false;
    }
    if EXTENSIONLESS_REPO_FILENAMES.contains(&leaf) {
        return true;
    }
    leaf.rsplit_once('.')
        .is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && POLYGLOT_FILE_EXTENSIONS
                    .iter()
                    .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

fn contains_placeholder_marker(path: &str) -> bool {
    let upper = path.to_ascii_uppercase();
    upper.contains("XXXX")
        || upper.contains("YYYY")
        || upper.contains("NNNN")
        || upper.contains("6HEX")
        || path.contains("...")
}

/// Normalize and filter a single inline backtick span to an anchored candidate workspace path
/// against precomputed tracked top-level and parent directories.
pub(crate) fn extract_anchored_file_citation_with_dirs(
    raw_span: &str,
    tracked_top_dirs: &HashSet<String>,
    tracked_dirs: &HashSet<String>,
) -> Option<String> {
    let trimmed = raw_span.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let stripped = strip_line_col_anchor(trimmed);
    let mut norm = stripped;
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest;
    }
    let norm = norm.trim_end_matches('/');
    if !norm.contains('/')
        || norm.starts_with('/')
        || norm.starts_with('~')
        || norm.starts_with('-')
        || norm.contains("//")
        || norm.contains("://")
        || norm.contains('\\')
        || norm.contains("..")
        || norm.split('/').any(|s| s == ".")
        || norm
            .chars()
            .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '<' | '>' | '$' | '|' | ';' | '"' | '\''))
        || contains_placeholder_marker(norm)
    {
        return None;
    }
    if !has_recognized_file_name(norm) {
        return None;
    }
    // Secret & `.git` exclusion strictly before any workspace/FS lookup.
    if path_is_secret_or_git(norm) || is_optional_cortex_governance_artifact(norm) {
        return None;
    }
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return None;
    }
    let top = segs[0];
    if !tracked_top_dirs.contains(top) {
        return None;
    }
    let parent_dir = norm.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    if segs.len() < 3 && !tracked_dirs.contains(parent_dir) {
        return None;
    }
    Some(norm.to_string())
}

/// Normalize and filter a single inline backtick span to an anchored candidate workspace path.
pub(crate) fn extract_anchored_file_citation(
    raw_span: &str,
    ws_ctx: &WorkspaceContext,
) -> Option<String> {
    extract_anchored_file_citation_with_dirs(
        raw_span,
        &ws_ctx.tracked_top_dirs,
        &ws_ctx.tracked_dirs,
    )
}

/// Generate candidate polyglot module-directory entrypoints for a single-file module path:
/// - `<stem>.rs` -> `<stem>/mod.rs` (excluding `mod.rs`, `lib.rs`, `main.rs`, `build.rs`)
/// - `<stem>.py` -> `<stem>/__init__.py` (excluding `__init__.py`, `__main__.py`)
/// - `<stem>.{ts,tsx,mts,cts,js,jsx,mjs,cjs}` -> `<stem>/index.{ts,tsx,mts,cts,js,jsx,mjs,cjs}`
///   (prioritizing the same extension first; excluding `index.*` and `.d.{ts,mts,cts}`).
pub(crate) fn module_split_candidates(rel_path: &str) -> Vec<String> {
    let norm = rel_path.trim().replace('\\', "/");
    let mut clean = norm.as_str();
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest;
    }
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.ends_with('/')
        || clean.contains("//")
        || clean
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || path_is_secret_or_git(clean)
    {
        return Vec::new();
    }
    let (dir_prefix, leaf) = match clean.rsplit_once('/') {
        Some((d, l)) => (Some(d), l),
        None => (None, clean),
    };
    let Some((stem, ext)) = leaf.rsplit_once('.') else {
        return Vec::new();
    };
    if stem.is_empty() || stem.starts_with('.') {
        return Vec::new();
    }
    let stem_lower = stem.to_ascii_lowercase();
    let ext_lower = ext.to_ascii_lowercase();
    let make_path = |entry_leaf: &str| match dir_prefix {
        Some(d) => format!("{d}/{stem}/{entry_leaf}"),
        None => format!("{stem}/{entry_leaf}"),
    };

    let mut out = Vec::new();
    if ext_lower == "rs" {
        if !stem.contains('.') && !matches!(stem_lower.as_str(), "mod" | "lib" | "main" | "build") {
            out.push(make_path("mod.rs"));
        }
    } else if ext_lower == "py" {
        if !stem.contains('.') && !matches!(stem_lower.as_str(), "__init__" | "__main__") {
            out.push(make_path("__init__.py"));
        }
    } else if JS_TS_MODULE_EXTENSIONS.contains(&ext_lower.as_str())
        && stem_lower != "index"
        && !stem_lower.ends_with(".d")
    {
        out.push(make_path(&format!("index.{ext_lower}")));
        for &alt_ext in JS_TS_MODULE_EXTENSIONS {
            if alt_ext != ext_lower {
                out.push(make_path(&format!("index.{alt_ext}")));
            }
        }
    }
    out.retain(|cand| !path_is_secret_or_git(cand));
    out
}

/// Return `true` when `rel_path` exists directly as a regular `O_NOFOLLOW` file on disk or
/// resolves to an existing polyglot module-directory split entrypoint via `O_NOFOLLOW`.
pub(crate) fn workspace_file_or_module_split_exists(
    rel_path: &str,
    canon_ws_root: &Path,
    expected_euid: u32,
) -> bool {
    if regular_file_exists_under_ws_nofollow(canon_ws_root, rel_path, expected_euid) {
        return true;
    }
    module_split_candidates(rel_path)
        .iter()
        .any(|cand| regular_file_exists_under_ws_nofollow(canon_ws_root, cand, expected_euid))
}

/// Inspect active sealed ADRs for broken backticked file citations in normative decision sections.
pub(crate) fn check_broken_file_citations(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    expected_euid: u32,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for adr in adrs {
        if !adr.is_active_sealed {
            continue;
        }
        let mut broken: BTreeSet<String> = BTreeSet::new();
        for line in extract_decision_lines(&adr.parsed_body) {
            for_each_inline_backtick_span(line, |span| {
                let Some(candidate) = extract_anchored_file_citation(span, ws_ctx) else {
                    return;
                };
                if workspace_file_or_module_split_exists(
                    &candidate,
                    &ws_ctx.canon_ws_root,
                    expected_euid,
                ) {
                    return;
                }
                broken.insert(candidate);
            });
        }
        if !broken.is_empty() {
            let shown: Vec<String> = broken
                .iter()
                .take(MAX_BROKEN_CITATIONS_REPORTED)
                .cloned()
                .collect();
            let extra = broken.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_BROKEN_FILE_CITATION.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "broken file citation(s) in normative decision section: {}{}",
                    shown.join(", "),
                    suffix
                ),
            });
        }
    }
}
