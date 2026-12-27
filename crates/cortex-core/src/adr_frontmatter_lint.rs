//! Shared ADR frontmatter hygiene warnings and epistemic invariant validation
//! (`INVALID_AMENDS_UID`, `SELF_AMENDMENT_FORBIDDEN`, `AMENDS_SUPERSEDES_CONFLICT`)
//! used by both [`crate::adr_registry`] and [`crate::adr_registry_local`].

#![forbid(unsafe_code)]

use crate::adr_health::citations::for_each_inline_backtick_span;
use crate::adr_registry::{
    ADR_WARN_MISSING_SECTION, ADR_WARN_MULTI_PHASE_BLOAT, ADR_WARN_STALE_STATUS_PROSE,
    AdrLintFinding, AdrLintSeverity, MAX_ADR_FILE_BYTES, is_valid_adr_uid,
};
use crate::md_sync::MarkdownFrontmatter;
use crate::schema::{EpistemicStatus, Reversibility};
use std::collections::{BTreeMap, BTreeSet};

/// Blocking lint code emitted when an `amends:` entry fails `^[A-Z][A-Z0-9_-]{1,63}$`.
pub const ADR_ERR_INVALID_AMENDS_UID: &str = "INVALID_AMENDS_UID";

/// Blocking lint code emitted when an ADR lists its own `uid` in `amends:`.
pub const ADR_ERR_SELF_AMENDMENT_FORBIDDEN: &str = "SELF_AMENDMENT_FORBIDDEN";

/// Blocking lint code emitted when the same UID appears in both `amends:` and `supersedes:`.
pub const ADR_ERR_AMENDS_SUPERSEDES_CONFLICT: &str = "AMENDS_SUPERSEDES_CONFLICT";

/// Blocking lint code emitted when a `depends_on:` entry fails `^[A-Z][A-Z0-9_-]{1,63}$`.
pub const ADR_ERR_INVALID_DEPENDS_ON_UID: &str = "INVALID_DEPENDS_ON_UID";

/// Blocking lint code emitted when an ADR lists its own `uid` in `depends_on:`.
pub const ADR_ERR_SELF_DEPENDENCY_FORBIDDEN: &str = "SELF_DEPENDENCY_FORBIDDEN";

/// Blocking lint code emitted when the same UID appears in both `depends_on:` and `supersedes:`.
pub const ADR_ERR_DEPENDS_ON_SUPERSEDES_CONFLICT: &str = "DEPENDS_ON_SUPERSEDES_CONFLICT";

/// Blocking lint code emitted when `depends_on:` declarations form a directed cycle.
pub const ADR_ERR_DEPENDS_ON_CYCLE: &str = "ADR_DEPENDS_ON_CYCLE";

/// Non-blocking lint code emitted when a `PROVISIONAL` ADR exceeds the `8 KiB` core body budget.
pub const ADR_WARN_BODY_SIZE_BLOAT: &str = "ADR_BODY_SIZE_BLOAT";

/// Non-blocking lint code emitted when a `PROVISIONAL` ADR contains heavy fenced code blocks.
pub const ADR_WARN_DRAFT_CODE_BLOCK_BLOAT: &str = "ADR_DRAFT_CODE_BLOCK_BLOAT";

/// Non-blocking lint code emitted when a `PROVISIONAL` ADR enumerates a sprawling file inventory.
pub const ADR_WARN_DRAFT_FILE_INVENTORY_BLOAT: &str = "ADR_DRAFT_FILE_INVENTORY_BLOAT";

/// Non-blocking lint code emitted when an ADR declares an umbrella `amends:` list (`>= 5`).
pub const ADR_WARN_UMBRELLA_AMENDS: &str = "ADR_UMBRELLA_AMENDS_BLOAT";

/// Non-blocking lint code emitted when prior ADR UIDs listed in an amendment table are omitted
/// from YAML frontmatter `amends:` (and `supersedes:`).
pub const ADR_WARN_AMENDS_TABLE_MISMATCH: &str = "ADR_AMENDS_TABLE_MISMATCH";

/// Recommended upper bound (`8 KiB`) for `PROVISIONAL` ADR body bytes excluding YAML frontmatter
/// and `## Steelman Coverage` sections (`ADR-20261226-BA394F`).
pub const RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES: usize = 8 * 1024;

/// Recommended distinct `amends:` target count threshold before emitting an umbrella warning.
pub const RECOMMENDED_MAX_AMENDS_TARGETS: usize = 5;

const MAX_DRAFT_FENCED_BLOCKS_BEFORE_WARN: usize = 2;
const MAX_DRAFT_FENCED_LINES_BEFORE_WARN: usize = 20;
const MAX_DRAFT_FILE_INVENTORY_BULLETS_BEFORE_WARN: usize = 10;
const MAX_MISMATCH_UIDS_REPORTED: usize = 10;

/// Return `true` iff any optional epistemic frontmatter list field (`amends`, `assumptions`,
/// `revisit_if`, `exclude_path_globs`, `verified_by`, `depends_on`) contains at least one trimmed
/// non-empty entry (`ADR-20261222-BD73E9` §2.3, `ADR-20261226-BA394F`).
pub fn has_any_epistemic_frontmatter_field(fm: &MarkdownFrontmatter) -> bool {
    [
        &fm.amends,
        &fm.assumptions,
        &fm.revisit_if,
        &fm.exclude_path_globs,
        &fm.verified_by,
        &fm.depends_on,
    ]
    .iter()
    .any(|list| list.iter().any(|s| !s.trim().is_empty()))
}

fn validate_depends_on_invariants(
    fm: &MarkdownFrontmatter,
    own_lower: Option<&str>,
    sup_lower: &BTreeSet<String>,
    source_hint: &str,
    findings: &mut Vec<AdrLintFinding>,
) {
    for raw in &fm.depends_on {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        if !is_valid_adr_uid(target) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_INVALID_DEPENDS_ON_UID.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: invalid `depends_on` target UID `{target}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                ),
                line: Some(1),
            });
            continue;
        }
        let target_lower = target.to_ascii_lowercase();
        if own_lower == Some(target_lower.as_str()) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_SELF_DEPENDENCY_FORBIDDEN.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: ADR `{target}` cannot depend on itself (`depends_on` contains own `uid`)"
                ),
                line: Some(1),
            });
        }
        if sup_lower.contains(&target_lower) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_DEPENDS_ON_SUPERSEDES_CONFLICT.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: `{target}` appears in both `depends_on` and `supersedes` (`depends_on` and `supersedes` must be disjoint)"
                ),
                line: Some(1),
            });
        }
    }
}

/// Detect directed `depends_on:` cycles across a set of `(uid, source_hint, depends_on_targets)`
/// entries using deterministic 3-color DFS. Returns deduplicated `(uid, source_hint, cycle_chain)`
/// tuples (e.g. `["ADR-A", "ADR-B", "ADR-A"]`), ignoring self-loops (handled by
/// [`ADR_ERR_SELF_DEPENDENCY_FORBIDDEN`]).
pub fn detect_depends_on_cycles(
    entries: &[(String, String, Vec<String>)],
) -> Vec<(String, String, Vec<String>)> {
    let mut meta_by_up: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (uid, hint, deps) in entries {
        let up = uid.trim().to_ascii_uppercase();
        if up.is_empty() {
            continue;
        }
        meta_by_up
            .entry(up.clone())
            .or_insert_with(|| (uid.trim().to_string(), hint.clone()));
        let slot = adj.entry(up.clone()).or_default();
        for raw_d in deps {
            let d_up = raw_d.trim().to_ascii_uppercase();
            if !d_up.is_empty() && d_up != up {
                slot.insert(d_up);
            }
        }
    }
    let nodes: Vec<String> = adj.keys().cloned().collect();
    let mut color: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut seen_canonical: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut cycles: Vec<(String, String, Vec<String>)> = Vec::new();

    fn dfs(
        u: &str,
        adj: &BTreeMap<String, BTreeSet<String>>,
        meta: &BTreeMap<String, (String, String)>,
        color: &mut BTreeMap<String, u8>,
        stack: &mut Vec<String>,
        seen: &mut BTreeSet<Vec<String>>,
        out: &mut Vec<(String, String, Vec<String>)>,
    ) {
        color.insert(u.to_string(), 1);
        stack.push(u.to_string());
        if let Some(nbrs) = adj.get(u) {
            for v in nbrs {
                if !adj.contains_key(v) {
                    continue;
                }
                match color.get(v).copied().unwrap_or(0) {
                    0 => dfs(v, adj, meta, color, stack, seen, out),
                    1 => {
                        if let Some(pos) = stack.iter().position(|x| x == v) {
                            let ring = &stack[pos..];
                            if ring.len() >= 2 {
                                let min_idx = ring
                                    .iter()
                                    .enumerate()
                                    .min_by(|a, b| a.1.cmp(b.1))
                                    .map(|(i, _)| i)
                                    .unwrap_or(0);
                                let mut canonical: Vec<String> =
                                    Vec::with_capacity(ring.len() + 1);
                                for i in 0..ring.len() {
                                    let k = &ring[(min_idx + i) % ring.len()];
                                    canonical.push(
                                        meta.get(k).map_or_else(|| k.clone(), |(orig, _)| orig.clone()),
                                    );
                                }
                                let key: Vec<String> = (0..ring.len())
                                    .map(|i| ring[(min_idx + i) % ring.len()].clone())
                                    .collect();
                                if seen.insert(key.clone()) {
                                    let first_key = &key[0];
                                    let (first_uid, first_hint) = meta
                                        .get(first_key)
                                        .cloned()
                                        .unwrap_or_else(|| (first_key.clone(), String::new()));
                                    canonical.push(canonical[0].clone());
                                    out.push((first_uid, first_hint, canonical));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(u.to_string(), 2);
    }

    for n in &nodes {
        if color.get(n).copied().unwrap_or(0) == 0 {
            dfs(n, &adj, &meta_by_up, &mut color, &mut stack, &mut seen_canonical, &mut cycles);
        }
    }
    cycles
}

/// Find the shortest directed `depends_on:` cycle (length `>= 2`) that contains `start_uid`
/// (case-insensitive) across `(uid, source_hint, depends_on_targets)` entries.
/// Unlike a single-pass global DFS, targeted BFS from `start_uid` catches overlapping cycles
/// (such as figure-8 graphs) and never reports unrelated sibling cycles.
pub fn find_depends_on_cycle_from(
    entries: &[(String, String, Vec<String>)],
    start_uid: &str,
) -> Option<(String, Vec<String>)> {
    let start_up = start_uid.trim().to_ascii_uppercase();
    if start_up.is_empty() {
        return None;
    }
    let mut meta_by_up: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (uid, hint, deps) in entries {
        let up = uid.trim().to_ascii_uppercase();
        if up.is_empty() {
            continue;
        }
        meta_by_up
            .entry(up.clone())
            .or_insert_with(|| (uid.trim().to_string(), hint.clone()));
        let slot = adj.entry(up.clone()).or_default();
        for raw_d in deps {
            let d_up = raw_d.trim().to_ascii_uppercase();
            if !d_up.is_empty() && d_up != up {
                slot.insert(d_up);
            }
        }
    }
    let first_hops = adj.get(&start_up)?;
    let mut parent: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for nxt in first_hops {
        if adj.contains_key(nxt) && parent.insert(nxt.clone(), start_up.clone()).is_none() {
            queue.push_back(nxt.clone());
        }
    }
    while let Some(curr) = queue.pop_front() {
        let Some(nbrs) = adj.get(&curr) else {
            continue;
        };
        for nxt in nbrs {
            if nxt == &start_up {
                let mut rev_chain = vec![start_up.clone()];
                let mut cursor = curr.clone();
                while cursor != start_up {
                    rev_chain.push(cursor.clone());
                    cursor = parent.get(&cursor)?.clone();
                }
                rev_chain.push(start_up.clone());
                rev_chain.reverse();
                let display_chain: Vec<String> = rev_chain
                    .into_iter()
                    .map(|k| meta_by_up.get(&k).map_or_else(|| k.clone(), |(o, _)| o.clone()))
                    .collect();
                let hint = meta_by_up
                    .get(&start_up)
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
                return Some((hint, display_chain));
            }
            if adj.contains_key(nxt) && !parent.contains_key(nxt) {
                parent.insert(nxt.clone(), curr.clone());
                queue.push_back(nxt.clone());
            }
        }
    }
    None
}

/// Measure ADR body byte length strictly excluding YAML frontmatter and any H2 `## Steelman...`
/// section (fence-aware, resuming on subsequent H1 or non-Steelman H2 sections).
pub fn measure_adr_core_body_bytes(raw: &str) -> usize {
    let body = crate::md_sync::raw_body_after_frontmatter(raw);
    let mut open_fence: Option<(u8, usize)> = None;
    let mut in_steelman = false;
    let mut total = 0usize;

    for line in body.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => open_fence = Some((ch, len)),
                Some((open_ch, open_len))
                    if open_ch == ch && len >= open_len && trimmed[len..].trim().is_empty() =>
                {
                    open_fence = None;
                }
                Some(_) => {}
            }
        } else if open_fence.is_none()
            && let Some((hashes, heading)) = parse_atx_heading(trimmed)
        {
            if hashes == 1 {
                in_steelman = false;
            } else if hashes == 2 {
                in_steelman = heading.to_ascii_lowercase().contains("steelman");
            }
        }
        if !in_steelman {
            total += line.len();
        }
    }
    total
}

fn line_looks_like_source_file_bullet(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) else {
        return false;
    };
    const EXTS: [&str; 14] = [
        ".rs", ".ts", ".tsx", ".js", ".py", ".go", ".java", ".sql", ".yml", ".yaml", ".toml",
        ".json", ".sh", ".md",
    ];
    rest.split_whitespace().any(|raw_tok| {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(c, '`' | '\'' | '"' | '(' | ')' | '[' | ']' | ',' | ';' | ':')
        });
        tok.contains('/')
            && !tok.starts_with("http://")
            && !tok.starts_with("https://")
            && (tok.contains("/**") || EXTS.iter().any(|ext| tok.ends_with(ext)))
    })
}

fn collect_provisional_draft_bloat_warnings(
    raw: &str,
    source_hint: &str,
    epistemic_status: Option<EpistemicStatus>,
    findings: &mut Vec<AdrLintFinding>,
) {
    if raw.len() > MAX_ADR_FILE_BYTES
        || matches!(
            epistemic_status,
            Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
        )
    {
        return;
    }

    let core_bytes = measure_adr_core_body_bytes(raw);
    if core_bytes > RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES {
        findings.push(AdrLintFinding {
            code: ADR_WARN_BODY_SIZE_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: PROVISIONAL ADR core body ({core_bytes} B excl. frontmatter & Steelman) exceeds recommended {RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES} B budget; keep each ADR scoped to a concise architectural contract"
            ),
            line: Some(1),
        });
    }

    let mut open_fence: Option<(u8, usize)> = None;
    let mut in_steelman = false;
    let mut fence_blocks = 0usize;
    let mut fence_lines = 0usize;
    let mut first_fence_line: Option<usize> = None;
    let mut file_bullets = 0usize;
    let mut first_file_bullet_line: Option<usize> = None;

    for (line_no, raw_line) in extract_body_lines_with_numbers(raw) {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => {
                    open_fence = Some((ch, len));
                    if !in_steelman {
                        fence_blocks += 1;
                        if first_fence_line.is_none() {
                            first_fence_line = Some(line_no);
                        }
                    }
                }
                Some((open_ch, open_len))
                    if open_ch == ch && len >= open_len && trimmed[len..].trim().is_empty() =>
                {
                    open_fence = None;
                }
                Some(_) => {
                    if !in_steelman {
                        fence_lines += 1;
                    }
                }
            }
            continue;
        }
        if open_fence.is_some() {
            if !in_steelman {
                fence_lines += 1;
            }
            continue;
        }
        if let Some((hashes, heading)) = parse_atx_heading(trimmed) {
            if hashes == 1 {
                in_steelman = false;
            } else if hashes == 2 {
                in_steelman = heading.to_ascii_lowercase().contains("steelman");
            }
            continue;
        }
        if !in_steelman && line_looks_like_source_file_bullet(trimmed) {
            file_bullets += 1;
            if first_file_bullet_line.is_none() {
                first_file_bullet_line = Some(line_no);
            }
        }
    }

    if fence_blocks >= MAX_DRAFT_FENCED_BLOCKS_BEFORE_WARN
        || fence_lines >= MAX_DRAFT_FENCED_LINES_BEFORE_WARN
    {
        findings.push(AdrLintFinding {
            code: ADR_WARN_DRAFT_CODE_BLOCK_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: PROVISIONAL ADR contains {fence_blocks} fenced code block(s) ({fence_lines} line(s)); keep implementation snippets in the PR or implementation plan"
            ),
            line: first_fence_line,
        });
    }
    if file_bullets >= MAX_DRAFT_FILE_INVENTORY_BULLETS_BEFORE_WARN {
        findings.push(AdrLintFinding {
            code: ADR_WARN_DRAFT_FILE_INVENTORY_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: PROVISIONAL ADR enumerates {file_bullets} source-file bullets; describe boundary contracts rather than per-file inventories"
            ),
            line: first_file_bullet_line,
        });
    }
}

/// Validate epistemic frontmatter invariants on `fm` (`amends` UID syntax, zero self-amendment,
/// and disjoint `amends ∩ supersedes == ∅`). Appends blocking `AdrLintSeverity::Error` findings.
pub fn validate_epistemic_frontmatter_invariants(
    fm: &MarkdownFrontmatter,
    own_uid: Option<&str>,
    source_hint: &str,
    findings: &mut Vec<AdrLintFinding>,
) {
    let sup_lower: BTreeSet<String> = fm
        .supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let own_lower = own_uid.map(|u| u.trim().to_ascii_lowercase());

    for raw in &fm.amends {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        if !is_valid_adr_uid(target) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_INVALID_AMENDS_UID.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: invalid `amends` target UID `{target}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                ),
                line: Some(1),
            });
            continue;
        }
        let target_lower = target.to_ascii_lowercase();
        if own_lower.as_deref() == Some(target_lower.as_str()) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_SELF_AMENDMENT_FORBIDDEN.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: ADR `{target}` cannot amend itself (`amends` contains own `uid`)"
                ),
                line: Some(1),
            });
        }
        if sup_lower.contains(&target_lower) {
            findings.push(AdrLintFinding {
                code: ADR_ERR_AMENDS_SUPERSEDES_CONFLICT.to_string(),
                severity: AdrLintSeverity::Error,
                message: format!(
                    "{source_hint}: `{target}` appears in both `amends` and `supersedes` (choose narrow amendment or full supersession)"
                ),
                line: Some(1),
            });
        }
    }
    validate_depends_on_invariants(fm, own_lower.as_deref(), &sup_lower, source_hint, findings);
}

fn extract_body_lines_with_numbers(raw: &str) -> Vec<(usize, &str)> {
    let normalized = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return lines
            .into_iter()
            .enumerate()
            .map(|(i, l)| (i + 1, l))
            .collect();
    }
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let t = line.trim();
        if t == "---" || t == "..." {
            return lines[idx + 1..]
                .iter()
                .enumerate()
                .map(|(off, l)| (idx + 2 + off, *l))
                .collect();
        }
    }
    lines
        .into_iter()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect()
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
    // CommonMark §4.5: backtick code fence info strings cannot contain backticks.
    if first == b'`' && trimmed[len..].contains('`') {
        return None;
    }
    Some((first, len))
}

pub(crate) fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let mut heading = rest.trim();
    if let Some(stripped) = heading.strip_suffix('#') {
        let no_hashes = stripped.trim_end_matches('#');
        if no_hashes.is_empty() || no_hashes.ends_with([' ', '\t']) {
            heading = no_hashes.trim();
        }
    }
    (!heading.is_empty()).then_some((hashes, heading))
}

fn is_amends_relationship_heading(lower: &str) -> bool {
    lower.contains("amend")
        || lower.contains("supersede")
        || ((lower.contains("prior") || lower.contains("related") || lower.contains("relationship"))
            && lower.contains("adr"))
}

fn is_markdown_table_separator(trimmed: &str) -> bool {
    trimmed.contains('-')
        && trimmed.contains('|')
        && trimmed
            .chars()
            .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

/// Locate the byte index of the first unescaped `|` in `s` that lies outside closed inline
/// backtick code spans (so `` `a | b` `` inside a cell never splits the cell, while an unclosed
/// backtick never swallows a real column delimiter).
fn find_first_table_pipe(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let run_len = i - run_start;
            let mut scan = i;
            let mut closed_end = None;
            while scan < bytes.len() {
                if bytes[scan] == b'`' {
                    let cstart = scan;
                    while scan < bytes.len() && bytes[scan] == b'`' {
                        scan += 1;
                    }
                    if scan - cstart == run_len {
                        closed_end = Some(scan);
                        break;
                    }
                } else {
                    scan += 1;
                }
            }
            if let Some(end) = closed_end {
                i = end;
            }
            continue;
        }
        if bytes[i] == b'|' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn has_unescaped_pipe(s: &str) -> bool {
    find_first_table_pipe(s).is_some()
}

fn first_table_cell(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let idx = find_first_table_pipe(rest)?;
    Some(rest[..idx].trim())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableParseState {
    Outside,
    MaybeHeader,
    InBody,
}

fn extract_heading_sequence_marker(heading_lower: &str) -> Option<String> {
    for kw in ["phase", "sprint", "wave"] {
        let mut rest = heading_lower;
        while let Some(pos) = rest.find(kw) {
            let before_ok = pos == 0 || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after = &rest[pos + kw.len()..];
            if before_ok {
                let after_ws = after.trim_start_matches([' ', '\t', '-', '_']);
                let digits: String = after_ws
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !digits.is_empty() {
                    return Some(format!("{kw}:{digits}"));
                }
            }
            rest = &rest[pos + kw.len()..];
        }
    }
    None
}

fn is_markdown_task_checkbox(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "));
    let Some(after_bullet) = rest else {
        return false;
    };
    let t = after_bullet.trim_start();
    t.starts_with("[ ] ")
        || t.starts_with("[x] ")
        || t.starts_with("[X] ")
        || t == "[ ]"
        || t == "[x]"
        || t == "[X]"
}

fn line_has_stale_provisional_status_prose(trimmed: &str) -> bool {
    let stripped = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
        .or_else(|| trimmed.strip_prefix("> "))
        .unwrap_or(trimmed);
    let cleaned: String = stripped
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .collect();
    let lower = cleaned.trim().to_ascii_lowercase();
    let Some(after_status) = lower.strip_prefix("status:") else {
        return false;
    };
    let val = after_status.trim();
    val.contains("provisional") || val.starts_with("draft")
}

struct AmendsTableContext<'a> {
    own_upper: Option<&'a str>,
    amends_upper: &'a BTreeSet<String>,
    supersedes_upper: &'a BTreeSet<String>,
    table_state: TableParseState,
    missing_amends: BTreeMap<String, String>,
    first_mismatch_line: Option<usize>,
}

fn scan_amends_table_row(trimmed: &str, line_no: usize, ctx: &mut AmendsTableContext<'_>) {
    if trimmed.is_empty() {
        ctx.table_state = TableParseState::Outside;
        return;
    }
    match ctx.table_state {
        TableParseState::Outside => {
            if has_unescaped_pipe(trimmed) && !is_markdown_table_separator(trimmed) {
                ctx.table_state = TableParseState::MaybeHeader;
            }
        }
        TableParseState::MaybeHeader => {
            if is_markdown_table_separator(trimmed) {
                ctx.table_state = TableParseState::InBody;
            } else if !has_unescaped_pipe(trimmed) {
                ctx.table_state = TableParseState::Outside;
            }
        }
        TableParseState::InBody => {
            if is_markdown_table_separator(trimmed) {
                return;
            }
            let Some(col1) = first_table_cell(trimmed) else {
                ctx.table_state = TableParseState::Outside;
                return;
            };
            for_each_inline_backtick_span(col1, |span| {
                let tok = span.trim();
                if !tok.contains('-')
                    || tok.ends_with('-')
                    || tok.contains("--")
                    || !tok.bytes().any(|b| b.is_ascii_digit())
                    || !is_valid_adr_uid(tok)
                {
                    return;
                }
                let up = tok.to_ascii_uppercase();
                if up.starts_with("AX-")
                    || up.starts_with("RULE-")
                    || up.starts_with("DOC-")
                    || ctx.own_upper == Some(up.as_str())
                    || ctx.amends_upper.contains(&up)
                    || ctx.supersedes_upper.contains(&up)
                {
                    return;
                }
                if ctx.first_mismatch_line.is_none() {
                    ctx.first_mismatch_line = Some(line_no);
                }
                ctx.missing_amends
                    .entry(up)
                    .or_insert_with(|| tok.to_string());
            });
        }
    }
}

/// Emit non-blocking ADR hygiene warnings (missing recommended sections, multi-milestone task
/// bloat, stale `Status: Provisional` prose on sealed ADRs, oversized files, umbrella `amends:`
/// lists, and relationship-table UIDs omitted from YAML `amends:`).
pub(crate) fn collect_adr_hygiene_warnings(
    raw: &str,
    source_hint: &str,
    fm: &MarkdownFrontmatter,
    own_uid: Option<&str>,
    findings: &mut Vec<AdrLintFinding>,
) {
    let reversibility = fm.reversibility;
    let epistemic_status = fm.epistemic_status;
    let own_upper = own_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());

    collect_provisional_draft_bloat_warnings(raw, source_hint, epistemic_status, findings);

    let mut distinct_valid_amends_upper: BTreeSet<String> = BTreeSet::new();
    for raw_target in &fm.amends {
        let t = raw_target.trim();
        if t.is_empty() || !is_valid_adr_uid(t) {
            continue;
        }
        let up = t.to_ascii_uppercase();
        if own_upper.as_deref() == Some(up.as_str()) {
            continue;
        }
        distinct_valid_amends_upper.insert(up);
    }
    if distinct_valid_amends_upper.len() >= RECOMMENDED_MAX_AMENDS_TARGETS {
        findings.push(AdrLintFinding {
            code: ADR_WARN_UMBRELLA_AMENDS.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: umbrella `amends:` list declares {} distinct targets (>= {}); consider splitting unrelated axes into separate ADRs",
                distinct_valid_amends_upper.len(),
                RECOMMENDED_MAX_AMENDS_TARGETS
            ),
            line: Some(1),
        });
    }

    let declared_supersedes_upper: BTreeSet<String> = fm
        .supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .collect();
    let check_amends_table = !distinct_valid_amends_upper.is_empty()
        || epistemic_status != Some(EpistemicStatus::HumanVerified);

    let body_lines = extract_body_lines_with_numbers(raw);
    let mut open_fence: Option<(u8, usize)> = None;
    let mut has_context = false;
    let mut has_decision = false;
    let mut has_alternatives = false;
    let mut has_consequences = false;
    let mut has_steelman = false;
    let mut distinct_markers: BTreeSet<String> = BTreeSet::new();
    let mut first_marker_line: Option<usize> = None;
    let mut checkbox_count = 0usize;
    let mut first_checkbox_line: Option<usize> = None;
    let mut in_amends_section = false;
    let mut amends_ctx = AmendsTableContext {
        own_upper: own_upper.as_deref(),
        amends_upper: &distinct_valid_amends_upper,
        supersedes_upper: &declared_supersedes_upper,
        table_state: TableParseState::Outside,
        missing_amends: BTreeMap::new(),
        first_mismatch_line: None,
    };

    for (line_no, raw_line) in body_lines {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => {
                    open_fence = Some((ch, len));
                    amends_ctx.table_state = TableParseState::Outside;
                }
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
        if let Some((hash_count, heading)) = parse_atx_heading(trimmed) {
            let lower = heading.to_ascii_lowercase();
            has_context |= lower.contains("context");
            has_decision |= lower.contains("decision");
            has_alternatives |= lower.contains("alternative");
            has_consequences |= lower.contains("consequence");
            has_steelman |= lower.contains("steelman");
            if let Some(marker) = extract_heading_sequence_marker(&lower) {
                if first_marker_line.is_none() {
                    first_marker_line = Some(line_no);
                }
                distinct_markers.insert(marker);
            }
            if hash_count == 1 {
                in_amends_section = false;
            } else if hash_count == 2 {
                in_amends_section = is_amends_relationship_heading(&lower);
            }
            amends_ctx.table_state = TableParseState::Outside;
        } else if check_amends_table && in_amends_section {
            scan_amends_table_row(trimmed, line_no, &mut amends_ctx);
        }
        if is_markdown_task_checkbox(trimmed) {
            checkbox_count += 1;
            if first_checkbox_line.is_none() {
                first_checkbox_line = Some(line_no);
            }
        }
        if epistemic_status == Some(EpistemicStatus::HumanVerified)
            && line_has_stale_provisional_status_prose(trimmed)
        {
            findings.push(AdrLintFinding {
                code: ADR_WARN_STALE_STATUS_PROSE.to_string(),
                severity: AdrLintSeverity::Warning,
                message: format!(
                    "{source_hint}:{line_no}: stale `Status: Provisional` prose contradicts frontmatter `epistemic_status: HUMAN_VERIFIED`; track sealing status in YAML frontmatter instead"
                ),
                line: Some(line_no),
            });
        }
    }

    let missing_table_amends = amends_ctx.missing_amends;
    let first_mismatch_line = amends_ctx.first_mismatch_line;

    if !missing_table_amends.is_empty() {
        let shown: Vec<String> = missing_table_amends
            .values()
            .take(MAX_MISMATCH_UIDS_REPORTED)
            .cloned()
            .collect();
        let extra = missing_table_amends.len().saturating_sub(shown.len());
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        findings.push(AdrLintFinding {
            code: ADR_WARN_AMENDS_TABLE_MISMATCH.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: relationship table lists prior ADR(s) omitted from YAML `amends:`: {}{}",
                shown.join(", "),
                suffix
            ),
            line: first_mismatch_line,
        });
    }

    let mut required_sections: Vec<(&str, bool)> = vec![
        ("Context", has_context),
        ("Decision", has_decision),
        ("Alternatives", has_alternatives),
        ("Consequences", has_consequences),
    ];
    if reversibility == Some(Reversibility::OneWayDoor) {
        required_sections.push(("Steelman", has_steelman));
    }
    for (section, present) in required_sections {
        if !present {
            findings.push(AdrLintFinding {
                code: ADR_WARN_MISSING_SECTION.to_string(),
                severity: AdrLintSeverity::Warning,
                message: format!("{source_hint}: missing recommended ADR section `## {section}`"),
                line: None,
            });
        }
    }

    if distinct_markers.len() >= 2
        || checkbox_count >= 8
        || (!distinct_markers.is_empty() && checkbox_count >= 4)
    {
        findings.push(AdrLintFinding {
            code: ADR_WARN_MULTI_PHASE_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: multi-phase task-list bloat detected ({} phase heading(s), {} task checkbox(es)); keep each ADR scoped to one atomic architectural decision",
                distinct_markers.len(),
                checkbox_count
            ),
            line: first_marker_line.or(first_checkbox_line),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr_registry::lint_adr_markdown;
    use crate::adr_registry_local::{LocalAdrLintContext, lint_local_adr_markdown};
    use crate::md_sync::adr_frontmatter_signing_digest;
    use crate::schema::{NodeType, Sensitivity};

    fn minimal_body(extra: &str) -> String {
        format!(
            "# ADR-20261223-AA0001: Sample\n\n\
             ## Context\n\nBackground.\n\n\
             ## Decision\n\nConcrete invariant.\n\n\
             {extra}\
             ## Alternatives Considered\n\nOther option.\n\n\
             ## Consequences\n\nTrade-offs.\n\n\
             ## Steelman Coverage\n\n\
             | Blind Spot | Mitigation |\n\
             | :--- | :--- |\n\
             | **`ADR-0099`** & **`AX-001`** | Answered cleanly. |\n"
        )
    }

    #[test]
    fn provisional_core_body_size_cap_at_8_kib_excludes_frontmatter_and_steelman_and_grandfathers_sealed() {
        let base_prefix = "---\nuid: ADR-20261223-AA0001\ntitle: \"Size Test\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n";
        let steelman = "## Steelman Coverage\n\n| Blind Spot | Mitigation |\n| :--- | :--- |\n| **`AX-001`** | Answered cleanly. |\n";
        let head = "# ADR-20261223-AA0001: Sample\n\n## Context\n\nBackground.\n\n## Decision\n\nConcrete invariant.\n\n## Alternatives Considered\n\nOther option.\n\n## Consequences\n\n";
        let exact_pad = RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES - head.len() - 2;
        let at_limit = format!(
            "{base_prefix}{head}{}\n\n{steelman}{}",
            "a".repeat(exact_pad),
            "z".repeat(4096)
        );
        assert_eq!(
            measure_adr_core_body_bytes(&at_limit),
            RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES
        );
        let rep_ok = lint_adr_markdown(&at_limit, "docs/adr/at-limit.md");
        assert!(rep_ok.ok);
        assert!(
            !rep_ok.findings.iter().any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT),
            "exact 8 KiB core body (plus large Steelman) must not warn: {:?}",
            rep_ok.findings
        );

        let over_limit = format!(
            "{base_prefix}{head}{}b\n\n{steelman}",
            "a".repeat(exact_pad)
        );
        assert_eq!(
            measure_adr_core_body_bytes(&over_limit),
            RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES + 1
        );
        let rep_warn = lint_adr_markdown(&over_limit, "docs/adr/over-limit.md");
        assert!(rep_warn.ok, "size bloat must remain non-blocking");
        assert!(
            rep_warn
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT && f.severity == AdrLintSeverity::Warning),
            "expected ADR_BODY_SIZE_BLOAT: {:?}",
            rep_warn.findings
        );

        // Trailing non-Steelman section AFTER `## Steelman Coverage` MUST still count toward core body.
        let trailing_after_steelman = format!(
            "{base_prefix}{head}Short.\n\n{steelman}\n## Trailing Notes\n\n{}\n",
            "x".repeat(RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES)
        );
        let rep_trailing = lint_adr_markdown(&trailing_after_steelman, "docs/adr/trailing.md");
        assert!(
            rep_trailing.findings.iter().any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT),
            "content placed after Steelman in another H2 must be counted"
        );

        // Sealed HUMAN_VERIFIED ADRs are grandfathered even above 8 KiB.
        let sealed_large = format!(
            "---\nuid: ADR-20261223-AA0001\ntitle: \"Sealed Large\"\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\n{head}{}\n\n{steelman}",
            "a".repeat(RECOMMENDED_MAX_PROVISIONAL_ADR_BODY_BYTES + 5000)
        );
        let rep_sealed = lint_adr_markdown(&sealed_large, "docs/adr/sealed.md");
        assert!(
            !rep_sealed.findings.iter().any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT),
            "sealed HUMAN_VERIFIED ADR must be grandfathered: {:?}",
            rep_sealed.findings
        );
    }

    #[test]
    fn provisional_draft_hints_and_depends_on_lint_and_cycle_detection() {
        let code_heavy = "---\nuid: ADR-20261226-AA0010\ntitle: \"Code Heavy\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Context\nCtx.\n\n## Decision\n\n```rust\nfn a() {}\n```\n\n```rust\nfn b() {}\n```\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.\n";
        let rep_code = lint_adr_markdown(code_heavy, "docs/adr/code.md");
        assert!(rep_code.ok);
        assert!(rep_code.findings.iter().any(|f| f.code == ADR_WARN_DRAFT_CODE_BLOCK_BLOAT));

        let mut file_bullets = String::new();
        for i in 0..10 {
            file_bullets.push_str(&format!("- `crates/cortex-core/src/mod_{i}.rs`: update handler\n"));
        }
        let inv_doc = format!(
            "---\nuid: ADR-20261226-AA0011\ntitle: \"File List\"\nreversibility: two_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Context\nCtx.\n\n## Decision\n\n{file_bullets}\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n"
        );
        let rep_inv = lint_adr_markdown(&inv_doc, "docs/adr/inv.md");
        assert!(rep_inv.ok);
        assert!(rep_inv.findings.iter().any(|f| f.code == ADR_WARN_DRAFT_FILE_INVENTORY_BLOAT));

        // Blocking `depends_on:` errors: invalid UID, self-dependency, supersedes conflict.
        let bad_dep = "---\nuid: ADR-20261226-AA0012\ntitle: \"Bad Dep\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\nsupersedes:\n  - ADR-0001\ndepends_on:\n  - bad_uid\n  - ADR-20261226-AA0012\n  - ADR-0001\n---\n\n## Context\nC\n## Decision\nD\n## Alternatives\nA\n## Consequences\nK\n## Steelman\nS\n";
        let rep_bad = lint_adr_markdown(bad_dep, "docs/adr/bad.md");
        assert!(!rep_bad.ok);
        for code in [
            ADR_ERR_INVALID_DEPENDS_ON_UID,
            ADR_ERR_SELF_DEPENDENCY_FORBIDDEN,
            ADR_ERR_DEPENDS_ON_SUPERSEDES_CONFLICT,
        ] {
            assert!(
                rep_bad.findings.iter().any(|f| f.code == code && f.severity == AdrLintSeverity::Error),
                "missing blocking error {code}: {:?}",
                rep_bad.findings
            );
        }

        // Deterministic deduplicated 3-node cycle detection.
        let cycles = detect_depends_on_cycles(&[
            ("ADR-C".into(), "docs/adr/c.md".into(), vec!["ADR-A".into()]),
            ("ADR-A".into(), "docs/adr/a.md".into(), vec!["ADR-B".into()]),
            ("ADR-B".into(), "docs/adr/b.md".into(), vec!["ADR-C".into()]),
        ]);
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].2, vec!["ADR-A", "ADR-B", "ADR-C", "ADR-A"]);
    }

    #[test]
    fn umbrella_amends_threshold_deduplicates_case_and_skips_four_targets() {
        let body = minimal_body("");
        let four_with_dup = format!(
            "---\nuid: ADR-20261223-AA0002\ntitle: \"Four\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\namends:\n  - ADR-0001\n  - ADR-0002\n  - ADR-0003\n  - ADR-0004\n  - ADR-0001\n---\n\n{body}"
        );
        let rep_four = lint_adr_markdown(&four_with_dup, "docs/adr/four.md");
        assert!(rep_four.ok);
        assert!(
            !rep_four
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_UMBRELLA_AMENDS),
            "4 distinct amends must not warn: {:?}",
            rep_four.findings
        );

        let five_distinct = format!(
            "---\nuid: ADR-20261223-AA0002\ntitle: \"Five\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\namends:\n  - ADR-0001\n  - ADR-0002\n  - ADR-0003\n  - ADR-0004\n  - ADR-0005\n---\n\n{body}"
        );
        let rep_five = lint_adr_markdown(&five_distinct, "docs/adr/five.md");
        assert!(rep_five.ok);
        assert!(
            rep_five
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_UMBRELLA_AMENDS && f.severity == AdrLintSeverity::Warning),
            "5 distinct amends must warn: {:?}",
            rep_five.findings
        );
    }

    #[test]
    fn amends_table_mismatch_catches_omitted_uids_and_respects_fences_escapes_and_legacy_sealed() {
        let rel_section = "\
## Relationship to Prior ADRs / Amended Clauses\n\n\
| Prior ADR | Clause Amended | Remaining |\n\
| :--- | :--- | :--- |\n\
| **`ADR-0001`** (§1) & **`RFC-042`** | Amended clause | Preserved |\n\
| **`ADR-0002`** \\| note | Superseded elsewhere | Preserved |\n\
| **`AX-001`** | Constitutional axiom (never in amends) | Preserved |\n\
| **`ADR-20261223-AA0003`** | Own UID ignored | Preserved |\n\
| `CLI` / `SQL` | Non-UID acronyms ignored | Preserved |\n\n\
````markdown\n\
```text\n\
| **`ADR-9999`** | Inside nested 4-backtick fence | Ignored |\n\
```\n\
| **`ADR-8888`** | Still inside 4-backtick fence | Ignored |\n\
````\n\n";
        let body = minimal_body(rel_section);

        // 1. PROVISIONAL draft with empty YAML `amends:` flags ADR-0001 & RFC-042 (not ADR-0002 in supersedes, AX-001, own UID, Steelman ADR-0099, or fenced ADR-9999/8888).
        let draft = format!(
            "---\nuid: ADR-20261223-AA0003\ntitle: \"Draft\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\nsupersedes:\n  - ADR-0002\n---\n\n{body}"
        );
        let rep = lint_adr_markdown(&draft, "docs/adr/draft.md");
        assert!(rep.ok);
        let mismatch = rep
            .findings
            .iter()
            .find(|f| f.code == ADR_WARN_AMENDS_TABLE_MISMATCH)
            .expect("expected ADR_AMENDS_TABLE_MISMATCH on PROVISIONAL draft");
        assert!(mismatch.message.contains("ADR-0001"), "{}", mismatch.message);
        assert!(mismatch.message.contains("RFC-042"), "{}", mismatch.message);
        for excluded in ["ADR-0002", "AX-001", "AA0003", "ADR-0099", "ADR-9999", "ADR-8888", "CLI", "SQL"] {
            assert!(
                !mismatch.message.contains(excluded),
                "unexpected `{excluded}` in: {}",
                mismatch.message
            );
        }

        // 2. Sealed legacy HUMAN_VERIFIED ADR with empty YAML `amends:` stays quiet.
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let legacy_sealed = format!(
            "---\nuid: ADR-20261223-AA0003\ntitle: \"Legacy\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nstamped_blake3: {stamp}\n---\n\n{body}"
        );
        let ctx = LocalAdrLintContext {
            maintainers: None,
            policy_lock: None,
            now_iso: "2026-12-23T00:00:00Z",
        };
        let rep_legacy = lint_local_adr_markdown(&legacy_sealed, "docs/adr/legacy.md", &ctx);
        assert!(rep_legacy.ok, "{:?}", rep_legacy.findings);
        assert!(
            !rep_legacy
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_AMENDS_TABLE_MISMATCH),
            "legacy sealed ADR with empty amends must stay quiet: {:?}",
            rep_legacy.findings
        );

        // 3. Sealed HUMAN_VERIFIED ADR with partial YAML `amends:` flags the omitted table UID (`RFC-042`).
        let fm = MarkdownFrontmatter {
            uid: Some("ADR-20261223-AA0003".into()),
            title: Some("Partial".into()),
            node_type: Some(NodeType::Decision),
            reversibility: Some(Reversibility::OneWayDoor),
            epistemic_status: Some(EpistemicStatus::HumanVerified),
            sensitivity: Some(Sensitivity::Shareable),
            amends: vec!["ADR-0001".into()],
            supersedes: vec!["ADR-0002".into()],
            ..Default::default()
        };
        let bound = adr_frontmatter_signing_digest(&fm, &stamp);
        let partial_sealed = format!(
            "---\nuid: ADR-20261223-AA0003\ntitle: \"Partial\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\namends:\n  - ADR-0001\nsupersedes:\n  - ADR-0002\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{body}"
        );
        let rep_partial = lint_local_adr_markdown(&partial_sealed, "docs/adr/partial.md", &ctx);
        assert!(rep_partial.ok, "{:?}", rep_partial.findings);
        let partial_warn = rep_partial
            .findings
            .iter()
            .find(|f| f.code == ADR_WARN_AMENDS_TABLE_MISMATCH)
            .expect("expected mismatch for omitted RFC-042");
        assert!(partial_warn.message.contains("RFC-042"), "{}", partial_warn.message);
        assert!(!partial_warn.message.contains("ADR-0001"), "{}", partial_warn.message);
    }

    #[test]
    fn lint_edge_cases_cover_64k_cap_backtick_pipes_commonmark_fences_and_non_adr_tokens() {
        // 1. Over 64 KiB emits blocking ADR_SIZE_LIMIT_EXCEEDED without redundant 32 KiB warning.
        let huge_prefix = "---\nuid: ADR-20261223-AA0009\ntitle: \"Huge\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n";
        let huge_body = minimal_body("");
        let huge = format!(
            "{huge_prefix}{huge_body}{}",
            "x".repeat(MAX_ADR_FILE_BYTES + 1 - huge_prefix.len() - huge_body.len())
        );
        let rep_huge = lint_adr_markdown(&huge, "docs/adr/huge.md");
        assert!(!rep_huge.ok);
        assert!(
            rep_huge
                .findings
                .iter()
                .any(|f| f.code == "ADR_SIZE_LIMIT_EXCEEDED")
        );
        assert!(
            !rep_huge
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT),
            "files > 64 KiB must not emit redundant 32 KiB warning: {:?}",
            rep_huge.findings
        );

        // 2. Self-amendment and invalid UIDs do not inflate umbrella amends count to 5.
        let bad_amends = format!(
            "---\nuid: ADR-20261223-AA0009\ntitle: \"Umbrella filter\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\namends:\n  - ADR-0001\n  - ADR-0002\n  - ADR-0003\n  - ADR-0004\n  - ADR-20261223-AA0009\n  - bad-lower\n---\n\n{huge_body}"
        );
        let rep_bad_amends = lint_adr_markdown(&bad_amends, "docs/adr/bad-amends.md");
        assert!(
            !rep_bad_amends
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_UMBRELLA_AMENDS),
            "only 4 valid non-self amends targets: {:?}",
            rep_bad_amends.findings
        );

        // 3. Backticked `|` in col 1, leading-pipe-less table, line-leading ```inline``` code,
        //    `~~~` fences, `#![forbid(...)]` non-heading lines, non-ADR tokens (`DOC-05`,
        //    `RULE-1234`, `READ-ONLY`, `CORTEX-OS`, `A-`), and `> 10` UIDs `(+N more)` overflow.
        let tricky_rel = "\
## Prior ADRs\n\n\
```ADR-9001``` inline code at line start must not open a fence.\n\
#![forbid(unsafe_code)] attribute-like line must not reset section state.\n\n\
Prior ADR | Clause Amended\n\
:--- | :---\n\
`foo | bar` (`ADR-0001`) | Backticked pipe in col 1\n\
`DOC-05` `RULE-4EAFF688EE1E` `READ-ONLY` `CORTEX-OS` `A-` | Non-ADR tokens ignored\n\
`ADR-0002` `ADR-0003` `ADR-0004` `ADR-0005` `ADR-0006` | Batch 1\n\
`ADR-0007` `ADR-0008` `ADR-0009` `ADR-0010` `ADR-0011` `ADR-0012` | Batch 2\n\n\
~~~markdown\n\
| `ADR-7777` | Inside tilde fence |\n\
~~~\n\n";
        let tricky_doc = format!(
            "---\nuid: ADR-20261223-AA0010\ntitle: \"Tricky\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n{}",
            minimal_body(tricky_rel)
        );
        let rep_tricky = lint_adr_markdown(&tricky_doc, "docs/adr/tricky.md");
        assert!(rep_tricky.ok, "{:?}", rep_tricky.findings);
        let mismatch = rep_tricky
            .findings
            .iter()
            .find(|f| f.code == ADR_WARN_AMENDS_TABLE_MISMATCH)
            .expect("expected mismatch on tricky table");
        assert!(mismatch.message.contains("ADR-0001"), "{}", mismatch.message);
        assert!(mismatch.message.contains("(+2 more)"), "{}", mismatch.message);
        for ignored in [
            "DOC-05",
            "RULE-4EAFF688EE1E",
            "READ-ONLY",
            "CORTEX-OS",
            "A-",
            "ADR-7777",
        ] {
            assert!(
                !mismatch.message.contains(ignored),
                "unexpected `{ignored}` in: {}",
                mismatch.message
            );
        }
    }

    #[test]
    fn find_depends_on_cycle_from_catches_figure8_ignores_unrelated_and_glob_bullets_match() {
        let graph = vec![
            ("ADR-A".into(), "a.md".into(), vec!["ADR-B".into(), "ADR-C".into()]),
            ("ADR-B".into(), "b.md".into(), vec!["ADR-D".into()]),
            ("ADR-C".into(), "c.md".into(), vec!["ADR-D".into()]),
            ("ADR-D".into(), "d.md".into(), vec!["ADR-A".into()]),
            ("ADR-CLEAN".into(), "clean.md".into(), vec![]),
        ];
        let cyc_c = find_depends_on_cycle_from(&graph, "adr-c").expect("C must find figure-8 cycle");
        assert_eq!(cyc_c.1, vec!["ADR-C", "ADR-D", "ADR-A", "ADR-C"]);
        assert!(
            find_depends_on_cycle_from(&graph, "ADR-CLEAN").is_none(),
            "unrelated clean node must never inherit sibling cycles"
        );
        assert!(line_looks_like_source_file_bullet("- `crates/cortex-core/**`"));
        assert!(!line_looks_like_source_file_bullet("- **Read/Write:** not a file path"));
    }
}
