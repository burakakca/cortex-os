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

/// Non-blocking lint code emitted when an ADR exceeds the recommended `32 KiB` size budget.
pub const ADR_WARN_BODY_SIZE_BLOAT: &str = "ADR_BODY_SIZE_BLOAT";

/// Non-blocking lint code emitted when an ADR declares an umbrella `amends:` list (`>= 5`).
pub const ADR_WARN_UMBRELLA_AMENDS: &str = "ADR_UMBRELLA_AMENDS_BLOAT";

/// Non-blocking lint code emitted when prior ADR UIDs listed in an amendment table are omitted
/// from YAML frontmatter `amends:` (and `supersedes:`).
pub const ADR_WARN_AMENDS_TABLE_MISMATCH: &str = "ADR_AMENDS_TABLE_MISMATCH";

/// Recommended upper bound (`32 KiB`, half of `MAX_ADR_FILE_BYTES`) before emitting a size warning.
pub const RECOMMENDED_MAX_ADR_FILE_BYTES: usize = 32 * 1024;

/// Recommended distinct `amends:` target count threshold before emitting an umbrella warning.
pub const RECOMMENDED_MAX_AMENDS_TARGETS: usize = 5;

const MAX_MISMATCH_UIDS_REPORTED: usize = 10;

/// Return `true` iff any of the five optional epistemic frontmatter list fields contains at
/// least one trimmed non-empty entry (`ADR-20261222-BD73E9` §2.3).
pub fn has_any_epistemic_frontmatter_field(fm: &MarkdownFrontmatter) -> bool {
    [
        &fm.amends,
        &fm.assumptions,
        &fm.revisit_if,
        &fm.exclude_path_globs,
        &fm.verified_by,
    ]
    .iter()
    .any(|list| list.iter().any(|s| !s.trim().is_empty()))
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

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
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

    if raw.len() > RECOMMENDED_MAX_ADR_FILE_BYTES && raw.len() <= MAX_ADR_FILE_BYTES {
        findings.push(AdrLintFinding {
            code: ADR_WARN_BODY_SIZE_BLOAT.to_string(),
            severity: AdrLintSeverity::Warning,
            message: format!(
                "{source_hint}: ADR file ({} B) exceeds recommended {} B size budget; keep each ADR scoped to a single atomic architectural axis",
                raw.len(),
                RECOMMENDED_MAX_ADR_FILE_BYTES
            ),
            line: Some(1),
        });
    }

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
    let mut table_state = TableParseState::Outside;
    let mut missing_table_amends: BTreeMap<String, String> = BTreeMap::new();
    let mut first_mismatch_line: Option<usize> = None;

    for (line_no, raw_line) in body_lines {
        let trimmed = raw_line.trim();
        if let Some((ch, len)) = fence_marker(trimmed) {
            match open_fence {
                None => {
                    open_fence = Some((ch, len));
                    table_state = TableParseState::Outside;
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
            if lower.contains("context") {
                has_context = true;
            }
            if lower.contains("decision") {
                has_decision = true;
            }
            if lower.contains("alternative") {
                has_alternatives = true;
            }
            if lower.contains("consequence") {
                has_consequences = true;
            }
            if lower.contains("steelman") {
                has_steelman = true;
            }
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
            table_state = TableParseState::Outside;
        } else if check_amends_table && in_amends_section {
            if trimmed.is_empty() {
                table_state = TableParseState::Outside;
            } else {
                match table_state {
                    TableParseState::Outside => {
                        if has_unescaped_pipe(trimmed) && !is_markdown_table_separator(trimmed) {
                            table_state = TableParseState::MaybeHeader;
                        }
                    }
                    TableParseState::MaybeHeader => {
                        if is_markdown_table_separator(trimmed) {
                            table_state = TableParseState::InBody;
                        } else if !has_unescaped_pipe(trimmed) {
                            table_state = TableParseState::Outside;
                        }
                    }
                    TableParseState::InBody => {
                        if is_markdown_table_separator(trimmed) {
                            // Ignore duplicate separator rows cleanly.
                        } else if let Some(col1) = first_table_cell(trimmed) {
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
                                    || own_upper.as_deref() == Some(up.as_str())
                                    || distinct_valid_amends_upper.contains(&up)
                                    || declared_supersedes_upper.contains(&up)
                                {
                                    return;
                                }
                                if first_mismatch_line.is_none() {
                                    first_mismatch_line = Some(line_no);
                                }
                                missing_table_amends
                                    .entry(up)
                                    .or_insert_with(|| tok.to_string());
                            });
                        } else {
                            table_state = TableParseState::Outside;
                        }
                    }
                }
            }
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
    fn body_size_bloat_boundary_at_32_kib_is_non_blocking_warning() {
        let base_prefix = "---\nuid: ADR-20261223-AA0001\ntitle: \"Size Test\"\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n";
        let base_body = minimal_body("");
        let exact_pad = RECOMMENDED_MAX_ADR_FILE_BYTES - (base_prefix.len() + base_body.len());
        let at_limit = format!("{base_prefix}{base_body}{}", "a".repeat(exact_pad));
        assert_eq!(at_limit.len(), RECOMMENDED_MAX_ADR_FILE_BYTES);
        let rep_ok = lint_adr_markdown(&at_limit, "docs/adr/at-limit.md");
        assert!(rep_ok.ok);
        assert!(
            !rep_ok
                .findings
                .iter()
                .any(|f| f.code == ADR_WARN_BODY_SIZE_BLOAT),
            "exact 32 KiB must not warn: {:?}",
            rep_ok.findings
        );

        let over_limit = format!("{at_limit}b");
        assert_eq!(over_limit.len(), RECOMMENDED_MAX_ADR_FILE_BYTES + 1);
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
            "ADR-7777",
        ] {
            assert!(
                !mismatch.message.contains(ignored),
                "unexpected `{ignored}` in: {}",
                mismatch.message
            );
        }
    }
}
