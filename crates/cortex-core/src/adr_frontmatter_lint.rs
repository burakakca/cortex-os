//! Shared ADR frontmatter hygiene warnings and epistemic invariant validation
//! (`INVALID_AMENDS_UID`, `SELF_AMENDMENT_FORBIDDEN`, `AMENDS_SUPERSEDES_CONFLICT`)
//! used by both [`crate::adr_registry`] and [`crate::adr_registry_local`].

#![forbid(unsafe_code)]

use crate::adr_registry::{
    ADR_WARN_MISSING_SECTION, ADR_WARN_MULTI_PHASE_BLOAT, ADR_WARN_STALE_STATUS_PROSE,
    AdrLintFinding, AdrLintSeverity, is_valid_adr_uid,
};
use crate::md_sync::MarkdownFrontmatter;
use crate::schema::{EpistemicStatus, Reversibility};
use std::collections::BTreeSet;

/// Blocking lint code emitted when an `amends:` entry fails `^[A-Z][A-Z0-9_-]{1,63}$`.
pub const ADR_ERR_INVALID_AMENDS_UID: &str = "INVALID_AMENDS_UID";

/// Blocking lint code emitted when an ADR lists its own `uid` in `amends:`.
pub const ADR_ERR_SELF_AMENDMENT_FORBIDDEN: &str = "SELF_AMENDMENT_FORBIDDEN";

/// Blocking lint code emitted when the same UID appears in both `amends:` and `supersedes:`.
pub const ADR_ERR_AMENDS_SUPERSEDES_CONFLICT: &str = "AMENDS_SUPERSEDES_CONFLICT";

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

fn is_fence_delimiter(trimmed: &str) -> bool {
    trimmed.starts_with("```") || trimmed.starts_with("~~~")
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
/// bloat, and stale `Status: Provisional` prose on sealed ADRs).
pub(crate) fn collect_adr_hygiene_warnings(
    raw: &str,
    source_hint: &str,
    reversibility: Option<Reversibility>,
    epistemic_status: Option<EpistemicStatus>,
    findings: &mut Vec<AdrLintFinding>,
) {
    let body_lines = extract_body_lines_with_numbers(raw);
    let mut in_fence = false;
    let mut has_context = false;
    let mut has_decision = false;
    let mut has_alternatives = false;
    let mut has_consequences = false;
    let mut has_steelman = false;
    let mut distinct_markers: BTreeSet<String> = BTreeSet::new();
    let mut first_marker_line: Option<usize> = None;
    let mut checkbox_count = 0usize;
    let mut first_checkbox_line: Option<usize> = None;

    for (line_no, raw_line) in body_lines {
        let trimmed = raw_line.trim();
        if is_fence_delimiter(trimmed) {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(after_hashes) = trimmed.strip_prefix('#') {
            let heading = after_hashes.trim_start_matches('#').trim();
            if !heading.is_empty() {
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
