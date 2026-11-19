//! Scoped `path_globs` extraction, active workspace path matching, and deterministic
//! `1.25x` RRF score boosting / out-of-scope filtering for `recall_context` (`P1-DEVFLOW`).

#![forbid(unsafe_code)]

use crate::critic::glob_matches_path;
use crate::retrieval::RecallNodeHit;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Multiplicative RRF boost applied to recall hits whose `path_globs` match active paths.
pub const PATH_GLOB_MATCH_BOOST: f64 = 1.25;

/// Classification of a memory/ADR node's `path_globs` scope against active workspace paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathGlobMatch {
    /// Node declares no `path_globs` constraint; remains eligible globally without boost.
    Unscoped,
    /// Node declares `path_globs` and at least one glob matches an active path (`1.25x` boost).
    Matched,
    /// Node declares `path_globs` and zero globs match any active path (excluded from scoped recall).
    Excluded,
}

fn clean_glob_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if unquoted.is_empty() || matches!(unquoted, "null" | "~" | "[]" | "{}") {
        None
    } else {
        Some(unquoted.to_string())
    }
}

fn push_unique_glob(out: &mut Vec<String>, candidate: &str) {
    if let Some(clean) = clean_glob_token(candidate) {
        if !out.contains(&clean) {
            out.push(clean);
        }
    }
}

fn parse_inline_glob_bracket_list(raw_bracketed: &str, out: &mut Vec<String>) {
    let Some(inner) = raw_bracketed
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return;
    };
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    for ch in inner.chars() {
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            current.push(ch);
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
            current.push(ch);
        } else if ch == '"' {
            in_double = true;
            current.push(ch);
        } else if ch == '\'' {
            in_single = true;
            current.push(ch);
        } else if ch == ',' {
            push_unique_glob(out, &current);
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() {
        push_unique_glob(out, &current);
    }
}

fn strip_unquoted_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return &line[..idx];
        }
    }
    line
}

/// Extract `path_globs` patterns from ADR YAML frontmatter or node body text.
///
/// Supports both:
/// - Inline lists: `path_globs: [src/auth/**, crates/billing/*.rs]`
/// - YAML block bullet lists:
///   ```yaml
///   path_globs:
///     - src/auth/**
///     - crates/billing/*.rs
///   ```
pub fn extract_path_globs_from_text(body: &str) -> Vec<String> {
    let mut globs = Vec::new();
    let lines: Vec<&str> = body.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let raw_line = lines[idx];
        let uncommented = strip_unquoted_comment(raw_line);
        let trimmed = uncommented.trim();
        let line_indent = raw_line.chars().take_while(|&c| c == ' ' || c == '\t').count();

        let key_target = trimmed
            .strip_prefix("- ")
            .map(str::trim)
            .unwrap_or(trimmed);

        if let Some(after_key) = key_target.strip_prefix("path_globs:") {
            let val = after_key.trim();
            if val.starts_with('[') && val.ends_with(']') {
                parse_inline_glob_bracket_list(val, &mut globs);
                idx += 1;
                continue;
            } else if !val.is_empty() {
                push_unique_glob(&mut globs, val);
                idx += 1;
                continue;
            }

            // Otherwise scan subsequent indented YAML bullet lines (`- <glob>`)
            idx += 1;
            while idx < lines.len() {
                let next_raw = lines[idx];
                let next_uncommented = strip_unquoted_comment(next_raw);
                let next_trimmed = next_uncommented.trim();
                if next_trimmed.is_empty() {
                    idx += 1;
                    continue;
                }
                if next_trimmed == "---" || next_trimmed == "..." {
                    break;
                }
                let next_indent = next_raw
                    .chars()
                    .take_while(|&c| c == ' ' || c == '\t')
                    .count();
                if let Some(bullet_val) = next_trimmed.strip_prefix('-') {
                    if next_indent >= line_indent
                        && (bullet_val.is_empty()
                            || bullet_val.starts_with(char::is_whitespace))
                    {
                        push_unique_glob(&mut globs, bullet_val.trim());
                        idx += 1;
                        continue;
                    }
                }
                break;
            }
            continue;
        }

        idx += 1;
    }

    globs
}

/// Evaluate whether a node's `path_globs` (if any) match the provided active workspace paths.
pub fn node_matches_active_paths(node_body: &str, active_paths: &[String]) -> PathGlobMatch {
    let globs = extract_path_globs_from_text(node_body);
    if globs.is_empty() {
        return PathGlobMatch::Unscoped;
    }
    let has_match = active_paths
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .any(|active_path| globs.iter().any(|glob| glob_matches_path(glob, active_path)));
    if has_match {
        PathGlobMatch::Matched
    } else {
        PathGlobMatch::Excluded
    }
}

/// Filter and boost recall hits against `active_paths`:
/// - When `active_paths.is_empty()`, returns `hits` unchanged.
/// - Excludes hits classified as [`PathGlobMatch::Excluded`].
/// - Boosts [`PathGlobMatch::Matched`] hits by `rrf_score *= 1.25`.
/// - Leaves [`PathGlobMatch::Unscoped`] hits unchanged.
/// - Re-sorts deterministically by `rrf_score DESC`, then `uid ASC`.
pub fn apply_path_globs_filter_and_boost(
    hits: Vec<RecallNodeHit>,
    active_paths: &[String],
) -> Vec<RecallNodeHit> {
    if active_paths.is_empty() || active_paths.iter().all(|p| p.trim().is_empty()) {
        return hits;
    }

    let mut out = Vec::with_capacity(hits.len());
    for mut hit in hits {
        match node_matches_active_paths(&hit.body, active_paths) {
            PathGlobMatch::Excluded => continue,
            PathGlobMatch::Matched => {
                hit.rrf_score *= PATH_GLOB_MATCH_BOOST;
                out.push(hit);
            }
            PathGlobMatch::Unscoped => {
                out.push(hit);
            }
        }
    }

    out.sort_by(|a, b| {
        b.rrf_score
            .partial_cmp(&a.rrf_score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.uid.cmp(&b.uid))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};

    fn sample_hit(uid: &str, body: &str, rrf_score: f64) -> RecallNodeHit {
        RecallNodeHit {
            uid: uid.to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: format!("Title {uid}"),
            body: body.to_string(),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Public,
            rrf_score,
            review_horizon_days: 90,
            review_due: false,
        }
    }

    #[test]
    fn extracts_inline_and_bullet_path_globs() {
        let inline_doc = "---\nuid: ADR-1\npath_globs: [src/auth/**, \"crates/billing/*.rs\"]\n---\nUse O_NOFOLLOW.";
        assert_eq!(
            extract_path_globs_from_text(inline_doc),
            vec!["src/auth/**".to_string(), "crates/billing/*.rs".to_string()]
        );

        let bullet_doc = "---\nuid: ADR-2\npath_globs:\n  - crates/cortex-core/src/**\n  - 'crates/cortex-cli/src/*.rs'\n---\nBody.";
        assert_eq!(
            extract_path_globs_from_text(bullet_doc),
            vec![
                "crates/cortex-core/src/**".to_string(),
                "crates/cortex-cli/src/*.rs".to_string()
            ]
        );
    }

    #[test]
    fn filters_excluded_and_boosts_matched_deterministically() {
        let hits = vec![
            sample_hit("ADR-UNSCOPED", "General architecture rule", 0.10),
            sample_hit(
                "ADR-MATCHED",
                "path_globs: [src/auth/**]\nAuth token rule",
                0.09,
            ),
            sample_hit(
                "ADR-EXCLUDED",
                "path_globs:\n  - src/billing/**\nBilling rule",
                0.20,
            ),
        ];
        let active = vec!["src/auth/jwt.rs".to_string()];
        let filtered = apply_path_globs_filter_and_boost(hits, &active);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].uid, "ADR-MATCHED");
        assert!((filtered[0].rrf_score - 0.1125).abs() < 1e-9);
        assert_eq!(filtered[1].uid, "ADR-UNSCOPED");
    }
}
