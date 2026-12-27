//! Scoped `path_globs` extraction, active workspace path matching, and deterministic
//! `1.25x` RRF score boosting / out-of-scope filtering for `recall_context` (`P1-DEVFLOW`).

#![forbid(unsafe_code)]

use crate::critic::glob_matches_path;
use crate::retrieval::RecallNodeHit;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Multiplicative RRF boost applied to recall hits whose `path_globs` match active paths.
pub const PATH_GLOB_MATCH_BOOST: f64 = 1.25;

/// Multiplicative RRF demotion applied to `PathGlobMatch::Excluded` hits rescued when a query
/// explicitly cites the ADR's UID or strongly pierces its normative `## Decision` clauses (`Step 4`).
pub const PATH_GLOB_EXCLUDED_RESCUE_PENALTY: f64 = 0.65;

/// Maximum number of `PathGlobMatch::Excluded` hits that may be rescued per recall query.
pub const MAX_RESCUED_EXCLUDED_HITS: usize = 2;

/// Scoping mode controlling how active workspace paths influence `path_globs` recall ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PathGlobScopeMode {
    /// Strict filtering for explicit structured editor/CLI/MCP `active_paths`: applies the `1.25x`
    /// match boost and excludes non-matching scoped nodes (subject to explicit-UID / normative
    /// piercing rescue).
    #[default]
    StrictFilter,
    /// Non-destructive boost-only mode for prose-inferred fallback paths: applies the `1.25x`
    /// match boost to matching nodes while never excluding or demoting non-matching scoped nodes
    /// (preventing over-exclusion when a prompt casually mentions a file path).
    BoostOnly,
}

/// Disposition for a `PathGlobMatch::Excluded` recall candidate during query-aware path scoping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludedRescueDecision {
    /// Exclude the out-of-scope hit (default `ADR-0003` §4 behavior).
    Exclude,
    /// Rescue a dual-channel strongly pierced hit into Tier 2 (`0.65x` score penalty, strictly
    /// below `Matched` and `RescueExplicitUid`, competing with `Unscoped` by score with `Unscoped`
    /// winning exact ties).
    RescuePierced,
    /// Rescue an explicitly UID-cited hit into Tier 2 (strictly below `Matched`, prioritized above
    /// `Unscoped` and inferred rescues so weak 2-hop `Unscoped` graph neighbors cannot evict it).
    RescueExplicitUid,
}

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
    if let Some(clean) = clean_glob_token(candidate)
        && !out.contains(&clean)
    {
        out.push(clean);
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
                if let Some(bullet_val) = next_trimmed.strip_prefix('-')
                    && next_indent >= line_indent
                    && (bullet_val.is_empty()
                        || bullet_val.starts_with(char::is_whitespace))
                {
                    push_unique_glob(&mut globs, bullet_val.trim());
                    idx += 1;
                    continue;
                }
                break;
            }
            continue;
        }

        idx += 1;
    }

    globs
}

/// Returns `true` when `active_paths` contains at least one path that normalizes to a non-empty
/// workspace-relative target (ignoring blank entries and bare `.`, `./`, or `/` roots).
pub fn has_meaningful_active_paths(active_paths: &[String]) -> bool {
    active_paths.iter().any(|p| {
        let norm = p.trim().replace('\\', "/");
        let stripped = norm.trim_start_matches("./").trim_matches('/');
        !stripped.is_empty() && stripped != "."
    })
}

/// Outcome of recall-only `path_globs` + `exclude_path_globs` evaluation (`ADR-20261222-BD73E9` §4.1).
/// `explicitly_excluded` is `true` iff every meaningful active path matched an `exclude_path_globs`
/// pattern, blocking implicit `RescuePierced` (only `RescueExplicitUid` may rescue explicit exclusions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathGlobEval {
    pub match_kind: PathGlobMatch,
    pub explicitly_excluded: bool,
}

/// Evaluate recall-only `path_globs` and `exclude_path_globs` against `active_paths`.
/// `exclude_path_globs` is strictly recall-only and NEVER narrows `ADR-0004` `DecisionScopeTarget`.
pub fn evaluate_node_path_scope_with_excludes(
    node_body: &str,
    exclude_path_globs: &[String],
    active_paths: &[String],
) -> PathGlobEval {
    let meaningful: Vec<&str> = active_paths
        .iter()
        .map(|p| p.trim())
        .filter(|p| {
            let norm = p.replace('\\', "/");
            let stripped = norm.trim_start_matches("./").trim_matches('/');
            !stripped.is_empty() && stripped != "."
        })
        .collect();
    if meaningful.is_empty() {
        return PathGlobEval {
            match_kind: PathGlobMatch::Unscoped,
            explicitly_excluded: false,
        };
    }

    let clean_excludes: Vec<&str> = exclude_path_globs
        .iter()
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
        .collect();
    let surviving: Vec<&str> = if clean_excludes.is_empty() {
        meaningful
    } else {
        meaningful
            .into_iter()
            .filter(|p| !clean_excludes.iter().any(|ex| glob_matches_path(ex, p)))
            .collect()
    };
    if surviving.is_empty() {
        return PathGlobEval {
            match_kind: PathGlobMatch::Excluded,
            explicitly_excluded: true,
        };
    }

    let globs = extract_path_globs_from_text(node_body);
    if globs.is_empty() {
        return PathGlobEval {
            match_kind: PathGlobMatch::Unscoped,
            explicitly_excluded: false,
        };
    }
    let has_match = surviving
        .iter()
        .any(|active_path| globs.iter().any(|glob| glob_matches_path(glob, active_path)));
    PathGlobEval {
        match_kind: if has_match {
            PathGlobMatch::Matched
        } else {
            PathGlobMatch::Excluded
        },
        explicitly_excluded: false,
    }
}

/// Evaluate whether a node's `path_globs` (if any) match the provided active workspace paths.
pub fn node_matches_active_paths(node_body: &str, active_paths: &[String]) -> PathGlobMatch {
    evaluate_node_path_scope_with_excludes(node_body, &[], active_paths).match_kind
}

/// Filter and boost recall hits against `active_paths`:
/// - When `active_paths` has no meaningful paths, returns `hits` unchanged.
/// - Excludes hits classified as [`PathGlobMatch::Excluded`].
/// - Boosts [`PathGlobMatch::Matched`] hits by `rrf_score *= 1.25`.
/// - Leaves [`PathGlobMatch::Unscoped`] hits unchanged.
/// - Re-sorts deterministically by `rrf_score DESC`, then `uid ASC`.
fn cmp_hit_recency_tiebreak(a: &RecallNodeHit, b: &RecallNodeHit) -> Ordering {
    crate::util::parse_canonical_utc_sort_key(&b.valid_from)
        .cmp(&crate::util::parse_canonical_utc_sort_key(&a.valid_from))
        .then_with(|| b.wal_seq.cmp(&a.wal_seq))
        .then_with(|| a.uid.cmp(&b.uid))
}

pub fn apply_path_globs_filter_and_boost(
    hits: Vec<RecallNodeHit>,
    active_paths: &[String],
) -> Vec<RecallNodeHit> {
    if !has_meaningful_active_paths(active_paths) {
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
            .total_cmp(&a.rrf_score)
            .then_with(|| cmp_hit_recency_tiebreak(a, b))
    });
    out
}

/// Query-aware path-glob scoping preserving `ADR-0003` §4 prioritization:
/// - Tier 1: `Matched` hits (boosted `1.25x`), strictly first.
/// - Tier 2: `RescueExplicitUid` hits (user explicitly cited UID), followed by `Unscoped` and
///   at most `max_rescued` `0.65x`-penalized `RescuePierced` hits competing by `rrf_score DESC`
///   (with `Unscoped` winning exact score ties), so direct `Unscoped` hits still outrank penalized
///   rescues while weak `0.35x` 2-hop `Unscoped` graph neighbors can never evict a Rank-1 rescued
///   or explicitly UID-cited ADR (`Step 4` Round-2 Blocking #3).
pub fn apply_path_globs_filter_and_boost_with_rescue<F>(
    hits: Vec<RecallNodeHit>,
    active_paths: &[String],
    max_rescued: usize,
    mut classify_excluded: F,
) -> Vec<RecallNodeHit>
where
    F: FnMut(&RecallNodeHit) -> ExcludedRescueDecision,
{
    apply_path_globs_filter_and_boost_with_excludes_and_rescue(
        hits,
        active_paths,
        max_rescued,
        |_| &[],
        |hit, _| classify_excluded(hit),
    )
}

/// Recall-only `path_globs` + `exclude_path_globs` filter, boost, and normative rescue.
/// When `eval.explicitly_excluded == true`, ONLY `ExcludedRescueDecision::RescueExplicitUid`
/// is permitted (implicit `RescuePierced` is blocked).
pub fn apply_path_globs_filter_and_boost_with_excludes_and_rescue<'a, E, F>(
    hits: Vec<RecallNodeHit>,
    active_paths: &[String],
    max_rescued: usize,
    excludes_for_hit: E,
    classify_excluded: F,
) -> Vec<RecallNodeHit>
where
    E: Fn(&RecallNodeHit) -> &'a [String],
    F: FnMut(&RecallNodeHit, bool) -> ExcludedRescueDecision,
{
    apply_path_globs_filter_and_boost_with_excludes_rescue_and_tiers(
        hits,
        active_paths,
        max_rescued,
        excludes_for_hit,
        classify_excluded,
    )
    .into_iter()
    .map(|(hit, _)| hit)
    .collect()
}

/// Same as [`apply_path_globs_filter_and_boost_with_excludes_and_rescue`], also returning each
/// surviving hit's strict tier (`0 = Matched` or unscoped passthrough when `active_paths` has no
/// meaningful paths, `1 = RescueExplicitUid`, `2 = Unscoped` or `RescuePierced`) so downstream
/// ranking preserves strict tier precedence without re-parsing `path_globs`.
pub(crate) fn apply_path_globs_filter_and_boost_with_excludes_rescue_and_tiers<'a, E, F>(
    hits: Vec<RecallNodeHit>,
    active_paths: &[String],
    max_rescued: usize,
    excludes_for_hit: E,
    mut classify_excluded: F,
) -> Vec<(RecallNodeHit, u8)>
where
    E: Fn(&RecallNodeHit) -> &'a [String],
    F: FnMut(&RecallNodeHit, bool) -> ExcludedRescueDecision,
{
    if !has_meaningful_active_paths(active_paths) {
        return hits.into_iter().map(|hit| (hit, 0u8)).collect();
    }

    let mut matched: Vec<RecallNodeHit> = Vec::new();
    let mut unscoped: Vec<RecallNodeHit> = Vec::new();
    let mut rescued: Vec<(bool, RecallNodeHit)> = Vec::new();

    for mut hit in hits {
        let eval = evaluate_node_path_scope_with_excludes(
            &hit.body,
            excludes_for_hit(&hit),
            active_paths,
        );
        match eval.match_kind {
            PathGlobMatch::Matched => {
                hit.rrf_score *= PATH_GLOB_MATCH_BOOST;
                matched.push(hit);
            }
            PathGlobMatch::Unscoped => {
                unscoped.push(hit);
            }
            PathGlobMatch::Excluded => {
                if max_rescued == 0 {
                    continue;
                }
                match classify_excluded(&hit, eval.explicitly_excluded) {
                    ExcludedRescueDecision::Exclude => continue,
                    ExcludedRescueDecision::RescuePierced if eval.explicitly_excluded => continue,
                    ExcludedRescueDecision::RescuePierced => {
                        hit.rrf_score *= PATH_GLOB_EXCLUDED_RESCUE_PENALTY;
                        rescued.push((false, hit));
                    }
                    ExcludedRescueDecision::RescueExplicitUid => {
                        hit.rrf_score *= PATH_GLOB_EXCLUDED_RESCUE_PENALTY;
                        rescued.push((true, hit));
                    }
                }
            }
        }
    }

    let cmp_hit = |a: &RecallNodeHit, b: &RecallNodeHit| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| cmp_hit_recency_tiebreak(a, b))
    };
    matched.sort_by(cmp_hit);
    rescued.sort_by(|(a_uid, a_hit), (b_uid, b_hit)| {
        b_uid
            .cmp(a_uid)
            .then_with(|| b_hit.rrf_score.total_cmp(&a_hit.rrf_score))
            .then_with(|| cmp_hit_recency_tiebreak(a_hit, b_hit))
    });
    rescued.truncate(max_rescued);

    // Combine explicit-UID rescues, Unscoped hits, and score-penalized inferred rescues in Tier 2:
    // `(is_explicit_uid DESC, rrf_score DESC, is_unscoped DESC, recency DESC, uid ASC)`.
    let mut tier2: Vec<(bool, bool, RecallNodeHit)> =
        Vec::with_capacity(unscoped.len() + rescued.len());
    for h in unscoped {
        tier2.push((false, true, h));
    }
    for (is_explicit_uid, h) in rescued {
        tier2.push((is_explicit_uid, false, h));
    }
    tier2.sort_by(|(a_exp, a_unsc, a_hit), (b_exp, b_unsc, b_hit)| {
        b_exp
            .cmp(a_exp)
            .then_with(|| b_hit.rrf_score.total_cmp(&a_hit.rrf_score))
            .then_with(|| b_unsc.cmp(a_unsc))
            .then_with(|| cmp_hit_recency_tiebreak(a_hit, b_hit))
    });

    let mut out = Vec::with_capacity(matched.len() + tier2.len());
    out.extend(matched.into_iter().map(|h| (h, 0u8)));
    out.extend(
        tier2
            .into_iter()
            .map(|(is_explicit_uid, _, h)| (h, if is_explicit_uid { 1u8 } else { 2u8 })),
    );
    out
}

/// Apply the `1.25x` [`PATH_GLOB_MATCH_BOOST`] to recall hits matching `boost_paths` without
/// excluding or penalizing non-matching scoped hits.
pub fn apply_path_globs_boost_only(
    hits: Vec<RecallNodeHit>,
    boost_paths: &[String],
) -> Vec<RecallNodeHit> {
    apply_path_globs_boost_only_with_excludes(hits, boost_paths, |_| &[])
}

/// Apply `1.25x` [`PATH_GLOB_MATCH_BOOST`] while respecting each node's `exclude_path_globs`:
/// explicitly excluded hits are never dropped in `BoostOnly` mode and receive zero boost.
pub fn apply_path_globs_boost_only_with_excludes<'a, E>(
    mut hits: Vec<RecallNodeHit>,
    boost_paths: &[String],
    excludes_for_hit: E,
) -> Vec<RecallNodeHit>
where
    E: Fn(&RecallNodeHit) -> &'a [String],
{
    if !has_meaningful_active_paths(boost_paths) {
        return hits;
    }
    for hit in &mut hits {
        let eval =
            evaluate_node_path_scope_with_excludes(&hit.body, excludes_for_hit(hit), boost_paths);
        if eval.match_kind == PathGlobMatch::Matched {
            hit.rrf_score *= PATH_GLOB_MATCH_BOOST;
        }
    }
    hits.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| cmp_hit_recency_tiebreak(a, b))
    });
    hits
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
            valid_from: String::new(),
            wal_seq: 0,
            review_horizon_days: 90,
            review_due: false,
            omitted_clauses: 0,
            total_clauses: 0,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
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

    #[test]
    fn step4_rescue_orders_matched_then_explicit_then_score_competing_tier2_and_caps_rescued() {
        let hits = vec![
            sample_hit("ADR-UNSCOPED", "General architecture rule", 0.15),
            sample_hit(
                "ADR-MATCHED",
                "path_globs: [crates/cortex-core/src/ugate/**]\nU-Gate stop-word ban",
                0.08,
            ),
            sample_hit(
                "ADR-PIERCED-A",
                "path_globs: [crates/cortex-sys/**]\nForbid unsafe_code",
                0.30,
            ),
            sample_hit(
                "ADR-EXPLICIT-UID",
                "path_globs: [crates/other/**]\nExplicitly cited UID",
                0.05,
            ),
            sample_hit(
                "ADR-PIERCED-B",
                "path_globs: [services/billing/**]\nSecond inferred rescue",
                0.25,
            ),
            sample_hit(
                "ADR-EXCLUDED-NOISE",
                "path_globs: [services/unrelated/**]\nUnrelated",
                0.90,
            ),
        ];
        let active = vec!["crates/cortex-core/src/ugate/mod.rs".to_string()];
        let out = apply_path_globs_filter_and_boost_with_rescue(hits, &active, 2, |h| {
            match h.uid.as_str() {
                "ADR-EXPLICIT-UID" => ExcludedRescueDecision::RescueExplicitUid,
                "ADR-PIERCED-A" | "ADR-PIERCED-B" => ExcludedRescueDecision::RescuePierced,
                _ => ExcludedRescueDecision::Exclude,
            }
        });
        let uids: Vec<&str> = out.iter().map(|h| h.uid.as_str()).collect();
        assert_eq!(
            uids,
            vec![
                "ADR-MATCHED",
                "ADR-EXPLICIT-UID",
                "ADR-PIERCED-A",
                "ADR-UNSCOPED",
            ],
            "Tier 1 Matched strictly leads; Tier 2 orders explicit UID first then score-competing penalized rescues (0.195) vs unscoped (0.15), capped at max_rescued=2"
        );
        assert!((out[0].rrf_score - 0.10).abs() < 1e-9);
        assert!((out[1].rrf_score - 0.05 * PATH_GLOB_EXCLUDED_RESCUE_PENALTY).abs() < 1e-9);
        assert!((out[2].rrf_score - 0.30 * PATH_GLOB_EXCLUDED_RESCUE_PENALTY).abs() < 1e-9);
        assert!((out[3].rrf_score - 0.15).abs() < 1e-9);
    }

    #[test]
    fn step4_direct_unscoped_beats_penalized_rescue_which_beats_weak_2hop_unscoped_graph_neighbor() {
        // Real RRF magnitudes: Rank-1 Vec+FTS (~0.0328), 2-hop graph-only Unscoped (~0.0056).
        let hits = vec![
            sample_hit("ADR-UNSCOPED-DIRECT", "Direct unscoped rule", 0.0328),
            sample_hit(
                "ADR-PIERCED-RANK1",
                "path_globs: [crates/cortex-sys/**]\nForbid unsafe_code",
                0.0328,
            ),
            sample_hit("ADR-UNSCOPED-2HOP-1", "Weak 2-hop unscoped neighbor 1", 0.0056),
            sample_hit("ADR-UNSCOPED-2HOP-2", "Weak 2-hop unscoped neighbor 2", 0.0055),
            sample_hit("ADR-UNSCOPED-TIE", "Exact tie with penalized rescue", 0.0328 * PATH_GLOB_EXCLUDED_RESCUE_PENALTY),
        ];
        let active = vec!["crates/cortex-core/src/fs_safe.rs".to_string()];
        let out = apply_path_globs_filter_and_boost_with_rescue(hits, &active, 2, |h| {
            if h.uid == "ADR-PIERCED-RANK1" {
                ExcludedRescueDecision::RescuePierced
            } else {
                ExcludedRescueDecision::Exclude
            }
        });
        let uids: Vec<&str> = out.iter().map(|h| h.uid.as_str()).collect();
        assert_eq!(
            uids,
            vec![
                "ADR-UNSCOPED-DIRECT",
                "ADR-UNSCOPED-TIE",
                "ADR-PIERCED-RANK1",
                "ADR-UNSCOPED-2HOP-1",
                "ADR-UNSCOPED-2HOP-2",
            ],
            "Direct Unscoped > tie-breaking Unscoped > penalized Rank-1 RescuePierced > weak 2-hop Unscoped graph neighbors"
        );
    }

    #[test]
    fn has_meaningful_active_paths_ignores_root_placeholders_and_preserves_dotfiles() {
        assert!(!has_meaningful_active_paths(&[]));
        assert!(!has_meaningful_active_paths(&[
            "".to_string(),
            "   ".to_string(),
            ".".to_string(),
            "./".to_string(),
            "/".to_string(),
            "\\".to_string(),
        ]));
        assert!(has_meaningful_active_paths(&["src/lib.rs".to_string()]));
        assert!(has_meaningful_active_paths(&["./src/lib.rs".to_string()]));
        assert!(has_meaningful_active_paths(&[".env".to_string()]));
    }

    #[test]
    fn boost_only_mode_lifts_matching_adrs_without_excluding_non_matching_scoped_adrs() {
        let mk = |uid: &str, glob: Option<&str>, score: f64| RecallNodeHit {
            uid: uid.to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: uid.to_string(),
            body: match glob {
                Some(g) => format!("path_globs: [\"{g}\"]\n## Decision\n- Enforce {uid}."),
                None => format!("## Decision\n- Enforce {uid}."),
            },
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Public,
            rrf_score: score,
            valid_from: String::new(),
            wal_seq: 0,
            review_horizon_days: 180,
            review_due: false,
            omitted_clauses: 0,
            total_clauses: 0,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        };
        let hits = vec![
            mk("ADR-OTHER-SCOPED", Some("crates/other/**"), 0.030),
            mk("ADR-UNSCOPED", None, 0.028),
            mk("ADR-MATCHED", Some("crates/cortex-core/src/db/**"), 0.026),
        ];
        // `0.026 * 1.25 = 0.0325 > 0.030`, lifting ADR-MATCHED to #1 while keeping BOTH
        // ADR-OTHER-SCOPED (unpenalized 0.030) and ADR-UNSCOPED (0.028) intact.
        let boosted = apply_path_globs_boost_only(
            hits.clone(),
            &["crates/cortex-core/src/db/revoked.rs".to_string()],
        );
        let uids: Vec<&str> = boosted.iter().map(|h| h.uid.as_str()).collect();
        assert_eq!(uids, vec!["ADR-MATCHED", "ADR-OTHER-SCOPED", "ADR-UNSCOPED"]);
        assert!((boosted[0].rrf_score - 0.0325).abs() < 1e-9);
        assert!((boosted[1].rrf_score - 0.030).abs() < 1e-9);

        // Non-meaningful paths leave input order and scores untouched.
        let unchanged = apply_path_globs_boost_only(hits, &[".".to_string(), "".to_string()]);
        assert_eq!(unchanged[0].uid, "ADR-OTHER-SCOPED");
    }

    #[test]
    fn path_globs_tiebreak_prefers_newer_valid_from_and_higher_wal_seq() {
        let mut older = sample_hit("ADR-0026", "path_globs: [\"src/net/**\"]\nOld rule", 0.030);
        older.valid_from = "2026-12-07T00:00:00Z".to_string();
        older.wal_seq = 10;

        let mut newer = sample_hit("ADR-0031", "path_globs: [\"src/net/**\"]\nNew rule", 0.030);
        newer.valid_from = "2026-12-15T00:00:00Z".to_string();
        newer.wal_seq = 20;

        let ranked = apply_path_globs_filter_and_boost(
            vec![older, newer],
            &["src/net/egress.rs".to_string()],
        );
        assert_eq!(ranked[0].uid, "ADR-0031");
        assert_eq!(ranked[1].uid, "ADR-0026");
    }
}
