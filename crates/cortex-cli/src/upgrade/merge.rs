//! Deterministic 3-way line merge for edited managed templates and key-level YAML merge for
//! `_genesis/constitution.yaml` (`ADR-0001`).

#![forbid(unsafe_code)]

use cortex_core::sha256_hex;
use serde_yaml::Value as YamlValue;

/// Result of a 3-way line-level template merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreeWayMergeResult {
    /// Non-overlapping changes merged cleanly with zero conflict markers.
    Clean(String),
    /// Overlapping changes detected; output includes standard conflict markers.
    Conflict(String),
}

impl ThreeWayMergeResult {
    pub fn content(&self) -> &str {
        match self {
            Self::Clean(s) | Self::Conflict(s) => s,
        }
    }

    pub const fn has_conflicts(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }
}

/// Result of a key-level merge on `_genesis/constitution.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstitutionMergeResult {
    /// Managed keys updated cleanly while preserving all user axioms, identity, and custom keys.
    Merged { content: String, changed: bool },
    /// File could not be safely key-merged (e.g. invalid YAML); caller writes `.cortex-merge`.
    Conflict {
        merge_preview: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hunk {
    base_start: usize,
    base_end: usize,
    replacement: Vec<String>,
}

/// Compute LCS-aligned diff hunks transforming `base` lines into `target` lines.
fn diff_hunks(base: &[&str], target: &[&str]) -> Vec<Hunk> {
    let n = base.len();
    let m = target.len();

    // Guard against quadratic blowup on unexpectedly huge files by falling back to a single hunk.
    if n.saturating_mul(m) > 4_000_000 {
        if base == target {
            return Vec::new();
        }
        return vec![Hunk {
            base_start: 0,
            base_end: n,
            replacement: target.iter().map(|s| (*s).to_string()).collect(),
        }];
    }

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if base[i] == target[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    // Reconstruct matching `(base_idx, target_idx)` anchors.
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if base[i] == target[j] {
            anchors.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    anchors.push((n, m));

    let mut hunks = Vec::new();
    let (mut bi, mut ti) = (0usize, 0usize);
    for (ai, aj) in anchors {
        if bi < ai || ti < aj {
            hunks.push(Hunk {
                base_start: bi,
                base_end: ai,
                replacement: target[ti..aj].iter().map(|s| (*s).to_string()).collect(),
            });
        }
        bi = ai + 1;
        ti = aj + 1;
    }
    hunks
}

fn hunks_overlap(a: &Hunk, b: &Hunk) -> bool {
    if a.base_start == a.base_end && b.base_start == b.base_end {
        return a.base_start == b.base_start;
    }
    if a.base_start == a.base_end {
        return a.base_start >= b.base_start && a.base_start <= b.base_end;
    }
    if b.base_start == b.base_end {
        return b.base_start >= a.base_start && b.base_start <= a.base_end;
    }
    a.base_start < b.base_end && b.base_start < a.base_end
}

fn render_lines(lines: &[String], trailing_newline: bool) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    if trailing_newline {
        out.push('\n');
    }
    out
}

/// Perform a deterministic 3-way line merge across `(base, ours_user, theirs_template)`.
///
/// Non-overlapping edits merge cleanly (`ThreeWayMergeResult::Clean`); overlapping edits with
/// different content produce conflict markers (`ThreeWayMergeResult::Conflict`).
pub fn three_way_merge(
    base: &str,
    ours: &str,
    theirs: &str,
    target_label: &str,
) -> ThreeWayMergeResult {
    if ours == theirs {
        return ThreeWayMergeResult::Clean(ours.to_string());
    }
    if ours == base {
        return ThreeWayMergeResult::Clean(theirs.to_string());
    }
    if theirs == base {
        return ThreeWayMergeResult::Clean(ours.to_string());
    }

    let trailing_nl = ours.ends_with('\n') || theirs.ends_with('\n');
    let base_lines: Vec<&str> = base.lines().collect();
    let ours_lines: Vec<&str> = ours.lines().collect();
    let theirs_lines: Vec<&str> = theirs.lines().collect();

    let o_hunks = diff_hunks(&base_lines, &ours_lines);
    let t_hunks = diff_hunks(&base_lines, &theirs_lines);

    let mut out: Vec<String> = Vec::new();
    let mut had_conflict = false;
    let mut base_pos = 0usize;
    let (mut oi, mut ti) = (0usize, 0usize);

    while oi < o_hunks.len() || ti < t_hunks.len() {
        match (o_hunks.get(oi), t_hunks.get(ti)) {
            (Some(oh), None) => {
                for line in &base_lines[base_pos..oh.base_start] {
                    out.push((*line).to_string());
                }
                out.extend(oh.replacement.iter().cloned());
                base_pos = oh.base_end;
                oi += 1;
            }
            (None, Some(th)) => {
                for line in &base_lines[base_pos..th.base_start] {
                    out.push((*line).to_string());
                }
                out.extend(th.replacement.iter().cloned());
                base_pos = th.base_end;
                ti += 1;
            }
            (Some(oh), Some(th)) => {
                if !hunks_overlap(oh, th) {
                    if oh.base_start < th.base_start
                        || (oh.base_start == th.base_start && oh.base_end < th.base_end)
                    {
                        for line in &base_lines[base_pos..oh.base_start] {
                            out.push((*line).to_string());
                        }
                        out.extend(oh.replacement.iter().cloned());
                        base_pos = oh.base_end;
                        oi += 1;
                    } else {
                        for line in &base_lines[base_pos..th.base_start] {
                            out.push((*line).to_string());
                        }
                        out.extend(th.replacement.iter().cloned());
                        base_pos = th.base_end;
                        ti += 1;
                    }
                } else {
                    // Collect full transitive overlap cluster across both sides.
                    let span_start = oh.base_start.min(th.base_start);
                    let mut span_end = oh.base_end.max(th.base_end);
                    let o_start = oi;
                    let t_start = ti;
                    oi += 1;
                    ti += 1;
                    loop {
                        let mut grew = false;
                        while let Some(next_o) = o_hunks.get(oi) {
                            if next_o.base_start <= span_end {
                                span_end = span_end.max(next_o.base_end);
                                oi += 1;
                                grew = true;
                            } else {
                                break;
                            }
                        }
                        while let Some(next_t) = t_hunks.get(ti) {
                            if next_t.base_start <= span_end {
                                span_end = span_end.max(next_t.base_end);
                                ti += 1;
                                grew = true;
                            } else {
                                break;
                            }
                        }
                        if !grew {
                            break;
                        }
                    }

                    for line in &base_lines[base_pos..span_start] {
                        out.push((*line).to_string());
                    }

                    let ours_span = apply_hunks_on_span(&base_lines, span_start, span_end, &o_hunks[o_start..oi]);
                    let theirs_span = apply_hunks_on_span(&base_lines, span_start, span_end, &t_hunks[t_start..ti]);

                    if ours_span == theirs_span {
                        out.extend(ours_span);
                    } else {
                        had_conflict = true;
                        out.push("<<<<<<< local (user)".to_string());
                        out.extend(ours_span);
                        out.push("=======".to_string());
                        out.extend(theirs_span);
                        out.push(format!(">>>>>>> cortex-template ({target_label})"));
                    }
                    base_pos = span_end;
                }
            }
            (None, None) => break,
        }
    }

    for line in &base_lines[base_pos..] {
        out.push((*line).to_string());
    }

    let rendered = render_lines(&out, trailing_nl);
    if had_conflict {
        ThreeWayMergeResult::Conflict(rendered)
    } else {
        ThreeWayMergeResult::Clean(rendered)
    }
}

fn apply_hunks_on_span(
    base_lines: &[&str],
    span_start: usize,
    span_end: usize,
    hunks: &[Hunk],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = span_start;
    for h in hunks {
        if h.base_start > pos {
            for line in &base_lines[pos..h.base_start] {
                out.push((*line).to_string());
            }
        }
        out.extend(h.replacement.iter().cloned());
        pos = h.base_end;
    }
    if pos < span_end {
        for line in &base_lines[pos..span_end] {
            out.push((*line).to_string());
        }
    }
    out
}

/// Build a conflict-marked `.cortex-merge` preview when no historical base snapshot is available.
pub fn format_no_base_conflict_preview(ours: &str, theirs: &str, target_label: &str) -> String {
    let mut out = String::new();
    out.push_str("<<<<<<< local (user)\n");
    out.push_str(ours);
    if !ours.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("=======\n");
    out.push_str(theirs);
    if !theirs.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(">>>>>>> cortex-template ({target_label})\n"));
    out
}

/// Compute the deterministic SHA-256 hash of ONLY the Cortex-managed schema keys in
/// `_genesis/constitution.yaml` (`version`), excluding all user-owned sections (`project_id`,
/// `identity`, `expertise_map`, `axioms`, and any custom keys).
pub fn constitution_managed_keys_hash(yaml_str: &str) -> Result<String, String> {
    let val: YamlValue =
        serde_yaml::from_str(yaml_str).map_err(|e| format!("invalid constitution.yaml YAML: {e}"))?;
    let map = val
        .as_mapping()
        .ok_or_else(|| "constitution.yaml root must be a YAML mapping".to_string())?;
    let ver_key = YamlValue::String("version".to_string());
    let ver_val = map
        .get(&ver_key)
        .and_then(YamlValue::as_str)
        .unwrap_or("3.3");
    let canonical = format!("constitution_managed_schema_version={ver_val}\n");
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Perform a non-destructive key-level merge on `_genesis/constitution.yaml`.
///
/// - User axioms (`axioms`), `identity`, `expertise_map`, `project_id`, and any custom user keys
///   are ALWAYS preserved verbatim.
/// - Only missing structural defaults or Cortex-managed schema keys (`version` when equal to
///   `expected_base_schema_version`) are updated.
pub fn merge_constitution_yaml_keys(
    existing_yaml: &str,
    target_template_yaml: &str,
    target_label: &str,
) -> ConstitutionMergeResult {
    let existing_val: YamlValue = match serde_yaml::from_str(existing_yaml) {
        Ok(v) => v,
        Err(e) => {
            return ConstitutionMergeResult::Conflict {
                merge_preview: format_no_base_conflict_preview(
                    existing_yaml,
                    target_template_yaml,
                    target_label,
                ),
                reason: format!("invalid existing constitution.yaml: {e}"),
            };
        }
    };
    let target_val: YamlValue = match serde_yaml::from_str(target_template_yaml) {
        Ok(v) => v,
        Err(e) => {
            return ConstitutionMergeResult::Conflict {
                merge_preview: format_no_base_conflict_preview(
                    existing_yaml,
                    target_template_yaml,
                    target_label,
                ),
                reason: format!("invalid target constitution template: {e}"),
            };
        }
    };

    let (Some(mut existing_map), Some(target_map)) =
        (existing_val.as_mapping().cloned(), target_val.as_mapping())
    else {
        return ConstitutionMergeResult::Conflict {
            merge_preview: format_no_base_conflict_preview(
                existing_yaml,
                target_template_yaml,
                target_label,
            ),
            reason: "constitution.yaml root must be a YAML mapping".to_string(),
        };
    };

    let mut changed = false;

    // 1. Update managed `version` key if target template specifies a different schema version.
    let version_key = YamlValue::String("version".to_string());
    if let Some(target_ver) = target_map.get(&version_key)
        && existing_map.get(&version_key) != Some(target_ver)
    {
        existing_map.insert(version_key, target_ver.clone());
        changed = true;
    }

    // 2. Add any brand-new top-level template keys that do not exist yet, without touching any
    //    existing user key (`project_id`, `identity`, `expertise_map`, `axioms`, custom keys).
    for (k, v) in target_map {
        if !existing_map.contains_key(k) {
            existing_map.insert(k.clone(), v.clone());
            changed = true;
        }
    }

    if !changed {
        return ConstitutionMergeResult::Merged {
            content: existing_yaml.to_string(),
            changed: false,
        };
    }

    match serde_yaml::to_string(&YamlValue::Mapping(existing_map)) {
        Ok(rendered) => ConstitutionMergeResult::Merged {
            content: rendered,
            changed: true,
        },
        Err(e) => ConstitutionMergeResult::Conflict {
            merge_preview: format_no_base_conflict_preview(
                existing_yaml,
                target_template_yaml,
                target_label,
            ),
            reason: format!("failed serializing merged constitution.yaml: {e}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_merge_handles_clean_and_conflicting_edits() {
        let base = "line1\nline2\nline3\nline4\nline5\n";
        let ours = "line1-user\nline2\nline3\nline4\nline5\n";
        let theirs = "line1\nline2\nline3\nline4\nline5-template\n";
        let clean = three_way_merge(base, ours, theirs, "3.6.0");
        assert_eq!(
            clean,
            ThreeWayMergeResult::Clean("line1-user\nline2\nline3\nline4\nline5-template\n".to_string())
        );

        let theirs_conflict = "line1-template\nline2\nline3\nline4\nline5\n";
        let conflict = three_way_merge(base, ours, theirs_conflict, "3.6.0");
        assert!(conflict.has_conflicts());
        assert!(conflict.content().contains("<<<<<<< local (user)"));
        assert!(conflict.content().contains("line1-user"));
        assert!(conflict.content().contains("line1-template"));
        assert!(conflict.content().contains(">>>>>>> cortex-template (3.6.0)"));
    }

    #[test]
    fn constitution_key_merge_preserves_user_axioms_and_custom_keys() {
        let existing = "\
version: \"3.3\"
project_id: \"acme/billing\"
identity:
  profile: \"Custom User Profile\"
  primary_language: \"tr\"
  preserve_english_terms: true
axioms:
  - id: \"AX-CUSTOM-99\"
    statement: \"Never drop user data\"
    reversibility: \"one_way_door\"
    weight: 0.99
    review_horizon_days: 90
";
        let target = "\
version: \"3.4\"
identity:
  profile: \"Default\"
  primary_language: \"en\"
  preserve_english_terms: true
new_template_field: \"enabled\"
axioms: []
";
        let res = merge_constitution_yaml_keys(existing, target, "3.6.0");
        match res {
            ConstitutionMergeResult::Merged { content, changed } => {
                assert!(changed);
                assert!(content.contains("AX-CUSTOM-99"));
                assert!(content.contains("Never drop user data"));
                assert!(content.contains("Custom User Profile"));
                assert!(content.contains("acme/billing"));
                assert!(content.contains("new_template_field"));
                assert!(content.contains("3.4"));
            }
            ConstitutionMergeResult::Conflict { reason, .. } => {
                panic!("expected clean key merge, got conflict: {reason}");
            }
        }

        // Changing user axioms MUST NOT change `constitution_managed_keys_hash`.
        let h1 = constitution_managed_keys_hash(existing).unwrap();
        let edited_axiom = existing.replace("Never drop user data", "Always encrypt PII");
        let h2 = constitution_managed_keys_hash(&edited_axiom).unwrap();
        assert_eq!(h1, h2);
    }
}
