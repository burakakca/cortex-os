//! Deterministic O(|P|*|S|) glob matcher, boundary-aware keyword matching, and declarative
//! `routing_guards` evaluation (`DF-314-40`, `ADR-0025` §4.1).

#![forbid(unsafe_code)]

use super::schema::PackRoutingGuards;
use crate::scip_ingest::ScipNeighborHit;
use std::collections::HashSet;

fn segment_wildcard_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&text[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn segment_wildcard_match(pattern_str: &str, text_str: &str) -> bool {
    if pattern_str.is_ascii() && text_str.is_ascii() {
        return segment_wildcard_match_ascii(pattern_str.as_bytes(), text_str.as_bytes());
    }
    let pattern: Vec<char> = pattern_str.chars().collect();
    let text: Vec<char> = text_str.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == '?'
                || pattern[pi].eq_ignore_ascii_case(&text[ti])
                || pattern[pi].to_lowercase().eq(text[ti].to_lowercase()))
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

const STACK_DP_CAP: usize = 64;

fn match_segments_deduped(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    let m = path_segs.len();
    if m < STACK_DP_CAP {
        let mut dp = [false; STACK_DP_CAP];
        let mut next = [false; STACK_DP_CAP];
        dp[0] = true;
        for &pat in pat_segs {
            if pat == "**" {
                next[0] = dp[0];
                for j in 1..=m {
                    next[j] = dp[j] || next[j - 1];
                }
            } else {
                next[0] = false;
                for j in 1..=m {
                    next[j] = dp[j - 1] && segment_wildcard_match(pat, path_segs[j - 1]);
                }
            }
            std::mem::swap(&mut dp, &mut next);
        }
        return dp[m];
    }

    let mut dp = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    dp[0] = true;
    for &pat in pat_segs {
        if pat == "**" {
            next[0] = dp[0];
            for j in 1..=m {
                next[j] = dp[j] || next[j - 1];
            }
        } else {
            next[0] = false;
            for j in 1..=m {
                next[j] = dp[j - 1] && segment_wildcard_match(pat, path_segs[j - 1]);
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }
    dp[m]
}

/// Split a raw path into slash-normalized non-empty segments matching [`glob_matches_path`].
pub(crate) fn split_normalized_path_segments(raw_path: &str) -> Vec<&str> {
    let norm = raw_path.trim().trim_start_matches("./").trim_matches('/');
    if norm.is_empty() {
        return Vec::new();
    }
    norm.split('/').filter(|s| !s.is_empty()).collect()
}

/// Compute a context-free per-char lowercase lookup key matching [`segment_wildcard_match`].
///
/// Uses `char::to_lowercase` rather than `str::to_lowercase` so context-sensitive Unicode mappings
/// (such as Greek final sigma `Σ` -> `ς` vs `σ`) stay identical to [`glob_matches_path`].
pub(crate) fn normalized_segments_literal_key(segs: &[&str]) -> String {
    let mut out = String::new();
    for (idx, seg) in segs.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        if seg.is_ascii() {
            out.push_str(&seg.to_ascii_lowercase());
        } else {
            for ch in seg.chars() {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Compute a normalized lowercase lookup key for literal path matching (`None` when empty).
pub(crate) fn normalized_literal_glob_key(raw: &str) -> Option<String> {
    let segs = split_normalized_path_segments(raw);
    if segs.is_empty() {
        return None;
    }
    Some(normalized_segments_literal_key(&segs))
}

/// Pre-compiled slash-normalized glob pattern with consecutive `**` collapsed and zero-alloc DP.
pub(crate) struct CompiledGlob<'a> {
    pat_segs: Vec<&'a str>,
}

impl<'a> CompiledGlob<'a> {
    pub(crate) fn compile(glob_pattern: &'a str) -> Option<Self> {
        let norm_pat = glob_pattern
            .trim()
            .trim_start_matches("./")
            .trim_matches('/');
        if norm_pat.is_empty() {
            return None;
        }
        let mut pat_segs = Vec::new();
        for seg in norm_pat.split('/').filter(|s| !s.is_empty()) {
            if seg == "**" && pat_segs.last() == Some(&"**") {
                continue;
            }
            pat_segs.push(seg);
        }
        if pat_segs.is_empty() {
            return None;
        }
        Some(Self { pat_segs })
    }

    pub(crate) fn matches_segments(&self, path_segs: &[&str]) -> bool {
        if path_segs.is_empty() {
            return false;
        }
        match_segments_deduped(&self.pat_segs, path_segs)
    }
}

/// Deterministic slash-normalized path glob matcher supporting `**`, `*`, and `?`.
pub fn glob_matches_path(glob_pattern: &str, raw_path: &str) -> bool {
    let Some(compiled) = CompiledGlob::compile(glob_pattern) else {
        return false;
    };
    let path_segs = split_normalized_path_segments(raw_path);
    compiled.matches_segments(&path_segs)
}

pub(super) fn normalize_tag_token(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// Match a lowercased domain tag or symbol keyword against `raw`/`lower` (`DF-314-40`).
/// Short tokens (`len <= 4`) require ASCII non-alphanumeric or camelCase boundaries on `raw`
/// so `"catalog"`/`"rapid"`/`"monkey"`/`"walk"` do not false-match `"log"`/`"api"`/`"key"`/`"wal"`;
/// longer tokens (`len >= 5`) preserve `.contains()` so `"embed"` still matches `"embeddings"`.
pub(crate) fn keyword_matches_haystack(raw: &str, lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    if needle_lower.len() >= 5 {
        return lower.contains(needle_lower);
    }
    if raw.len() != lower.len() {
        return false;
    }
    let raw_bytes = raw.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(needle_lower) {
        let start = offset + rel;
        let end = start + needle_lower.len();
        if !raw.is_char_boundary(start) || !raw.is_char_boundary(end) {
            offset = start + lower[start..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let first = raw_bytes[start];
        let last = raw_bytes[end - 1];
        let prev_ch = raw[..start].chars().next_back();
        let next_ch = raw[end..].chars().next();
        let left_ok = prev_ch.is_none_or(|p| {
            !p.is_alphanumeric()
                || ((p.is_ascii_lowercase() || p.is_ascii_digit()) && first.is_ascii_uppercase())
                || (p.is_ascii_uppercase()
                    && first.is_ascii_uppercase()
                    && raw_bytes.get(start + 1).is_some_and(u8::is_ascii_lowercase))
        });
        let right_ok = next_ch.is_none_or(|n| {
            !n.is_alphanumeric()
                || (last.is_ascii_lowercase() && n.is_ascii_uppercase())
                || (last.is_ascii_uppercase()
                    && n.is_ascii_uppercase()
                    && raw_bytes.get(end + 1).is_some_and(u8::is_ascii_lowercase))
        });
        if left_ok && right_ok {
            return true;
        }
        offset = start + lower[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

pub(super) enum GuardSuppression {
    Inactive,
    SkipAmbiguous(HashSet<String>),
    SuppressAllKeywords,
}

impl GuardSuppression {
    pub(super) fn skips_token(&self, token_lower: &str) -> bool {
        match self {
            Self::Inactive => false,
            Self::SkipAmbiguous(set) => set.contains(token_lower),
            Self::SuppressAllKeywords => true,
        }
    }
}

fn any_signal_matches_context(
    signals: &[String],
    changed_files: &[String],
    hint_raw: &str,
    hint_lower: &str,
    one_hop_neighbors: &[ScipNeighborHit],
) -> bool {
    if signals.is_empty() {
        return false;
    }
    let lowered: Vec<String> = signals
        .iter()
        .map(|s| normalize_tag_token(s))
        .filter(|s| !s.is_empty())
        .collect();
    if lowered.is_empty() {
        return false;
    }
    if !hint_lower.is_empty()
        && lowered
            .iter()
            .any(|sig| keyword_matches_haystack(hint_raw, hint_lower, sig))
    {
        return true;
    }
    for cf in changed_files {
        let cf_lower = cf.to_ascii_lowercase();
        if lowered
            .iter()
            .any(|sig| keyword_matches_haystack(cf, &cf_lower, sig))
        {
            return true;
        }
    }
    for nb in one_hop_neighbors {
        let hay_raw = format!(
            "{} {} {} {}",
            nb.neighbor_file, nb.neighbor_symbol, nb.neighbor_display_name, nb.changed_symbol
        );
        let hay_lower = hay_raw.to_ascii_lowercase();
        if lowered
            .iter()
            .any(|sig| keyword_matches_haystack(&hay_raw, &hay_lower, sig))
        {
            return true;
        }
    }
    false
}

/// Evaluate declarative `routing_guards` (`ADR-0025` §4.1):
/// activates strictly when `file_glob_score == 0`, an exclusion context holds (either
/// non-empty `changed_files` all match `exclude_path_globs`, OR empty `changed_files` and
/// `hint` matches `exclude_context_keywords`), and NO `require_any_signal` token matches across
/// `changed_files`, `hint`, or `one_hop_neighbors`.
pub(super) fn evaluate_routing_guards(
    guards_opt: Option<&PackRoutingGuards>,
    file_glob_score: u32,
    changed_files: &[String],
    hint_raw: &str,
    hint_lower: &str,
    one_hop_neighbors: &[ScipNeighborHit],
) -> GuardSuppression {
    let Some(guards) = guards_opt else {
        return GuardSuppression::Inactive;
    };
    if file_glob_score > 0 {
        return GuardSuppression::Inactive;
    }
    let excluded_by_paths = !changed_files.is_empty()
        && !guards.exclude_path_globs.is_empty()
        && changed_files.iter().all(|cf| {
            guards
                .exclude_path_globs
                .iter()
                .any(|g| glob_matches_path(g, cf))
        });
    let excluded_by_hint = changed_files.is_empty()
        && !hint_lower.is_empty()
        && guards.exclude_context_keywords.iter().any(|kw| {
            let kw_lower = normalize_tag_token(kw);
            !kw_lower.is_empty() && keyword_matches_haystack(hint_raw, hint_lower, &kw_lower)
        });
    if !excluded_by_paths && !excluded_by_hint {
        return GuardSuppression::Inactive;
    }
    if any_signal_matches_context(
        &guards.require_any_signal,
        changed_files,
        hint_raw,
        hint_lower,
        one_hop_neighbors,
    ) {
        return GuardSuppression::Inactive;
    }
    let ambiguous: HashSet<String> = guards
        .ambiguous_keywords
        .iter()
        .map(|k| normalize_tag_token(k))
        .filter(|k| !k.is_empty())
        .collect();
    if ambiguous.is_empty() {
        GuardSuppression::SuppressAllKeywords
    } else {
        GuardSuppression::SkipAmbiguous(ambiguous)
    }
}
