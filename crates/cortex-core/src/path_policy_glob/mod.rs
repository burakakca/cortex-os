//! Bounded, zero-dependency glob matching, sound subsumption, and [`RepoPathPolicy`] evaluation
//! for `policy.lock.json` `schema_version = "1.2"` (`ADR-0011`).
//!
//! Unifies iterative `O(|P| * |S|)` DP matching and bottom-up DP subsumption under pure-Rust
//! common Latin/Turkish Unicode NFC normalization + ASCII case-insensitivity, failing closed on
//! traversal, homoglyphs, terminal controls, percent-encoding, and universal wildcard globs.

#![forbid(unsafe_code)]

mod policy;

pub use policy::RepoPathPolicy;

use crate::grants::tiers::{TIER1_ANY_DEPTH_DIRS, TIER1_FILENAMES};
use crate::grants::{
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars,
    normalize_unicode_nfc_path, normalize_unicode_nfc_segment,
};
use std::borrow::Cow;

/// Maximum number of glob patterns permitted in any single path-policy control set (`ADR-0011`).
pub const MAX_PATH_POLICY_PATTERNS: usize = 128;
/// Maximum byte length of a single path-policy glob pattern (`ADR-0011`).
pub const MAX_PATH_POLICY_PATTERN_BYTES: usize = 256;

fn is_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn contains_percent_smuggling(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
}

pub(crate) fn collapse_globstars<'a>(segs: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out = Vec::new();
    for seg in segs {
        if seg == "**" && out.last() == Some(&"**") {
            continue;
        }
        out.push(seg);
    }
    out
}

/// Validate a repository-relative `PolicyControls` path glob (`ADR-0011` §2).
pub fn validate_path_policy_pattern(pat: &str) -> Result<(), String> {
    if pat.is_empty() {
        return Err("path policy pattern must not be empty".to_string());
    }
    if pat.len() > MAX_PATH_POLICY_PATTERN_BYTES {
        return Err(format!(
            "path policy pattern exceeds {MAX_PATH_POLICY_PATTERN_BYTES} bytes cap"
        ));
    }
    if pat != pat.trim() {
        return Err(format!(
            "path policy pattern `{pat}` must not have leading or trailing whitespace"
        ));
    }
    if contains_forbidden_terminal_chars(pat) {
        return Err(format!(
            "path policy pattern `{pat}` contains forbidden control/Bidi/zero-width characters"
        ));
    }
    if contains_confusable_path_homoglyph(pat) {
        return Err(format!(
            "path policy pattern `{pat}` contains confusable Unicode homoglyphs"
        ));
    }
    if pat.contains('\\') || is_windows_drive_prefix(pat) {
        return Err(format!(
            "path policy pattern `{pat}` must use POSIX `/` relative paths (no `\\` or drive prefix)"
        ));
    }
    if pat.starts_with('/') || pat.ends_with('/') || pat.starts_with("./") || pat.contains("//") {
        return Err(format!(
            "path policy pattern `{pat}` must be a clean relative path without leading/trailing `/`, `./`, or `//`"
        ));
    }
    if contains_percent_smuggling(pat) {
        return Err(format!(
            "path policy pattern `{pat}` contains forbidden percent-encoded path characters"
        ));
    }
    if pat.contains(['?', '[', ']', '{', '}']) {
        return Err(format!(
            "path policy pattern `{pat}` may only use `*` and full-segment `**` wildcards (no `?`, `[...]`, or `{{...}}`)"
        ));
    }

    let raw_segs: Vec<&str> = pat.split('/').collect();
    for seg in &raw_segs {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.ends_with('.') {
            return Err(format!(
                "path policy pattern `{pat}` contains forbidden `.` / `..` or trailing-dot segment"
            ));
        }
        if seg.contains("**") && *seg != "**" {
            return Err(format!(
                "path policy pattern `{pat}` must not embed `**` inside segment `{seg}`"
            ));
        }
    }

    let collapsed = collapse_globstars(raw_segs.iter().copied());
    if collapsed.is_empty() || collapsed.iter().all(|s| *s == "*" || *s == "**") {
        return Err(format!(
            "path policy pattern `{pat}` is overly broad (universal wildcard patterns are forbidden)"
        ));
    }
    Ok(())
}

/// Validate a `relaxed_default_tier2a_paths` pattern (`ADR-0011` §2):
/// must sit strictly under `.github/workflows/...` (`len >= 3`) and never name `cortex-ci.yml`
/// or any universal Tier-1 directory/filename segment.
pub fn validate_relaxed_default_tier2a_pattern(pat: &str) -> Result<(), String> {
    validate_path_policy_pattern(pat)?;
    let nfc = normalize_unicode_nfc_path(pat);
    let segs: Vec<&str> = nfc.split('/').collect();
    if segs.len() < 3
        || !segs[0].eq_ignore_ascii_case(".github")
        || !segs[1].eq_ignore_ascii_case("workflows")
    {
        return Err(format!(
            "relaxed_default_tier2a_paths pattern `{pat}` must target `.github/workflows/<subpath>` (length >= 3)"
        ));
    }
    for seg in &segs {
        if TIER1_ANY_DEPTH_DIRS
            .iter()
            .any(|d| seg.eq_ignore_ascii_case(d))
        {
            return Err(format!(
                "relaxed_default_tier2a_paths pattern `{pat}` cannot reference Tier-1 directory `{seg}`"
            ));
        }
    }
    if let Some(leaf) = segs.last()
        && (leaf.eq_ignore_ascii_case("cortex-ci.yml")
            || TIER1_FILENAMES.iter().any(|f| leaf.eq_ignore_ascii_case(f)))
    {
        return Err(format!(
            "relaxed_default_tier2a_paths pattern `{pat}` cannot relax Tier-1 invariant `{leaf}`"
        ));
    }
    Ok(())
}

#[inline]
pub(crate) fn nfc_seg_cow(seg: &str) -> Cow<'_, str> {
    if seg.is_ascii() {
        Cow::Borrowed(seg)
    } else {
        Cow::Owned(normalize_unicode_nfc_segment(seg))
    }
}

fn segment_wildcard_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] != b'*' && pattern[pi].eq_ignore_ascii_case(&text[ti])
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

pub(crate) fn segment_wildcard_match_ci(pattern_str: &str, text_str: &str) -> bool {
    if pattern_str.is_ascii() && text_str.is_ascii() {
        return segment_wildcard_match_ascii(pattern_str.as_bytes(), text_str.as_bytes());
    }
    let pat_nfc = nfc_seg_cow(pattern_str);
    let txt_nfc = nfc_seg_cow(text_str);
    let pattern: Vec<char> = pat_nfc.chars().collect();
    let text: Vec<char> = txt_nfc.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] != '*' && pattern[pi].eq_ignore_ascii_case(&text[ti]) {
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

fn match_segments_ci(raw_pat_segs: &[&str], path_segs: &[&str]) -> bool {
    let pat_segs = collapse_globstars(raw_pat_segs.iter().copied());
    let m = path_segs.len();
    let mut dp = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    dp[0] = true;
    for pat in pat_segs {
        if pat == "**" {
            next[0] = dp[0];
            for j in 1..=m {
                next[j] = dp[j] || next[j - 1];
            }
        } else {
            next[0] = false;
            for j in 1..=m {
                next[j] = dp[j - 1] && segment_wildcard_match_ci(pat, path_segs[j - 1]);
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }
    dp[m]
}

/// Match a validated path-policy glob against normalized workspace-relative segments
/// (`O(|P| * |S|)` iterative DP, Latin/Turkish NFC + ASCII-CI, `dir/**` matches `dir` and `dir/...`).
pub fn path_policy_glob_matches_segments(pattern: &str, path_segs: &[&str]) -> bool {
    let clean: Vec<&str> = path_segs
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if pattern.is_empty() || clean.is_empty() || clean.contains(&"..") {
        return false;
    }
    if pattern.is_ascii() && clean.iter().all(|s| s.is_ascii()) {
        let pat_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        return match_segments_ci(&pat_segs, &clean);
    }
    let pat_nfc = normalize_unicode_nfc_path(pattern);
    let pat_segs: Vec<&str> = pat_nfc.split('/').filter(|s| !s.is_empty()).collect();
    let norm_path: Vec<Cow<'_, str>> = clean.iter().map(|s| nfc_seg_cow(s)).collect();
    let path_refs: Vec<&str> = norm_path.iter().map(Cow::as_ref).collect();
    match_segments_ci(&pat_segs, &path_refs)
}

/// Match a validated path-policy glob against a relative POSIX/Windows path string.
pub fn path_policy_glob_matches(pattern: &str, rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let segs: Vec<&str> = norm
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    path_policy_glob_matches_segments(pattern, &segs)
}

fn segment_subsumes_ci(scope_seg: &str, target_seg: &str) -> bool {
    let sc: Vec<char> = scope_seg.chars().collect();
    let tc: Vec<char> = target_seg.chars().collect();
    let (ls, lt) = (sc.len(), tc.len());
    if ls == 0 || lt == 0 {
        return false;
    }
    let mut next_row = vec![false; lt + 1];
    let mut cur_row = vec![false; lt + 1];
    next_row[lt] = true;
    for si in (0..ls).rev() {
        cur_row.fill(false);
        if sc[si] == '*' {
            cur_row[lt] = next_row[lt];
        }
        for ti in (0..lt).rev() {
            cur_row[ti] = if sc[si] == '*' {
                next_row[ti] || cur_row[ti + 1]
            } else if tc[ti] == '*' {
                false
            } else {
                sc[si].eq_ignore_ascii_case(&tc[ti]) && next_row[ti + 1]
            };
        }
        std::mem::swap(&mut next_row, &mut cur_row);
    }
    next_row[0]
}

/// Sound, reflexive glob-subsumption predicate (`ADR-0011` §2):
/// returns `true` ONLY when `broader` and `narrower` are valid patterns and every path matched by
/// `narrower` is guaranteed to also match `broader` (`L(narrower) ⊆ L(broader)`).
pub fn pattern_subsumes(broader: &str, narrower: &str) -> bool {
    if validate_path_policy_pattern(broader).is_err()
        || validate_path_policy_pattern(narrower).is_err()
    {
        return false;
    }
    let b_nfc = normalize_unicode_nfc_path(broader);
    let n_nfc = normalize_unicode_nfc_path(narrower);
    let s_segs = collapse_globstars(b_nfc.split('/'));
    let t_segs = collapse_globstars(n_nfc.split('/'));
    let (ls, lt) = (s_segs.len(), t_segs.len());
    let mut dp = vec![vec![false; lt + 1]; ls + 1];
    dp[ls][lt] = true;
    for si in (0..ls).rev() {
        if s_segs[si] == "**" {
            dp[si][lt] = dp[si + 1][lt];
        }
    }
    for si in (0..ls).rev() {
        for ti in (0..lt).rev() {
            dp[si][ti] = if s_segs[si] == "**" {
                dp[si + 1][ti] || dp[si][ti + 1]
            } else if t_segs[ti] == "**" {
                false
            } else {
                segment_subsumes_ci(s_segs[si], t_segs[ti]) && dp[si + 1][ti + 1]
            };
        }
    }
    dp[0][0]
}
