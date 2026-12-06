//! Validated repository-scoped [`RepoPathPolicy`] evaluation, multi-group `strictest_union`,
//! strict proper-ancestor checks, and Stage-1 shell glob overlap helpers (`ADR-0011`).

#![forbid(unsafe_code)]

use super::{
    MAX_PATH_POLICY_PATTERNS, collapse_globstars, nfc_seg_cow, path_policy_glob_matches_segments,
    segment_wildcard_match_ci, validate_path_policy_pattern,
    validate_relaxed_default_tier2a_pattern,
};
use crate::grants::normalize_unicode_nfc_path;
use crate::grants::tiers::{TIER1_ANY_DEPTH_DIRS, TIER1_FILENAMES, is_tier1_exact_ws_path};
use crate::policy_ratchet::{ExternalHostPolicy, GitLocalWritePolicy, PolicyControls};
use std::collections::BTreeSet;

fn is_strict_proper_ancestor_of_pattern(pat: &str, clean_segs: &[&str]) -> bool {
    let pat_nfc = normalize_unicode_nfc_path(pat);
    let p_segs = collapse_globstars(pat_nfc.split('/'));
    let (prefix, allow_equal_len) = match p_segs.iter().position(|s| *s == "**") {
        None => (&p_segs[..], false),
        Some(0) => return false,
        Some(idx) if idx + 1 == p_segs.len() => (&p_segs[..idx], false),
        Some(idx) => (&p_segs[..idx], true),
    };
    let len_ok = !clean_segs.is_empty()
        && if allow_equal_len { clean_segs.len() <= prefix.len() } else { clean_segs.len() < prefix.len() };
    len_ok && clean_segs.iter().zip(prefix.iter()).all(|(s, p)| segment_wildcard_match_ci(p, s))
}

#[derive(Clone, Debug)]
enum ShellSegAtom {
    Star,
    AnyChar,
    Literal(char),
    Class(bool, Vec<(char, char)>),
}

fn parse_shell_seg_atoms(seg: &str) -> Vec<ShellSegAtom> {
    let chars: Vec<char> = nfc_seg_cow(seg).chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(out.last(), Some(ShellSegAtom::Star)) {
                    out.push(ShellSegAtom::Star);
                }
                i += 1;
            }
            '?' => {
                out.push(ShellSegAtom::AnyChar);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let neg = j < chars.len() && matches!(chars[j], '!' | '^');
                if neg {
                    j += 1;
                }
                let start = j;
                while j < chars.len() && (j == start || chars[j] != ']') {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    let mut ranges = Vec::new();
                    let mut k = start;
                    while k < j {
                        if k + 2 < j && chars[k + 1] == '-' {
                            ranges.push((chars[k], chars[k + 2]));
                            k += 3;
                        } else {
                            ranges.push((chars[k], chars[k]));
                            k += 1;
                        }
                    }
                    out.push(ShellSegAtom::Class(neg, ranges));
                    i = j + 1;
                } else {
                    out.push(ShellSegAtom::Literal('['));
                    i += 1;
                }
            }
            c => {
                out.push(ShellSegAtom::Literal(c));
                i += 1;
            }
        }
    }
    out
}

fn shell_atom_matches_char_ci(atom: &ShellSegAtom, ch: char) -> bool {
    match atom {
        ShellSegAtom::AnyChar | ShellSegAtom::Star => true,
        ShellSegAtom::Literal(c) => c.eq_ignore_ascii_case(&ch),
        ShellSegAtom::Class(neg, ranges) => {
            let low = ch.to_ascii_lowercase();
            let hit = ranges
                .iter()
                .any(|(a, b)| low >= a.to_ascii_lowercase() && low <= b.to_ascii_lowercase());
            if *neg { !hit } else { hit }
        }
    }
}

fn shell_seg_overlaps_policy_seg(shell_seg: &str, pol_seg: &str) -> bool {
    let s_atoms = parse_shell_seg_atoms(shell_seg);
    let p_chars: Vec<char> = nfc_seg_cow(pol_seg).chars().collect();
    let (ns, np) = (s_atoms.len(), p_chars.len());
    let mut dp = vec![vec![false; np + 1]; ns + 1];
    dp[ns][np] = true;
    for i in (0..ns).rev() {
        if matches!(s_atoms[i], ShellSegAtom::Star) {
            dp[i][np] = dp[i + 1][np];
        }
    }
    for j in (0..np).rev() {
        if p_chars[j] == '*' {
            dp[ns][j] = dp[ns][j + 1];
        }
    }
    for i in (0..ns).rev() {
        for j in (0..np).rev() {
            dp[i][j] = if matches!(s_atoms[i], ShellSegAtom::Star) || p_chars[j] == '*' {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                shell_atom_matches_char_ci(&s_atoms[i], p_chars[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

fn shell_path_overlaps_policy_segs(shell_segs: &[&str], pol_segs: &[&str]) -> bool {
    let s_segs = collapse_globstars(shell_segs.iter().copied());
    let p_segs = collapse_globstars(pol_segs.iter().copied());
    let (ns, np) = (s_segs.len(), p_segs.len());
    let mut dp = vec![vec![false; np + 1]; ns + 1];
    dp[ns][np] = true;
    for i in (0..ns).rev() {
        if s_segs[i] == "**" {
            dp[i][np] = dp[i + 1][np];
        }
    }
    for j in (0..np).rev() {
        if p_segs[j] == "**" {
            dp[ns][j] = dp[ns][j + 1];
        }
    }
    for i in (0..ns).rev() {
        for j in (0..np).rev() {
            dp[i][j] = if s_segs[i] == "**" || p_segs[j] == "**" {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                shell_seg_overlaps_policy_seg(s_segs[i], p_segs[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

/// Validated repository-scoped path & posture policy loaded from verified `policy.lock.json`
/// (`ADR-0011`, `ADR-0020`, `ADR-0021`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPathPolicy {
    protected_paths_tier1: BTreeSet<String>,
    protected_paths_tier2a: BTreeSet<String>,
    relaxed_default_tier2a_groups: Vec<BTreeSet<String>>,
    ci_block_custom_tier2a: bool,
    external_host_policy: ExternalHostPolicy,
    git_local_write_policy: GitLocalWritePolicy,
}

impl Default for RepoPathPolicy {
    fn default() -> Self {
        Self {
            protected_paths_tier1: BTreeSet::new(),
            protected_paths_tier2a: BTreeSet::new(),
            relaxed_default_tier2a_groups: Vec::new(),
            ci_block_custom_tier2a: false,
            external_host_policy: ExternalHostPolicy::HandsOff,
            git_local_write_policy: GitLocalWritePolicy::WorkspaceAllowed,
        }
    }
}

impl RepoPathPolicy {
    /// Return an empty default policy for unlocked workspaces (zero custom locks, zero workflow
    /// relaxations, `HandsOff` Tier-3 host posture, `WorkspaceAllowed` local Git posture).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a validated [`RepoPathPolicy`] from [`PolicyControls`] (fail-closed on any bad pattern,
    /// resolving absent `None` v1.3 posture fields fail-closed to `StrictGrantRequired` / `GrantRequired`).
    pub fn from_controls(controls: &PolicyControls) -> Result<Self, String> {
        for (name, set) in [
            ("protected_paths_tier1", &controls.protected_paths_tier1),
            ("protected_paths_tier2a", &controls.protected_paths_tier2a),
            ("relaxed_default_tier2a_paths", &controls.relaxed_default_tier2a_paths),
        ] {
            if set.len() > MAX_PATH_POLICY_PATTERNS {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: {name} exceeds {MAX_PATH_POLICY_PATTERNS} patterns limit"
                ));
            }
        }
        for p in controls.protected_paths_tier1.iter().chain(&controls.protected_paths_tier2a) {
            validate_path_policy_pattern(p).map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
        }
        for p in &controls.relaxed_default_tier2a_paths {
            validate_relaxed_default_tier2a_pattern(p)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
        }
        let relaxed_default_tier2a_groups = if controls.relaxed_default_tier2a_paths.is_empty() {
            Vec::new()
        } else {
            vec![controls.relaxed_default_tier2a_paths.clone()]
        };
        Ok(Self {
            protected_paths_tier1: controls.protected_paths_tier1.clone(),
            protected_paths_tier2a: controls.protected_paths_tier2a.clone(),
            relaxed_default_tier2a_groups,
            ci_block_custom_tier2a: controls.ci_block_custom_tier2a,
            external_host_policy: controls.effective_external_host_policy(),
            git_local_write_policy: controls.effective_git_local_write_policy(),
        })
    }

    /// Return `true` iff no custom path-policy globs, workflow relaxations, or CI Tier-2A
    /// blocking flags are configured (intentionally independent of v1.3 posture fields so
    /// N-1 v1.1 lockfiles continue to report empty custom path policy).
    pub fn is_empty(&self) -> bool {
        self.protected_paths_tier1.is_empty()
            && self.protected_paths_tier2a.is_empty()
            && self.relaxed_default_tier2a_groups.is_empty()
            && !self.ci_block_custom_tier2a
    }

    pub fn has_custom_protected_paths(&self) -> bool {
        !self.protected_paths_tier1.is_empty() || !self.protected_paths_tier2a.is_empty()
    }

    pub fn protected_paths_tier1(&self) -> &BTreeSet<String> {
        &self.protected_paths_tier1
    }

    pub fn protected_paths_tier2a(&self) -> &BTreeSet<String> {
        &self.protected_paths_tier2a
    }

    pub fn relaxed_default_tier2a_groups(&self) -> &[BTreeSet<String>] {
        &self.relaxed_default_tier2a_groups
    }

    pub fn ci_block_custom_tier2a(&self) -> bool {
        self.ci_block_custom_tier2a
    }

    pub fn external_host_policy(&self) -> ExternalHostPolicy {
        self.external_host_policy
    }

    pub fn git_local_write_policy(&self) -> GitLocalWritePolicy {
        self.git_local_write_policy
    }

    /// Combine two policies (e.g. `HEAD` and worktree for `Stop` / `orchestrate`) taking the
    /// strictest union of locks (`t1 ∪`, `t2a ∪`, `ci_block ||`, monotonic `max` of v1.3 posture
    /// policies) and exact logical AND of workflow relaxations (empty if either side has no relaxations).
    pub fn strictest_union(&self, other: &Self) -> Self {
        let relaxed_default_tier2a_groups = if self.relaxed_default_tier2a_groups.is_empty()
            || other.relaxed_default_tier2a_groups.is_empty()
        {
            Vec::new()
        } else {
            let mut groups = self.relaxed_default_tier2a_groups.clone();
            groups.extend(other.relaxed_default_tier2a_groups.iter().cloned());
            groups
        };
        Self {
            protected_paths_tier1: self.protected_paths_tier1.union(&other.protected_paths_tier1).cloned().collect(),
            protected_paths_tier2a: self.protected_paths_tier2a.union(&other.protected_paths_tier2a).cloned().collect(),
            relaxed_default_tier2a_groups,
            ci_block_custom_tier2a: self.ci_block_custom_tier2a || other.ci_block_custom_tier2a,
            external_host_policy: self.external_host_policy.max(other.external_host_policy),
            git_local_write_policy: self.git_local_write_policy.max(other.git_local_write_policy),
        }
    }

    pub fn matches_custom_tier1(&self, segs: &[&str]) -> bool {
        !self.protected_paths_tier1.is_empty()
            && self.protected_paths_tier1.iter().any(|p| path_policy_glob_matches_segments(p, segs))
    }

    pub fn matches_custom_tier2a(&self, segs: &[&str]) -> bool {
        !self.protected_paths_tier2a.is_empty()
            && self.protected_paths_tier2a.iter().any(|p| path_policy_glob_matches_segments(p, segs))
    }

    /// Return `true` iff `segs` is a non-Tier-1 `.github/workflows/<subpath>` (`len >= 3`)
    /// relaxed by EVERY relaxation group in this policy (never relaxes `cortex-ci.yml` or Tier-1).
    pub fn is_relaxed_default_workflow(&self, segs: &[&str]) -> bool {
        if self.relaxed_default_tier2a_groups.is_empty() {
            return false;
        }
        let clean: Vec<&str> = segs.iter().copied().filter(|s| !s.is_empty() && *s != ".").collect();
        if clean.len() < 3
            || clean.contains(&"..")
            || !clean[0].eq_ignore_ascii_case(".github")
            || !clean[1].eq_ignore_ascii_case("workflows")
        {
            return false;
        }
        if clean.iter().any(|s| TIER1_ANY_DEPTH_DIRS.iter().any(|d| s.eq_ignore_ascii_case(d)))
            || clean.last().is_some_and(|leaf| TIER1_FILENAMES.iter().any(|f| leaf.eq_ignore_ascii_case(f)))
            || is_tier1_exact_ws_path(&clean)
        {
            return false;
        }
        self.relaxed_default_tier2a_groups
            .iter()
            .all(|group| group.iter().any(|p| path_policy_glob_matches_segments(p, &clean)))
    }

    /// Return `true` iff `segs` is a strict proper ancestor of any custom Tier-1 or Tier-2A glob
    /// (e.g. `["infra"]` for `"infra/prod/**"`, while `["migrations"]` for `"migrations/**"` returns `false`).
    pub fn is_strict_proper_ancestor_of_custom(&self, segs: &[&str]) -> bool {
        if !self.has_custom_protected_paths() {
            return false;
        }
        let clean: Vec<&str> = segs.iter().copied().filter(|s| !s.is_empty() && *s != ".").collect();
        if clean.is_empty() || clean.contains(&"..") {
            return false;
        }
        self.protected_paths_tier1
            .iter()
            .chain(&self.protected_paths_tier2a)
            .any(|p| is_strict_proper_ancestor_of_pattern(p, &clean))
    }

    /// Stage-1 shell/leaf helper: return `true` iff a bare single-segment token (e.g. `Dockerfile`,
    /// `billing`, `infra`) matches or is the root directory segment of any custom Tier-1/Tier-2A glob.
    pub fn matches_single_segment_or_custom_root(&self, tok: &str) -> bool {
        let trimmed = tok.trim();
        if trimmed.is_empty() || trimmed.contains(['/', '\\']) || !self.has_custom_protected_paths() {
            return false;
        }
        let t_nfc = nfc_seg_cow(trimmed);
        let seg_slice = [t_nfc.as_ref()];
        self.protected_paths_tier1
            .iter()
            .chain(&self.protected_paths_tier2a)
            .any(|pat| {
                if path_policy_glob_matches_segments(pat, &seg_slice) {
                    return true;
                }
                let pat_nfc = normalize_unicode_nfc_path(pat);
                let first = pat_nfc.split('/').next().unwrap_or("");
                !first.is_empty() && first != "**" && segment_wildcard_match_ci(first, &t_nfc)
            })
    }

    /// Stage-1 shell glob helper (`deobfuscate.rs`): return `true` iff shell glob segments `ws_segs`
    /// (or `raw_pattern` fallback) overlap any custom Tier-1/Tier-2A pattern or its strict proper ancestor.
    pub fn glob_matches_custom_target(&self, ws_segs: &[&str], raw_pattern: &str) -> bool {
        if !self.has_custom_protected_paths() {
            return false;
        }
        let owned_fallback;
        let clean_segs: Vec<&str> = if !ws_segs.is_empty() {
            ws_segs.iter().copied().filter(|s| !s.is_empty() && *s != ".").collect()
        } else {
            owned_fallback = raw_pattern.trim().replace('\\', "/");
            owned_fallback
                .trim_matches('/')
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .collect()
        };
        if clean_segs.is_empty() || clean_segs.contains(&"..") {
            return false;
        }
        self.protected_paths_tier1
            .iter()
            .chain(&self.protected_paths_tier2a)
            .any(|pat| {
                let pat_nfc = normalize_unicode_nfc_path(pat);
                let p_segs = collapse_globstars(pat_nfc.split('/'));
                if shell_path_overlaps_policy_segs(&clean_segs, &p_segs) {
                    return true;
                }
                let (prefix, allow_equal) = match p_segs.iter().position(|s| *s == "**") {
                    None => (&p_segs[..], false),
                    Some(0) => return false,
                    Some(idx) if idx + 1 == p_segs.len() => (&p_segs[..idx], false),
                    Some(idx) => (&p_segs[..idx], true),
                };
                let max_anc = if allow_equal { prefix.len() } else { prefix.len().saturating_sub(1) };
                clean_segs.len() <= max_anc
                    && clean_segs
                        .iter()
                        .zip(prefix.iter())
                        .all(|(s, p)| shell_seg_overlaps_policy_seg(s, p))
            })
    }
}
