//! 4-Tier × Operation (`Read` vs. `Write`) Deny-Overrides-Allow path classifier
//! (`ADR-0002`, `ADR-0010`, `ADR-0020` SSOT).

#![forbid(unsafe_code)]

use super::tiers_host::{
    HomeTier1BDecision, classify_gemini_subpath_tier1b, classify_home_rel_tier1b,
    is_external_non_gemini_tier1_write,
};
pub use super::tiers_host::{
    TIER1B_HOST_SERVICE_FILENAMES, TIER1B_SECRET_FILENAMES, TIER2B_ANY_DEPTH_FILENAMES,
    TIER2B_HOME_SECRET_DIRS, classify_home_rel_segments_for_op, classify_tier3_external_host,
    contains_git_cortex_segments, is_tier1b_any_depth, is_tier1b_host_service_filename,
    is_tier1b_secret_filename, is_tier1c_macos_sdk_ro_allowlisted, is_tier1c_os_root,
    is_tier2b_any_depth, is_tier2b_home_rel_segments, is_tier2b_secret_filename,
};
use super::types::{GrantTier, OperationKind};
use super::{
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars,
    normalize_unicode_nfc_path, normalize_unicode_nfc_segment,
};
use crate::path_policy_glob::RepoPathPolicy;
use std::borrow::Cow;
use std::io;
use std::path::Path;

// ============================================================================
// 4-Tier Deny-Overrides-Allow Classifier (`ADR-0002`, `ADR-0010` SSOT)
// ============================================================================

/// Directories unconditionally Tier-1 Non-Grantable at ANY path depth (ASCII case-insensitive).
pub const TIER1_ANY_DEPTH_DIRS: &[&str] = &[
    ".cortex",
    "_cortex",
    "_genesis",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".antigravity-plugin",
    ".gemini-plugin",
    ".claude-plugin",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
    ".cortex-pack",
    ".container-use",
    ".git",
];

/// Exact filenames unconditionally Tier-1 Non-Grantable at ANY depth (23 entries, ASCII lowercase).
pub const TIER1_FILENAMES: &[&str] = &[
    "ws_cap.token",
    "snapshot.key",
    "dek_keyring.json",
    "grants.key",
    "webauthn_creds.json",
    "policy.lock.json",
    "toolchains.lock.json",
    ".srt-settings.json",
    "scip-macos-seatbelt.sb",
    "cortex-scip-linux-sandbox.sh",
    "cortex-orchestrate-guard.sh",
    "cortex-toolchain-install.sh",
    "cortex-ci.yml",
    "opencode.json",
    "opencode.jsonc",
    "gemini-extension.json",
    ".mcp.json",
    "agents.md",
    "claude.md",
    "gemini.md",
    "com.cortex.serve.plist",
    "cortex-serve.socket",
    "cortex-serve.service",
];

/// Exact workspace-relative CORTEX security/governance file paths unconditionally Tier-1
/// Non-Grantable (`ADR-0010`, 6 entries, ASCII lowercase segments).
pub const TIER1_EXACT_WS_PATHS: &[&[&str]] = &[
    &["profiles", ".srt-settings.json"],
    &["profiles", "scip-macos-seatbelt.sb"],
    &["scripts", "cortex-scip-linux-sandbox.sh"],
    &["scripts", "cortex-orchestrate-guard.sh"],
    &["scripts", "cortex-toolchain-install.sh"],
    &[".github", "workflows", "cortex-ci.yml"],
];

/// Repository-root parent directories guarded against destructive/rename operations when they
/// host protected CORTEX or workflow paths (`ADR-0010` Protected-Ancestor Guard).
pub const PROTECTED_ANCESTOR_ROOT_DIRS: &[&str] = &[".github", "profiles", "scripts"];

#[inline]
pub fn eq_path_ci(a: &str, b: &str) -> bool {
    let a_clean = a.trim_end_matches('/');
    let b_clean = b.trim_end_matches('/');
    let a_eff = if a_clean.is_empty() && a.starts_with('/') { "/" } else { a_clean };
    let b_eff = if b_clean.is_empty() && b.starts_with('/') { "/" } else { b_clean };
    normalize_unicode_nfc_path(a_eff).eq_ignore_ascii_case(&normalize_unicode_nfc_path(b_eff))
}

/// Component-wise ASCII case-insensitive + NFC prefix strip (`TM-09`, `TM-10`).
pub fn strip_path_prefix_ci(abs: &str, base: &str) -> Option<String> {
    let abs_nfc = normalize_unicode_nfc_path(abs);
    let base_nfc = normalize_unicode_nfc_path(base);
    let base_trim = base_nfc.trim_end_matches('/');
    if base_trim.is_empty() && base_nfc.starts_with('/') {
        return abs_nfc.strip_prefix('/').map(ToOwned::to_owned);
    }
    let abs_segs: Vec<&str> = abs_nfc.split('/').filter(|s| !s.is_empty()).collect();
    let base_segs: Vec<&str> = base_trim.split('/').filter(|s| !s.is_empty()).collect();
    if base_segs.is_empty() || abs_segs.len() <= base_segs.len() {
        return None;
    }
    for (a, b) in abs_segs.iter().zip(base_segs.iter()) {
        if !a.eq_ignore_ascii_case(b) {
            return None;
        }
    }
    Some(abs_segs[base_segs.len()..].join("/"))
}

#[inline]
fn seg_has_forbidden_or_homoglyph(seg: &str) -> bool {
    if seg.is_ascii() {
        seg.bytes().any(|b| b < 0x20 || b == 0x7F)
    } else {
        contains_forbidden_terminal_chars(seg) || contains_confusable_path_homoglyph(seg)
    }
}

#[inline]
fn nfc_seg_cow(seg: &str) -> Cow<'_, str> {
    if seg.is_ascii() {
        Cow::Borrowed(seg)
    } else {
        Cow::Owned(normalize_unicode_nfc_segment(seg))
    }
}

/// Return `true` iff `segs` matches one of [`TIER1_EXACT_WS_PATHS`] (ASCII case-insensitive + NFC).
pub fn is_tier1_exact_ws_path(segs: &[&str]) -> bool {
    let clean: Vec<&str> = segs
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if clean.is_empty() || clean.contains(&"..") {
        return false;
    }
    if clean.iter().all(|s| s.is_ascii()) {
        return TIER1_EXACT_WS_PATHS.iter().any(|exact| {
            exact.len() == clean.len()
                && exact
                    .iter()
                    .zip(clean.iter())
                    .all(|(e, c)| c.eq_ignore_ascii_case(e))
        });
    }
    let norm: Vec<Cow<'_, str>> = clean.iter().map(|s| nfc_seg_cow(s)).collect();
    TIER1_EXACT_WS_PATHS.iter().any(|exact| {
        exact.len() == norm.len()
            && exact
                .iter()
                .zip(norm.iter())
                .all(|(e, c)| c.eq_ignore_ascii_case(e))
    })
}

fn is_tier1_segments(segs: &[&str], is_ws_relative: bool) -> bool {
    if segs.is_empty() {
        return false;
    }
    if segs.contains(&"..") {
        return true;
    }
    for seg in segs {
        if TIER1_ANY_DEPTH_DIRS
            .iter()
            .any(|d| seg.eq_ignore_ascii_case(d))
        {
            return true;
        }
    }
    if let Some(leaf) = segs.last()
        && TIER1_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    {
        return true;
    }
    is_ws_relative && is_tier1_exact_ws_path(segs)
}

fn is_tier0_managed(ws_rel: &str, managed_entries: &[String]) -> bool {
    if ws_rel.is_empty() || managed_entries.is_empty() {
        return false;
    }
    let rel_nfc = normalize_unicode_nfc_path(ws_rel.trim_matches('/'));
    managed_entries.iter().any(|entry| {
        let entry_nfc = normalize_unicode_nfc_path(entry.trim_matches('/'));
        rel_nfc.eq_ignore_ascii_case(&entry_nfc)
    })
}

fn is_tier2a_ws_segments(segs: &[&str]) -> bool {
    segs.len() >= 2
        && segs[0].eq_ignore_ascii_case(".github")
        && segs[1].eq_ignore_ascii_case("workflows")
}

/// Operation- and policy-aware SSOT classifier for workspace-relative path segments
/// (`ADR-0010`, `ADR-0011`, `ADR-0020`).
///
/// - For `OperationKind::Read`: Tier-1B secrets (`.git/cortex/**`, `TIER1B_SECRET_FILENAMES`)
///   return `Tier1CortexInvariant`; Tier-2B secrets return `Tier2SensitiveBreakGlass`; Tier-1A
///   workspace governance files, Tier-2A repo controls, and normal files return `NormalWorkspace`.
/// - For `OperationKind::Write`: enforces exact 6-layer precedence:
///   `Tier 1 (built-in) > Tier 2B (built-in) > Custom Tier 1 > Custom Tier 2A > Default Tier 2A (excl. relaxed) > NormalWorkspace`.
pub fn classify_ws_rel_segments_for_op(
    segs: &[&str],
    policy: &RepoPathPolicy,
    op: OperationKind,
) -> GrantTier {
    if segs.iter().any(|s| seg_has_forbidden_or_homoglyph(s)) || segs.contains(&"..") {
        return GrantTier::Tier1CortexInvariant;
    }
    let clean: Vec<&str> = segs
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if clean.is_empty() {
        return GrantTier::NormalWorkspace;
    }
    let classify_clean = |parts: &[&str]| -> GrantTier {
        if is_tier1b_any_depth(parts) {
            return GrantTier::Tier1CortexInvariant;
        }
        if op == OperationKind::Read {
            return if is_tier2b_any_depth(parts) {
                GrantTier::Tier2SensitiveBreakGlass
            } else {
                GrantTier::NormalWorkspace
            };
        }
        if is_tier1_segments(parts, true) {
            GrantTier::Tier1CortexInvariant
        } else if is_tier2b_any_depth(parts) {
            GrantTier::Tier2SensitiveBreakGlass
        } else if policy.matches_custom_tier1(parts) {
            GrantTier::Tier1CortexInvariant
        } else if policy.matches_custom_tier2a(parts)
            || (is_tier2a_ws_segments(parts) && !policy.is_relaxed_default_workflow(parts))
        {
            GrantTier::Tier2Grantable
        } else {
            GrantTier::NormalWorkspace
        }
    };
    if clean.iter().all(|s| s.is_ascii()) {
        return classify_clean(&clean);
    }
    let norm: Vec<Cow<'_, str>> = clean.iter().map(|s| nfc_seg_cow(s)).collect();
    let refs: Vec<&str> = norm.iter().map(Cow::as_ref).collect();
    classify_clean(&refs)
}

/// Policy-aware SSOT classifier for workspace-relative path segments (`ADR-0010`, `ADR-0011`),
/// defaulting to [`OperationKind::Write`].
pub fn classify_ws_rel_segments_with_policy(segs: &[&str], policy: &RepoPathPolicy) -> GrantTier {
    classify_ws_rel_segments_for_op(segs, policy, OperationKind::Write)
}

/// Pure SSOT classifier for workspace-relative path segments (`ADR-0010`).
///
/// Enforces ASCII-fast-path Unicode NFC normalization plus terminal-control and homoglyph
/// checks (`Tier 1 > Tier 2B > Tier 2A > NormalWorkspace`). Does not evaluate dynamic Tier-0
/// `.cortex/managed.lock.json` entries (use [`classify_raw_rel_segments`] when managed entries
/// are available).
pub fn classify_ws_rel_segments(segs: &[&str]) -> GrantTier {
    classify_ws_rel_segments_with_policy(segs, &RepoPathPolicy::empty())
}

fn exact_child_exists_fail_closed(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            false
        }
        Err(_) => true,
    }
}

/// Dedicated write/destructive-only Protected-Ancestor Guard (`ADR-0010` §2.1).
///
/// Matches strict proper ancestors `[".github"]` unconditionally, or `["profiles"]`/`["scripts"]`
/// when ANY [`TIER1_EXACT_WS_PATHS`] child under that root exists on disk via `symlink_metadata`
/// (failing closed when `ws_root.is_none()` or metadata inspection fails with a non-`NotFound`
/// I/O error). MUST NOT be folded into read-only or benign path predicates.
pub fn is_protected_ancestor_ws_segments(segs: &[&str], ws_root: Option<&Path>) -> bool {
    let clean: Vec<&str> = segs
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if clean.len() != 1 {
        return false;
    }
    let root_seg = nfc_seg_cow(clean[0]);
    if root_seg.eq_ignore_ascii_case(".github") {
        return true;
    }
    if !PROTECTED_ANCESTOR_ROOT_DIRS
        .iter()
        .any(|d| root_seg.eq_ignore_ascii_case(d))
    {
        return false;
    }
    let Some(ws) = ws_root else {
        return true;
    };
    for exact in TIER1_EXACT_WS_PATHS {
        if exact.len() >= 2 && exact[0].eq_ignore_ascii_case(root_seg.as_ref()) {
            let mut canonical_child = ws.to_path_buf();
            for part in *exact {
                canonical_child.push(part);
            }
            if exact_child_exists_fail_closed(&canonical_child) {
                return true;
            }
            if root_seg.as_ref() != exact[0] {
                let mut alt_child = ws.join(root_seg.as_ref());
                for part in &exact[1..] {
                    alt_child.push(part);
                }
                if exact_child_exists_fail_closed(&alt_child) {
                    return true;
                }
            }
        }
    }
    false
}

/// Policy-aware write/destructive Protected-Ancestor Guard (`ADR-0010` §2.1, `ADR-0011` §3).
///
/// Matches built-in protected ancestors plus any strict proper ancestor of a custom Tier-1 or
/// Tier-2A glob in `policy` (while keeping the root directory of `dir/**` itself grantable).
pub fn is_protected_ancestor_ws_segments_with_policy(
    segs: &[&str],
    ws_root: Option<&Path>,
    policy: &RepoPathPolicy,
) -> bool {
    is_protected_ancestor_ws_segments(segs, ws_root)
        || policy.is_strict_proper_ancestor_of_custom(segs)
}

/// Operation- and policy-aware 4-tier classifier over a canonicalized absolute path (`ADR-0020`).
///
/// Evaluates Tier 1B (keys/auth/`$CORTEX_HOME`/`.git/cortex`/narrowed `~/.gemini`), Tier 1C (OS trust
/// roots + closed macOS SDK read-only allowlist), Tier 1A (workspace kernel: Read-Allow, Write-Deny),
/// Tier 0 (managed templates: Read-Allow, Write-Deny), Tier 2B (user secrets & host persistence:
/// Read+Write break-glass), Tier 2A (repo workflows & custom paths: Read-Allow, Write-Grantable),
/// and Tier 3 (external non-secret host paths governed by `policy.external_host_policy()`).
pub fn classify_canonical_path_for_op(
    canonical_abs: &str,
    workspace_canon: &str,
    home_roots: &[String],
    cortex_home_roots: &[String],
    managed_entries: &[String],
    policy: &RepoPathPolicy,
    op: OperationKind,
) -> GrantTier {
    if canonical_abs.is_empty()
        || !canonical_abs.starts_with('/')
        || contains_forbidden_terminal_chars(canonical_abs)
        || contains_confusable_path_homoglyph(canonical_abs)
    {
        return GrantTier::Tier1CortexInvariant;
    }

    let nfc_abs = normalize_unicode_nfc_path(canonical_abs);
    let abs_segs: Vec<&str> = nfc_abs.split('/').filter(|s| !s.is_empty()).collect();
    if abs_segs.is_empty() || abs_segs.contains(&"..") {
        return GrantTier::Tier1CortexInvariant;
    }

    // 1. Tier 1B: `$CORTEX_HOME/**` unconditionally Read+Write non-grantable.
    for ch in cortex_home_roots {
        if eq_path_ci(&nfc_abs, ch) || strip_path_prefix_ci(&nfc_abs, ch).is_some() {
            return GrantTier::Tier1CortexInvariant;
        }
    }

    // 2. Tier 1C: OS trust & system secret roots with closed macOS read-only SDK allowlist ONLY.
    if is_tier1c_os_root(&abs_segs) {
        if op == OperationKind::Read && is_tier1c_macos_sdk_ro_allowlisted(&abs_segs) {
            if is_tier1b_any_depth(&abs_segs) {
                return GrantTier::Tier1CortexInvariant;
            }
            if is_tier2b_any_depth(&abs_segs) {
                return GrantTier::Tier2SensitiveBreakGlass;
            }
            return GrantTier::NormalWorkspace;
        }
        return GrantTier::Tier1CortexInvariant;
    }

    // 3. Inside workspace vs. workspace root vs. external host.
    if let Some(ws_rel) = strip_path_prefix_ci(&nfc_abs, workspace_canon) {
        let ws_rel_segs: Vec<&str> = ws_rel.split('/').filter(|s| !s.is_empty()).collect();
        if is_tier1b_any_depth(&ws_rel_segs) {
            return GrantTier::Tier1CortexInvariant;
        }
        if op == OperationKind::Read {
            return if is_tier2b_any_depth(&ws_rel_segs) {
                GrantTier::Tier2SensitiveBreakGlass
            } else {
                GrantTier::NormalWorkspace
            };
        }
        if is_tier1_segments(&ws_rel_segs, true) {
            return GrantTier::Tier1CortexInvariant;
        }
        if is_tier0_managed(&ws_rel, managed_entries) {
            return GrantTier::Tier0ManagedTemplate;
        }
        if is_tier2b_any_depth(&ws_rel_segs) {
            return GrantTier::Tier2SensitiveBreakGlass;
        }
        if policy.matches_custom_tier1(&ws_rel_segs) {
            return GrantTier::Tier1CortexInvariant;
        }
        if policy.matches_custom_tier2a(&ws_rel_segs)
            || (is_tier2a_ws_segments(&ws_rel_segs)
                && !policy.is_relaxed_default_workflow(&ws_rel_segs))
        {
            return GrantTier::Tier2Grantable;
        }
        return GrantTier::NormalWorkspace;
    }

    if eq_path_ci(&nfc_abs, workspace_canon) {
        return match op {
            OperationKind::Read => GrantTier::NormalWorkspace,
            OperationKind::Write => GrantTier::Tier1CortexInvariant,
        };
    }

    // 4. External host Tier 1B: cryptographic keys, `.git/cortex/**`, host CORTEX service units.
    if is_tier1b_any_depth(&abs_segs)
        || abs_segs
            .last()
            .is_some_and(|leaf| is_tier1b_host_service_filename(leaf))
    {
        return GrantTier::Tier1CortexInvariant;
    }

    // 5. External host `$HOME` Tier-1B & Tier-2B rules (incl. narrowed `~/.gemini` separation).
    for hr in home_roots {
        if eq_path_ci(&nfc_abs, hr) {
            return GrantTier::Tier1CortexInvariant;
        }
        if let Some(rest) = strip_path_prefix_ci(&nfc_abs, hr) {
            let h_segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            match classify_home_rel_tier1b(&h_segs, op) {
                HomeTier1BDecision::Tier1BDeny => return GrantTier::Tier1CortexInvariant,
                HomeTier1BDecision::AllowRoSkillCarveOut => return GrantTier::NormalWorkspace,
                HomeTier1BDecision::NotTier1B => {}
            }
            if is_tier2b_home_rel_segments(&h_segs) {
                return GrantTier::Tier2SensitiveBreakGlass;
            }
        }
    }

    // Fallback narrowed `.gemini` protection even when `home_roots` is empty.
    if let Some(idx) = abs_segs.iter().position(|s| s.eq_ignore_ascii_case(".gemini")) {
        match classify_gemini_subpath_tier1b(&abs_segs[idx..], op) {
            HomeTier1BDecision::Tier1BDeny => return GrantTier::Tier1CortexInvariant,
            HomeTier1BDecision::AllowRoSkillCarveOut => return GrantTier::NormalWorkspace,
            HomeTier1BDecision::NotTier1B => {}
        }
    }

    // 6. Any-depth Tier 2B user secrets & keys.
    if is_tier2b_any_depth(&abs_segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }

    // 7. External non-`.gemini` Tier-1 governance writes (cross-repo self-preservation).
    if op == OperationKind::Write && is_external_non_gemini_tier1_write(&abs_segs) {
        return GrantTier::Tier1CortexInvariant;
    }

    // 8. Tier 3: External non-secret host path governed by `external_host_policy`.
    classify_tier3_external_host(policy, op)
}

/// Policy-aware 4-tier classifier over a canonicalized absolute path, defaulting to
/// [`OperationKind::Write`] for backward compatibility with write-oriented callers.
pub fn classify_canonical_path_with_policy(
    canonical_abs: &str,
    workspace_canon: &str,
    home_roots: &[String],
    cortex_home_roots: &[String],
    managed_entries: &[String],
    policy: &RepoPathPolicy,
) -> GrantTier {
    classify_canonical_path_for_op(
        canonical_abs,
        workspace_canon,
        home_roots,
        cortex_home_roots,
        managed_entries,
        policy,
        OperationKind::Write,
    )
}

/// Pure 4-tier classifier over a canonicalized absolute path (`OperationKind::Write`,
/// unlocked `RepoPathPolicy::empty()` defaults).
///
/// Callers with raw paths MUST ALSO pass raw segments/paths through this classifier or combine
/// `raw_tier.max_precedence(canon_tier)` so neither lexical nor canonicalized forms can bypass a higher tier.
pub fn classify_canonical_path(
    canonical_abs: &str,
    workspace_canon: &str,
    home_roots: &[String],
    cortex_home_roots: &[String],
    managed_entries: &[String],
) -> GrantTier {
    classify_canonical_path_with_policy(
        canonical_abs,
        workspace_canon,
        home_roots,
        cortex_home_roots,
        managed_entries,
        &RepoPathPolicy::empty(),
    )
}

/// Operation- and policy-aware lexical classifier over raw workspace-relative segments
/// (before symlink resolution).
pub fn classify_raw_rel_segments_for_op(
    raw_rel: &str,
    managed_entries: &[String],
    policy: &RepoPathPolicy,
    op: OperationKind,
) -> GrantTier {
    if contains_forbidden_terminal_chars(raw_rel)
        || contains_confusable_path_homoglyph(raw_rel)
    {
        return GrantTier::Tier1CortexInvariant;
    }
    let norm = normalize_unicode_nfc_path(&raw_rel.replace('\\', "/"));
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return GrantTier::NormalWorkspace;
    }
    if segs.contains(&"..") || is_tier1b_any_depth(&segs) {
        return GrantTier::Tier1CortexInvariant;
    }
    if op == OperationKind::Read {
        return if is_tier2b_any_depth(&segs) {
            GrantTier::Tier2SensitiveBreakGlass
        } else {
            GrantTier::NormalWorkspace
        };
    }
    if is_tier1_segments(&segs, true) {
        return GrantTier::Tier1CortexInvariant;
    }
    let joined = segs.join("/");
    if is_tier0_managed(&joined, managed_entries) {
        return GrantTier::Tier0ManagedTemplate;
    }
    if is_tier2b_any_depth(&segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }
    if policy.matches_custom_tier1(&segs) {
        return GrantTier::Tier1CortexInvariant;
    }
    if policy.matches_custom_tier2a(&segs) {
        return GrantTier::Tier2Grantable;
    }
    if is_tier2a_ws_segments(&segs) && !policy.is_relaxed_default_workflow(&segs) {
        return GrantTier::Tier2Grantable;
    }
    GrantTier::NormalWorkspace
}

/// Policy-aware lexical classifier over raw workspace-relative segments (before symlink resolution),
/// defaulting to [`OperationKind::Write`].
pub fn classify_raw_rel_segments_with_policy(
    raw_rel: &str,
    managed_entries: &[String],
    policy: &RepoPathPolicy,
) -> GrantTier {
    classify_raw_rel_segments_for_op(raw_rel, managed_entries, policy, OperationKind::Write)
}

/// Classify raw workspace-relative segments (before symlink resolution) so lexical Tier-1/Tier-0/Tier-2B
/// hits can never be hidden by symlink tricks.
pub fn classify_raw_rel_segments(
    raw_rel: &str,
    managed_entries: &[String],
) -> GrantTier {
    classify_raw_rel_segments_with_policy(raw_rel, managed_entries, &RepoPathPolicy::empty())
}
