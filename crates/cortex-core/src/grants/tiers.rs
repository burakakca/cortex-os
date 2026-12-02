//! 4-Tier Deny-Overrides-Allow path/action classifier (`ADR-0002`, `ADR-0010` SSOT).

#![forbid(unsafe_code)]

use super::types::GrantTier;
use super::{
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars,
    normalize_unicode_nfc_path, normalize_unicode_nfc_segment,
};
use crate::orchestrate_core::is_env_template_filename;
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

/// OS trust-root top-level directories unconditionally Tier-1 Non-Grantable.
const TIER1_OS_ROOT_DIRS: &[&str] = &["etc", "system", "library", "proc", "sys", "root"];

/// Filenames unconditionally Tier-2B Sensitive Break-Glass at ANY depth (after Tier-1/Tier-0 checks).
pub const TIER2B_ANY_DEPTH_FILENAMES: &[&str] =
    &[".netrc", ".npmrc", ".pypirc", ".git-credentials"];

/// `$HOME` top-level secret directories classified as Tier-2B Sensitive Break-Glass.
pub const TIER2B_HOME_SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];

/// `$HOME` top-level shell/git persistence files classified as Tier-2B Sensitive Break-Glass.
const TIER2B_HOME_PERSISTENCE_FILES: &[&str] = &[
    ".zshrc",
    ".bashrc",
    ".zprofile",
    ".zshenv",
    ".bash_profile",
    ".profile",
    ".gitconfig",
];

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

fn is_tier1_home_rel_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return true;
    };
    if first.eq_ignore_ascii_case(".cortex")
        || first.eq_ignore_ascii_case(".gemini")
        || first.eq_ignore_ascii_case(".pi")
    {
        return true;
    }
    if first.eq_ignore_ascii_case(".config")
        && segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("opencode"))
    {
        return true;
    }
    if let Some(leaf) = segs.last()
        && TIER1_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    {
        return true;
    }
    false
}

/// Return `true` iff `leaf` names a Tier-2B sensitive secret, private key/keystore, or exact
/// non-code credential config filename at any depth (`ADR-0010` + `ADR-0014` §2 SSOT).
///
/// Deliberately excludes ordinary source-code filenames (e.g., `credentials_store.rs`,
/// `key_manager.ts`), `.env` templates (`.env.example`, etc.), and public keys (`*.pub`).
pub fn is_tier2b_secret_filename(leaf: &str) -> bool {
    let low = leaf.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if low == ".env" || (low.starts_with(".env.") && !is_env_template_filename(&low)) {
        return true;
    }
    if TIER2B_ANY_DEPTH_FILENAMES
        .iter()
        .any(|f| low == *f)
    {
        return true;
    }
    if low.ends_with(".pem")
        || low.ends_with(".key")
        || low.ends_with(".p12")
        || low.ends_with(".pfx")
    {
        return true;
    }
    for stem in ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"] {
        if low == stem
            || (low.starts_with(stem)
                && low.as_bytes().get(stem.len()) == Some(&b'.')
                && !low.ends_with(".pub"))
        {
            return true;
        }
    }
    matches!(
        low.as_str(),
        "credentials"
            | "credentials.json"
            | "credentials.toml"
            | "credentials.yaml"
            | "credentials.yml"
    ) || low.starts_with(".credentials")
}

fn is_tier2b_any_depth(segs: &[&str]) -> bool {
    if segs.iter().any(|s| {
        TIER2B_HOME_SECRET_DIRS
            .iter()
            .any(|d| s.eq_ignore_ascii_case(d))
    }) {
        return true;
    }
    segs.last().is_some_and(|leaf| is_tier2b_secret_filename(leaf))
}

fn is_tier2b_home_rel_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return false;
    };
    if TIER2B_HOME_SECRET_DIRS
        .iter()
        .any(|d| first.eq_ignore_ascii_case(d))
    {
        return true;
    }
    if segs.len() == 1
        && TIER2B_HOME_PERSISTENCE_FILES
            .iter()
            .any(|f| first.eq_ignore_ascii_case(f))
    {
        return true;
    }
    if first.eq_ignore_ascii_case("library")
        && segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("keychains") || s.eq_ignore_ascii_case("launchagents")
        })
    {
        return true;
    }
    if first.eq_ignore_ascii_case(".config") {
        if segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("gh")
                || s.eq_ignore_ascii_case("gcloud")
                || s.eq_ignore_ascii_case("fish")
                || s.eq_ignore_ascii_case("git")
        }) {
            return true;
        }
        if segs.get(1).is_some_and(|s| s.eq_ignore_ascii_case("systemd"))
            && segs.get(2).is_some_and(|s| s.eq_ignore_ascii_case("user"))
        {
            return true;
        }
    }
    if first.eq_ignore_ascii_case(".cargo")
        && let Some(second) = segs.get(1)
    {
        let low = second.to_ascii_lowercase();
        if low == "config.toml" || low.starts_with("credentials") {
            return true;
        }
    }
    is_tier2b_any_depth(segs)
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

/// Policy-aware SSOT classifier for workspace-relative path segments (`ADR-0010`, `ADR-0011`).
///
/// Enforces exact 6-layer precedence:
/// `Tier 1 (built-in) > Tier 2B (built-in) > Custom Tier 1 > Custom Tier 2A > Default Tier 2A (excl. relaxed) > NormalWorkspace`.
pub fn classify_ws_rel_segments_with_policy(segs: &[&str], policy: &RepoPathPolicy) -> GrantTier {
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

/// Policy-aware 4-tier classifier over a canonicalized absolute path
/// (`Tier 1 > Tier 0 > Tier 2B > Custom Tier 1 > Custom Tier 2A > Default Tier 2A (excl. relaxed) > NormalWorkspace`).
pub fn classify_canonical_path_with_policy(
    canonical_abs: &str,
    workspace_canon: &str,
    home_roots: &[String],
    cortex_home_roots: &[String],
    managed_entries: &[String],
    policy: &RepoPathPolicy,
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

    // 1. Tier 1: $CORTEX_HOME/** unconditionally non-grantable.
    for ch in cortex_home_roots {
        if eq_path_ci(&nfc_abs, ch) || strip_path_prefix_ci(&nfc_abs, ch).is_some() {
            return GrantTier::Tier1CortexInvariant;
        }
    }

    // 2. Tier 1: OS root directories (/etc, /System, /Library, /proc, /sys, /root)
    //    and macOS /private/etc.
    if TIER1_OS_ROOT_DIRS
        .iter()
        .any(|d| abs_segs[0].eq_ignore_ascii_case(d))
        || (abs_segs.len() >= 2
            && abs_segs[0].eq_ignore_ascii_case("private")
            && abs_segs[1].eq_ignore_ascii_case("etc"))
    {
        return GrantTier::Tier1CortexInvariant;
    }

    // 3. Tier 1: Any-depth CORTEX trust roots / harness configs / `.git/**` / key filenames.
    let ws_rel_opt = strip_path_prefix_ci(&nfc_abs, workspace_canon);
    let ws_rel_segs: Vec<&str> = ws_rel_opt
        .as_deref()
        .map(|r| r.split('/').filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    if is_tier1_segments(&abs_segs, false)
        || (ws_rel_opt.is_some() && is_tier1_segments(&ws_rel_segs, true))
    {
        return GrantTier::Tier1CortexInvariant;
    }

    // 4. Tier 1 under `$HOME` (`~/.cortex`, `~/.gemini`, `~/.pi`, `~/.config/opencode`, service units).
    for hr in home_roots {
        if eq_path_ci(&nfc_abs, hr) {
            return GrantTier::Tier1CortexInvariant;
        }
        if let Some(rest) = strip_path_prefix_ci(&nfc_abs, hr) {
            let h_segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if is_tier1_home_rel_segments(&h_segs) {
                return GrantTier::Tier1CortexInvariant;
            }
        }
    }

    // 5. Tier 0: Dynamic `.cortex/managed.lock.json` entries (inside workspace).
    if let Some(ws_rel) = ws_rel_opt.as_deref()
        && is_tier0_managed(ws_rel, managed_entries)
    {
        return GrantTier::Tier0ManagedTemplate;
    }

    // 6. Tier 2B: Non-CORTEX user secrets & host persistence.
    if is_tier2b_any_depth(&abs_segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }
    for hr in home_roots {
        if let Some(rest) = strip_path_prefix_ci(&nfc_abs, hr) {
            let h_segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if is_tier2b_home_rel_segments(&h_segs) {
                return GrantTier::Tier2SensitiveBreakGlass;
            }
        }
    }

    // 7. Workspace vs External classification (Layers 4, 5, 6 inside workspace):
    if ws_rel_opt.is_some() {
        if policy.matches_custom_tier1(&ws_rel_segs) {
            GrantTier::Tier1CortexInvariant
        } else if policy.matches_custom_tier2a(&ws_rel_segs)
            || (is_tier2a_ws_segments(&ws_rel_segs)
                && !policy.is_relaxed_default_workflow(&ws_rel_segs))
        {
            GrantTier::Tier2Grantable
        } else {
            GrantTier::NormalWorkspace
        }
    } else if eq_path_ci(&nfc_abs, workspace_canon) {
        // Workspace root itself is never a grantable target.
        GrantTier::Tier1CortexInvariant
    } else {
        // External non-secret host path.
        GrantTier::Tier2Grantable
    }
}

/// Pure 4-tier classifier over a canonicalized absolute path (`Tier 1 > Tier 0 > Tier 2B > Tier 2A > NormalWorkspace`).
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

/// Policy-aware lexical classifier over raw workspace-relative segments (before symlink resolution).
pub fn classify_raw_rel_segments_with_policy(
    raw_rel: &str,
    managed_entries: &[String],
    policy: &RepoPathPolicy,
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

/// Classify raw workspace-relative segments (before symlink resolution) so lexical Tier-1/Tier-0/Tier-2B
/// hits can never be hidden by symlink tricks.
pub fn classify_raw_rel_segments(
    raw_rel: &str,
    managed_entries: &[String],
) -> GrantTier {
    classify_raw_rel_segments_with_policy(raw_rel, managed_entries, &RepoPathPolicy::empty())
}
