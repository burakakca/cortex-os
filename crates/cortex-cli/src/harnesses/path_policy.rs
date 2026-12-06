//! Protected governance path, secret/external path, and suppression-exemption policy predicates.
//!
//! Acyclic layer above [`crate::harnesses::path_namei`]: delegates workspace-relative governance
//! classification to [`cortex_core::grants::tiers`] (`ADR-0010` SSOT), separating write-protected
//! governance paths from secret/credential/external paths and the write-only Protected-Ancestor Guard.

#![forbid(unsafe_code)]

use crate::harnesses::path_namei::{
    check_rel_with_ancestors, extract_abs_workspace_rel, normalize_lexical_abs,
    normalize_lexical_rel, normalized_home_roots, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail, strip_path_prefix,
};
pub(crate) use crate::harnesses::path_policy_skills::{
    is_allowed_read_only_skill_path_ctx, is_allowed_skill_validator_script_ctx,
};
use cortex_core::RepoPathPolicy;
use cortex_core::grants::tiers::{
    classify_canonical_path_for_op, classify_home_rel_segments_for_op, classify_ws_rel_segments,
    classify_ws_rel_segments_with_policy, is_protected_ancestor_ws_segments_with_policy,
    is_tier1c_os_root,
};
use cortex_core::grants::{
    GrantTier, OperationKind, contains_confusable_path_homoglyph,
    contains_forbidden_terminal_chars, eq_path_ci, strip_path_prefix_ci,
};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) use cortex_core::grants::tiers::TIER1_ANY_DEPTH_DIRS as PROTECTED_ANYWHERE_DIRS;

pub(crate) fn is_real_unix_root_first_seg(seg: &str) -> bool {
    const ROOTS: &[&str] = &[
        "etc", "users", "home", "root", "var", "tmp", "private", "proc", "sys", "dev", "usr",
        "bin", "sbin", "opt", "lib", "lib64", "system", "library", "volumes", "mnt", "run",
        "boot", "srv",
    ];
    ROOTS.iter().any(|r| seg.eq_ignore_ascii_case(r))
}

pub(crate) fn is_windows_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

/// Return `true` iff `raw` is a bare backslash escape sequence (e.g. `\n`, `\r`, `\t`, `\s`,
/// `\d`, `\w`, `\b`, `\+`, `\.`, `\*`, `\\n`, `\s+`, `\w+\.py`) that must NOT be misclassified
/// as an absolute `/n` path, while preserving genuine backslash paths (`..\.env`, `.cortex\rules`,
/// `\etc\passwd`, `C:\...`, `\\host\share`).
pub(crate) fn is_bare_backslash_escape(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with('\\')
        || trimmed.contains(['/', '~', ':', '\0'])
        || trimmed.contains("..")
    {
        return false;
    }
    let slash = trimmed.replace('\\', "/");
    let segs: Vec<&str> = slash.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if (segs.is_empty() && slash != "/.")
        || is_protected_segments(&segs)
        || is_tier1c_os_root(&segs)
        || segs.first().is_some_and(|f| is_real_unix_root_first_seg(f))
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if bytes.starts_with(b"\\\\") {
        let rest = &bytes[2..];
        if rest.is_empty() || rest.contains(&b'\\') {
            return false;
        }
        return matches!(
            rest[0],
            b'n' | b'r' | b't' | b's' | b'd' | b'w' | b'b' | b'S' | b'D' | b'W' | b'B'
                | b'A' | b'Z' | b'v' | b'f' | b'a' | b'0' | b'+' | b'.' | b'*' | b'?'
                | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|'
        ) && rest[1..].iter().all(|b| matches!(b, b'+' | b'*' | b'?'));
    }
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            return false;
        }
        let esc = bytes[i + 1];
        if !matches!(
            esc,
            b'n' | b'r' | b't' | b's' | b'd' | b'w' | b'b' | b'S' | b'D' | b'W' | b'B'
                | b'A' | b'Z' | b'v' | b'f' | b'a' | b'0' | b'+' | b'.' | b'*' | b'?'
                | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|' | b'-'
                | b'_' | b'/'
        ) {
            return false;
        }
        let is_dot = esc == b'.';
        i += 2;
        while i < bytes.len() && bytes[i] != b'\\' {
            let b = bytes[i];
            let ok_regex_mod = matches!(
                b,
                b'+' | b'*' | b'?' | b'{' | b'}' | b'0'..=b'9' | b',' | b'-' | b'^'
                    | b'$' | b'(' | b')' | b'[' | b']' | b'|'
            );
            let ok_dot_ext = is_dot && (b.is_ascii_alphanumeric() || b == b'_');
            if !ok_regex_mod && !ok_dot_ext {
                return false;
            }
            i += 1;
        }
    }
    true
}

/// Precomputed workspace & home canonical roots plus strict `.cortex/managed.lock.json` entries
/// to avoid redundant `canonicalize` or manifest reads per token.
#[derive(Debug, Clone)]
pub(crate) struct PathContext<'a> {
    pub(crate) ws_root: &'a Path,
    pub(crate) ws_lex: String,
    pub(crate) ws_canon_path: Option<PathBuf>,
    pub(crate) ws_canon: Option<String>,
    pub(crate) home_dir: Option<&'a Path>,
    pub(crate) home_roots: Vec<String>,
    pub(crate) cortex_home_roots: Vec<String>,
    pub(crate) managed_entries: Vec<String>,
    pub(crate) managed_lock_tampered: bool,
    pub(crate) policy: RepoPathPolicy,
}

impl<'a> PathContext<'a> {
    pub(crate) fn new(ws_root: &'a Path, home_dir: Option<&'a Path>) -> Self {
        Self::new_with_policy(ws_root, home_dir, RepoPathPolicy::empty())
    }

    pub(crate) fn new_with_policy(ws_root: &'a Path, home_dir: Option<&'a Path>, policy: RepoPathPolicy) -> Self {
        let ws_lex = normalize_lexical_abs(&ws_root.to_string_lossy().replace('\\', "/"));
        let ws_canon_path = fs::canonicalize(ws_root).ok();
        let ws_canon = ws_canon_path
            .as_ref()
            .map(|c| normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));
        let home_roots = home_dir.map(normalized_home_roots).unwrap_or_default();
        let cortex_home_env = std::env::var_os("CORTEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let cortex_home_roots =
            crate::grants::collect_cortex_home_roots(cortex_home_env.as_deref(), home_dir);
        let (managed_entries, managed_lock_tampered) =
            match crate::grants::load_managed_entries_strict(ws_root) {
                Ok(entries) => (entries, false),
                Err(_) => (Vec::new(), true),
            };
        Self {
            ws_root, ws_lex, ws_canon_path, ws_canon, home_dir, home_roots, cortex_home_roots,
            managed_entries, managed_lock_tampered, policy,
        }
    }

    pub(crate) fn matches_managed_segments(&self, segs: &[&str]) -> bool {
        if self.managed_lock_tampered {
            return true;
        }
        if self.managed_entries.is_empty() || segs.is_empty() {
            return false;
        }
        let joined = cortex_core::grants::normalize_unicode_nfc_path(&segs.join("/"));
        self.managed_entries.iter().any(|entry| {
            let norm = cortex_core::grants::normalize_unicode_nfc_path(
                entry.replace('\\', "/").trim_matches('/'),
            );
            joined.eq_ignore_ascii_case(&norm)
        })
    }

    pub(crate) fn matches_managed_ancestor_segments(&self, segs: &[&str]) -> bool {
        if self.managed_entries.is_empty() || segs.is_empty() {
            return false;
        }
        self.managed_entries.iter().any(|entry| {
            let norm = entry.replace('\\', "/");
            let esegs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            esegs.len() > segs.len()
                && esegs[..segs.len()]
                    .iter()
                    .zip(segs.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
    }

    pub(crate) fn ws_resolved(&self) -> String {
        if let Some(ref wc) = self.ws_canon {
            return wc.clone();
        }
        let ws_abs = if self.ws_root.is_absolute() {
            self.ws_lex.clone()
        } else if let Ok(cwd) = std::env::current_dir() {
            normalize_lexical_abs(&cwd.join(self.ws_root).to_string_lossy().replace('\\', "/"))
        } else {
            self.ws_lex.clone()
        };
        resolve_kernel_abs_preserving_tail(&ws_abs).unwrap_or(ws_abs)
    }
}

#[inline]
pub(crate) fn is_env_template_filename(leaf_lower: &str) -> bool {
    cortex_core::is_env_template_filename(leaf_lower)
}

pub(crate) fn is_secret_segments(segs: &[&str]) -> bool {
    segs.iter().any(|s| {
        matches!(s.to_ascii_lowercase().as_str(), ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker")
    }) || segs.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex")
    }) || segs.last().is_some_and(|last| {
        let low = last.to_ascii_lowercase();
        cortex_core::grants::tiers::is_tier2b_secret_filename(last)
            || matches!(
                low.as_str(),
                "ws_cap.token"
                    | "snapshot.key"
                    | "grants.key"
                    | "dek_keyring.json"
                    | "webauthn_creds.json"
            )
    })
}

pub(crate) fn is_protected_segments(segs: &[&str]) -> bool {
    classify_ws_rel_segments(segs) != GrantTier::NormalWorkspace
}

/// Extract normalized workspace-relative path segments from a raw relative or absolute path
/// inside `ctx.ws_root` (ASCII case-insensitive against `ws_lex`/`ws_canon`, rejecting
/// symlink-before-`..`, percent smuggling, controls, and homoglyphs).
pub(crate) fn extract_ws_rel_segments_ctx(
    raw_target: &str,
    ctx: &PathContext<'_>,
) -> Option<Vec<String>> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || is_bare_backslash_escape(trimmed)
        || has_percent_encoded_path_smuggling(trimmed)
        || contains_forbidden_terminal_chars(trimmed)
        || contains_confusable_path_homoglyph(trimmed)
    {
        return None;
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    if is_windows_drive_path(stripped) {
        return None;
    }
    let norm = stripped.replace('\\', "/");
    if norm.is_empty() || norm == "~" || norm.starts_with("~/") || is_other_user_tilde_path(&norm) {
        return None;
    }
    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        let abs_canon = resolve_kernel_abs_preserving_tail(&norm);
        if eq_path_ci(&abs_lex, &ctx.ws_lex)
            || ctx.ws_canon.as_deref().is_some_and(|wc| eq_path_ci(&abs_lex, wc))
            || abs_canon.as_deref().is_some_and(|ac| {
                eq_path_ci(ac, &ctx.ws_lex)
                    || ctx.ws_canon.as_deref().is_some_and(|wc| eq_path_ci(ac, wc))
            })
        {
            return Some(Vec::new());
        }
        let rel_str = strip_path_prefix_ci(&abs_lex, &ctx.ws_lex)
            .or_else(|| ctx.ws_canon.as_deref().and_then(|wc| strip_path_prefix_ci(&abs_lex, wc)))
            .or_else(|| {
                abs_canon.as_deref().and_then(|ac| {
                    ctx.ws_canon
                        .as_deref()
                        .and_then(|wc| strip_path_prefix_ci(ac, wc))
                        .or_else(|| strip_path_prefix_ci(ac, &ctx.ws_lex))
                })
            })?;
        return normalize_lexical_rel(&rel_str);
    }
    if rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), &norm)
    {
        return None;
    }
    normalize_lexical_rel(&norm)
}

/// Dedicated write/destructive-only Protected-Ancestor Guard (`ADR-0010` §2.1).
///
/// Matches strict proper ancestor directories (`.github` unconditionally; `profiles`/`scripts`
/// when any exact CORTEX file exists on disk via `symlink_metadata`, or fail-closed when
/// `ctx.ws_root` does not exist on disk). NEVER folded into `is_protected_segments`.
pub(crate) fn is_protected_ancestor_dir_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || is_bare_backslash_escape(trimmed) {
        return false;
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    if is_windows_drive_path(stripped) {
        return false;
    }
    let norm = stripped.replace('\\', "/");
    if norm.is_empty() || norm == "~" || norm.starts_with("~/") || is_other_user_tilde_path(&norm) {
        return false;
    }
    let ws_disk_opt = ctx
        .ws_canon_path
        .as_deref()
        .or_else(|| fs::symlink_metadata(ctx.ws_root).ok().map(|_| ctx.ws_root));
    let check_rel = |rel: &str| -> bool {
        let Some(segs) = normalize_lexical_rel(rel) else {
            return false;
        };
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        is_protected_ancestor_ws_segments_with_policy(&refs, ws_disk_opt, &ctx.policy)
            || ctx.matches_managed_ancestor_segments(&refs)
    };
    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        if let Some(rel) = strip_path_prefix_ci(&abs_lex, &ctx.ws_lex)
            .or_else(|| ctx.ws_canon.as_deref().and_then(|wc| strip_path_prefix_ci(&abs_lex, wc)))
            && check_rel(&rel)
        {
            return true;
        }
        if let Some(abs_canon) = resolve_kernel_abs_preserving_tail(&norm)
            && let Some(rel) = ctx
                .ws_canon
                .as_deref()
                .and_then(|wc| strip_path_prefix_ci(&abs_canon, wc))
                .or_else(|| strip_path_prefix_ci(&abs_canon, &ctx.ws_lex))
            && check_rel(&rel)
        {
            return true;
        }
        return false;
    }
    if check_rel(&norm) {
        return true;
    }
    let ws_res = ctx.ws_resolved();
    let joined = format!("{}/{}", ws_res.trim_end_matches('/'), norm.trim_start_matches('/'));
    if let Some(abs_canon) = resolve_kernel_abs_preserving_tail(&joined)
        && let Some(rel) = strip_path_prefix_ci(&abs_canon, &ws_res)
            .or_else(|| ctx.ws_canon.as_deref().and_then(|wc| strip_path_prefix_ci(&abs_canon, wc)))
            .or_else(|| strip_path_prefix_ci(&abs_canon, &ctx.ws_lex))
        && check_rel(&rel)
    {
        return true;
    }
    false
}

pub(crate) fn is_other_user_tilde_path(norm: &str) -> bool {
    norm.starts_with('~') && norm != "~" && !norm.starts_with("~/")
}

pub(crate) fn has_percent_encoded_path_smuggling(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
}

fn evaluate_path_policy_for_op<F: Fn(&[&str]) -> bool>(
    raw_target: &str,
    ctx: &PathContext<'_>,
    op: OperationKind,
    seg_pred: &F,
) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || is_bare_backslash_escape(trimmed) {
        return false;
    }
    if has_percent_encoded_path_smuggling(trimmed)
        || contains_forbidden_terminal_chars(trimmed)
        || contains_confusable_path_homoglyph(trimmed)
    {
        return true;
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    if is_windows_drive_path(stripped) || stripped.starts_with("\\\\") {
        return true;
    }
    let norm = stripped.replace('\\', "/");
    if norm.is_empty() {
        return false;
    }
    if is_other_user_tilde_path(&norm) {
        return true;
    }
    if norm == "~" || norm.starts_with("~/") {
        let after = norm.strip_prefix("~/").unwrap_or("");
        let Some(segs) = (!after.is_empty()).then(|| normalize_lexical_rel(after)).flatten() else {
            return true;
        };
        let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if classify_home_rel_segments_for_op(&seg_refs, &ctx.policy, op)
            != GrantTier::NormalWorkspace
        {
            return true;
        }
        let Some(home) = ctx.home_dir else { return true };
        let expanded = format!(
            "{}/{after}",
            normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"))
        );
        return evaluate_path_policy_for_op(&expanded, ctx, op, seg_pred);
    }

    let ws_ref = ctx.ws_resolved();
    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        let Some(abs_canon) = resolve_kernel_abs_preserving_tail(&norm) else {
            return true;
        };
        let ws_raw_clean = ctx
            .ws_root
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string();
        let ws_raw_base = if ws_raw_clean.is_empty() { "/" } else { ws_raw_clean.as_str() };
        if let Some(raw_rel) = strip_path_prefix(&norm, ws_raw_base)
            .or_else(|| ctx.ws_canon.as_deref().and_then(|wc| strip_path_prefix(&norm, wc)))
            && rejects_raw_ancestor_symlinks_before_dotdot(
                ctx.ws_root,
                ctx.ws_canon_path.as_deref(),
                raw_rel,
            )
        {
            return true;
        }
        let is_ws_root_lex = eq_path_ci(&abs_lex, &ctx.ws_lex) || eq_path_ci(&abs_lex, &ws_ref);
        if is_ws_root_lex && eq_path_ci(&abs_canon, &ws_ref) {
            return false;
        }
        let ws_for_lex = if is_ws_root_lex || strip_path_prefix_ci(&abs_lex, &ctx.ws_lex).is_some() {
            ctx.ws_lex.as_str()
        } else {
            ws_ref.as_str()
        };
        let lex_tier = classify_canonical_path_for_op(
            &abs_lex,
            ws_for_lex,
            &ctx.home_roots,
            &ctx.cortex_home_roots,
            &ctx.managed_entries,
            &ctx.policy,
            op,
        );
        let canon_tier = classify_canonical_path_for_op(
            &abs_canon,
            &ws_ref,
            &ctx.home_roots,
            &ctx.cortex_home_roots,
            &ctx.managed_entries,
            &ctx.policy,
            op,
        );
        if lex_tier.max_precedence(canon_tier) != GrantTier::NormalWorkspace {
            return true;
        }
        if let Some((base_ws, rel_str)) = extract_abs_workspace_rel(
            &norm,
            &abs_lex,
            Some(&abs_canon),
            ctx.ws_root,
            &ctx.ws_lex,
            ctx.ws_canon_path.as_deref(),
            ctx.ws_canon.as_deref(),
        ) {
            let Some(segs) = normalize_lexical_rel(&rel_str) else {
                return true;
            };
            return check_rel_with_ancestors(base_ws, ctx.ws_canon_path.as_deref(), segs, 0, seg_pred);
        }
        return false;
    }

    if rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), &norm) {
        return true;
    }
    let Some(segs) = normalize_lexical_rel(&norm) else {
        return true;
    };
    if let Some(wc) = ctx.ws_canon.as_deref() {
        let joined = format!("{wc}/{}", norm.trim_start_matches('/'));
        let Some(ac) = resolve_kernel_abs_preserving_tail(&joined) else {
            return true;
        };
        if !eq_path_ci(&ac, wc)
            && classify_canonical_path_for_op(
                &ac,
                wc,
                &ctx.home_roots,
                &ctx.cortex_home_roots,
                &ctx.managed_entries,
                &ctx.policy,
                op,
            ) != GrantTier::NormalWorkspace
        {
            return true;
        }
    }
    check_rel_with_ancestors(ctx.ws_root, ctx.ws_canon_path.as_deref(), segs, 0, seg_pred)
}

pub(crate) fn is_protected_governance_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    evaluate_path_policy_for_op(raw_target, ctx, OperationKind::Write, &|segs| {
        classify_ws_rel_segments_with_policy(segs, &ctx.policy) != GrantTier::NormalWorkspace
            || ctx.matches_managed_segments(segs)
    })
}

/// Detect protected governance, 5-harness config/plugin, `.env*` (excl. templates),
/// `~/.gemini/**`, `~/.cortex/**`, `~/.config/opencode/**`, `~/.pi/**`, `~/.ssh/**`, `~/.aws/**`,
/// `~/.gnupg/**`, `~/.kube/**`, `~/.netrc`, `~/.npmrc`, `~/.docker/**`, `~<user>/`,
/// symlink+`..` traversal, and out-of-workspace targets.
pub fn is_protected_governance_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    is_protected_governance_path_ctx(raw_target, &PathContext::new(workspace_root, home_dir_opt))
}

/// Return `true` iff `raw_target` resolves to the workspace root (`.`, `./`, `<ws_root>`),
/// an ancestor directory of the workspace, `.git`, or a workspace directory directly containing
/// `.git`/`.cortex`/`_genesis`/`.env*` secrets (for blocking unrestricted recursive dumps — `H2`).
pub(crate) fn is_workspace_root_or_sweep_root_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return false;
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    let norm = stripped.replace('\\', "/");
    let trim_sl = norm.trim_end_matches('/');
    if matches!(trim_sl, "." | "./" | ".." | "/" | "~") || norm == "/" || norm == "./" {
        return true;
    }
    let segs_raw: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if segs_raw.is_empty() || segs_raw.last().is_some_and(|s| s.eq_ignore_ascii_case(".git")) {
        return true;
    }
    let ws_res = ctx.ws_resolved();
    let abs_cand = if norm.starts_with('/') {
        resolve_kernel_abs_preserving_tail(&norm)
    } else {
        let joined = format!("{}/{}", ws_res.trim_end_matches('/'), norm.trim_start_matches('/'));
        resolve_kernel_abs_preserving_tail(&joined)
    };
    let Some(abs_canon) = abs_cand else {
        return true;
    };
    if abs_canon == ws_res || abs_canon == ctx.ws_lex {
        return true;
    }
    // Ancestor of workspace root (e.g. `..` or parent dir containing workspace)
    if strip_path_prefix(&ws_res, &abs_canon).is_some()
        || strip_path_prefix(&ctx.ws_lex, &abs_canon).is_some()
    {
        return true;
    }
    // Check if an existing target directory directly holds `.git`, `.cortex`, `_genesis`, or non-template `.env*`.
    let target_dir = Path::new(&abs_canon);
    if target_dir.is_dir()
        && let Ok(entries) = fs::read_dir(target_dir)
    {
        for entry in entries.flatten().take(256) {
            if let Some(name) = entry.file_name().to_str() {
                let low = name.to_ascii_lowercase();
                if matches!(low.as_str(), ".git" | ".cortex" | "_genesis" | ".env")
                    || (low.starts_with(".env.") && !is_env_template_filename(&low))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Return `true` iff `raw_target` is a read-denied secret/key/OS-root path (Tier 1B, Tier 1C
/// excluding closed macOS SDKs, Tier 2B) or a Tier-3 external path denied by `external_host_policy`
/// (`StrictGrantRequired`).
pub(crate) fn is_secret_or_external_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    evaluate_path_policy_for_op(raw_target, ctx, OperationKind::Read, &is_secret_segments)
}

#[cfg(test)]
pub(crate) fn is_secret_or_external_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    is_secret_or_external_path_ctx(raw_target, &PathContext::new(workspace_root, home_dir_opt))
}

fn has_safe_non_code_extension(rel_path: &str) -> bool {
    let p = Path::new(rel_path);
    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else { return false };
    if fname.is_empty() || (fname.starts_with('.') && fname.matches('.').count() == 1) {
        return false;
    }
    let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { return false };
    !stem.is_empty()
        && stem != "."
        && matches!(
            p.extension().and_then(|e| e.to_str()),
            Some(ext) if ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("rst") || ext.eq_ignore_ascii_case("toml")
        )
}

pub(crate) fn is_suppression_exempt_non_code_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    if raw_target.is_empty() || matches!(raw_target, "<unknown>" | "/dev/null")
        || raw_target.contains('"') || raw_target.ends_with(['/', '\\'])
        || raw_target.ends_with(char::is_whitespace) || raw_target.chars().any(char::is_control)
    {
        return false;
    }
    let norm = raw_target.replace('\\', "/");
    if norm == "~" || norm.starts_with("~/") || is_other_user_tilde_path(&norm) || norm.contains("..") {
        return false;
    }
    let ws_res = ctx.ws_resolved();
    let resolved_abs = if norm.starts_with('/') {
        let Some(r) = resolve_kernel_abs_preserving_tail(&norm) else { return false };
        r
    } else {
        let rel = if !ctx.ws_root.join(&norm).exists() {
            norm.strip_prefix("b/").or_else(|| norm.strip_prefix("a/")).unwrap_or(&norm)
        } else {
            norm.as_str()
        };
        if rel.is_empty() || rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), rel) {
            return false;
        }
        let joined = format!("{}/{}", ws_res.trim_end_matches('/'), rel.trim_start_matches('/'));
        let Some(r) = resolve_kernel_abs_preserving_tail(&joined) else { return false };
        r
    };
    let Some(rel) = strip_path_prefix(&resolved_abs, &ws_res).or_else(|| strip_path_prefix(&resolved_abs, &ctx.ws_lex)) else {
        return false;
    };
    if rel.is_empty() || rel.contains("..") {
        return false;
    }
    if cortex_core::is_markdown_prose_path(rel) || has_safe_non_code_extension(rel) {
        return true;
    }
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    segs.len() >= 2 && matches!(segs[0], "target" | "dist")
}

/// Return `true` iff `raw_target` resolves (after symlink resolution inside `ws_root`) to a
/// non-code prose/data file (`.md`, `.markdown`, `.json`, `.txt`, `.rst`, `.toml`) or a clean
/// workspace-relative build output (`target/...`, `dist/...`).
pub fn is_suppression_exempt_non_code_path(raw_target: &str, ws_root: &Path) -> bool {
    is_suppression_exempt_non_code_path_ctx(raw_target, &PathContext::new(ws_root, None))
}