//! Read-only installed skill tree and skill validator script canonical path verification
//! extracted from [`crate::harnesses::path_policy`] (`ADR-0020`, modularity split).

#![forbid(unsafe_code)]

use crate::harnesses::path_namei::{
    MAX_PATH_SEGMENT_DEPTH, normalize_lexical_abs, resolve_kernel_abs_preserving_tail,
    strip_path_prefix,
};
use crate::harnesses::path_policy::{
    PathContext, is_other_user_tilde_path, is_secret_segments, is_windows_drive_path,
};
use std::fs;

const ALLOWED_SKILL_ROOTS: &[&[&str]] = &[
    &[".gemini", "config", "skills"],
    &[".gemini", "antigravity", "builtin", "skills"],
    &[".gemini", "antigravity-cli", "builtin", "skills"],
    &[".gemini", "antigravity-ide", "builtin", "skills"],
    &[".gemini", "antigravity-acp", "builtin", "skills"],
    &[".agents", "skills"],
    &[".claude", "skills"],
    &[".codex", "skills"],
];

const ALLOWED_VALIDATOR_PREFIXES: &[&str] = &[
    "validate", "check", "lint", "verify", "audit", "inspect",
];

struct VerifiedSkillTarget {
    root_len: usize,
    segs: Vec<String>,
    home_abs: String,
    canon_skill_dir: String,
    canon_target: String,
}

fn verify_skill_target_canonical(
    raw_target: &str,
    ctx: &PathContext<'_>,
) -> Option<VerifiedSkillTarget> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || is_other_user_tilde_path(trimmed)
        || is_windows_drive_path(trimmed)
    {
        return None;
    }
    let home = ctx.home_dir?;
    if fs::symlink_metadata(home).is_ok_and(|m| m.file_type().is_symlink() || !m.is_dir()) {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    if norm.split('/').any(|s| s == "..") {
        return None;
    }

    let rel: String = if let Some(after) = norm.strip_prefix("~/") {
        after.to_string()
    } else if let Some(after) = norm
        .strip_prefix("$HOME/")
        .or_else(|| norm.strip_prefix("${HOME}/"))
        .or_else(|| norm.strip_prefix("$home/"))
        .or_else(|| norm.strip_prefix("${home}/"))
    {
        after.to_string()
    } else if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        ctx.home_roots
            .iter()
            .find_map(|hr| strip_path_prefix(&abs_lex, hr))?
            .to_string()
    } else {
        return None;
    };

    let segs: Vec<String> = rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    if segs.is_empty() || segs.len() > MAX_PATH_SEGMENT_DEPTH {
        return None;
    }

    let root = ALLOWED_SKILL_ROOTS.iter().copied().find(|root| {
        segs.len() > root.len()
            && segs[..root.len()]
                .iter()
                .zip(root.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })?;

    let skill_name = &segs[root.len()];
    if skill_name.is_empty()
        || skill_name.starts_with('.')
        || skill_name.contains(['*', '?', '[', '{'])
    {
        return None;
    }

    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if is_secret_segments(&seg_refs)
        || seg_refs[root.len()..]
            .iter()
            .any(|&s| is_secret_segments(&[s]) || s.eq_ignore_ascii_case(".git"))
    {
        return None;
    }

    let home_abs = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
    let canon_home = resolve_kernel_abs_preserving_tail(&home_abs)?;
    let expected_canon_root = format!("{canon_home}/{}", root.join("/"));
    let raw_skill_root = format!("{home_abs}/{}", segs[..root.len()].join("/"));
    let canon_skill_root = resolve_kernel_abs_preserving_tail(&raw_skill_root)?;
    if canon_skill_root != expected_canon_root {
        return None;
    }

    let raw_skill_dir = format!("{home_abs}/{}", segs[..=root.len()].join("/"));
    let canon_skill_dir = resolve_kernel_abs_preserving_tail(&raw_skill_dir)?;
    let skill_rel = strip_path_prefix(&canon_skill_dir, &canon_skill_root)?;
    if skill_rel.is_empty() || skill_rel.contains('/') {
        return None;
    }

    let raw_target_abs = format!("{home_abs}/{}", segs.join("/"));
    let canon_target = resolve_kernel_abs_preserving_tail(&raw_target_abs)?;
    if canon_target != canon_skill_dir
        && strip_path_prefix(&canon_target, &canon_skill_dir).is_none()
    {
        return None;
    }
    if let Some(canon_rel) = strip_path_prefix(&canon_target, &canon_skill_dir) {
        let crefs: Vec<&str> = canon_rel.split('/').filter(|s| !s.is_empty()).collect();
        if is_secret_segments(&crefs)
            || crefs
                .iter()
                .any(|&s| is_secret_segments(&[s]) || s.eq_ignore_ascii_case(".git"))
        {
            return None;
        }
    }

    Some(VerifiedSkillTarget {
        root_len: root.len(),
        segs,
        home_abs,
        canon_skill_dir,
        canon_target,
    })
}

/// Return `true` iff `raw_target` is a non-secret path strictly inside an allowlisted installed
/// skill tree (`~/.gemini/config/skills/<skill>/**`, `~/.gemini/antigravity*/builtin/skills/<skill>/**`,
/// `~/.agents/skills/<skill>/**`, `~/.claude/skills/<skill>/**`, `~/.codex/skills/<skill>/**`)
/// with canonical kernel resolution staying inside `<skill>` (no `..`, no symlink escape).
pub(crate) fn is_allowed_read_only_skill_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    verify_skill_target_canonical(raw_target, ctx).is_some()
}

/// Return `true` iff `raw_target` canonically resolves inside an allowlisted skill `scripts/`
/// directory, is not secret/symlink-escaped, and its basename starts with a read-only validator
/// prefix (`validate`, `check`, `lint`, `verify`, `audit`, `inspect`).
pub(crate) fn is_allowed_skill_validator_script_ctx(
    raw_target: &str,
    ctx: &PathContext<'_>,
) -> bool {
    let Some(verified) = verify_skill_target_canonical(raw_target, ctx) else {
        return false;
    };
    if verified.segs.len() < verified.root_len + 3 {
        return false;
    }
    if !verified.segs[verified.root_len + 1].eq_ignore_ascii_case("scripts") {
        return false;
    }
    let raw_scripts_dir = format!(
        "{}/{}",
        verified.home_abs,
        verified.segs[..=verified.root_len + 1].join("/")
    );
    let Some(canon_scripts_dir) = resolve_kernel_abs_preserving_tail(&raw_scripts_dir) else {
        return false;
    };
    let expected_scripts_dir = format!("{}/scripts", verified.canon_skill_dir);
    if canon_scripts_dir != expected_scripts_dir {
        return false;
    }
    if strip_path_prefix(&verified.canon_target, &canon_scripts_dir).is_none() {
        return false;
    }
    let Some(raw_base) = verified.segs.last() else {
        return false;
    };
    let Some(canon_base) = verified.canon_target.rsplit('/').next() else {
        return false;
    };
    let has_validator_prefix = |name: &str| {
        !name.contains(['*', '?', '[', '{']) && {
            let low = name.to_ascii_lowercase();
            ALLOWED_VALIDATOR_PREFIXES
                .iter()
                .any(|pfx| low.starts_with(pfx))
        }
    };
    if !has_validator_prefix(raw_base) || !has_validator_prefix(canon_base) {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(&verified.canon_target)
        && !meta.file_type().is_file()
    {
        return false;
    }
    true
}
