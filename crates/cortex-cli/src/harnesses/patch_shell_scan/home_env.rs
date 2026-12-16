//! Benign system/toolchain token allowlist, safe dev env-var rules (`TMPDIR`, `CARGO_TARGET_DIR`,
//! `PATH`), shell path heuristics, and parsed `$HOME` / `${HOME...}` / `$CORTEX_HOME` /
//! `$XDG_CONFIG_HOME` normalization.

#![forbid(unsafe_code)]

use super::cmd_classifier::is_null_device;
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_protected_governance_path_ctx,
    is_protected_segments, is_real_unix_root_first_seg, is_secret_or_external_path_ctx,
};
use cortex_core::grants::{eq_path_ci, strip_path_prefix_ci, tiers::is_tier1c_os_root};
use std::path::Path;

pub(super) fn is_http_url(tok: &str) -> bool {
    tok.as_bytes().get(..7).is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
        || tok.as_bytes().get(..8).is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
}

fn is_direct_name(s: &str) -> bool {
    !s.is_empty() && !s.contains(['/', '\\']) && !matches!(s, "." | "..")
}

pub(super) fn is_benign_user_toolchain_rel(rest: &str) -> bool {
    if [".cargo/bin/", ".local/bin/", ".local/share/mise/shims/"]
        .into_iter()
        .any(|p| rest.strip_prefix(p).is_some_and(is_direct_name))
    {
        return true;
    }
    if let Some(after) = rest.strip_prefix(".rustup/toolchains/") {
        let mut p = after.split('/');
        return matches!(
            (p.next(), p.next(), p.next(), p.next()),
            (Some(tc), Some("bin"), Some(tool), None) if is_direct_name(tc) && is_direct_name(tool)
        );
    }
    false
}

pub(super) fn is_benign_system_token(cleaned: &str, is_cmd: bool, ctx: &PathContext<'_>) -> bool {
    if cleaned.is_empty() || is_http_url(cleaned) || is_null_device(cleaned) {
        return true;
    }
    if !is_cmd || cleaned.contains("..") {
        return false;
    }
    if ["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/opt/homebrew/sbin/", "/sbin/", "/usr/sbin/"]
        .into_iter()
        .any(|p| cleaned.starts_with(p))
    {
        return true;
    }
    if cleaned.strip_prefix("~/").is_some_and(is_benign_user_toolchain_rel) {
        return true;
    }
    ctx.home_roots.iter().any(|hr| {
        cleaned
            .strip_prefix(hr.trim_end_matches('/'))
            .and_then(|s| s.strip_prefix('/'))
            .is_some_and(is_benign_user_toolchain_rel)
    })
}

fn is_safe_path_entry(e: &str, ctx: &PathContext<'_>) -> bool {
    if e.is_empty() { return true; }
    if e.contains("..") { return false; }
    if matches!(
        e,
        "/bin" | "/usr/bin" | "/usr/local/bin" | "/opt/homebrew/bin" | "/opt/homebrew/sbin"
            | "/sbin" | "/usr/sbin"
    ) {
        return true;
    }
    let home_rel = e
        .strip_prefix("~/")
        .or_else(|| e.strip_prefix("$HOME/"))
        .or_else(|| e.strip_prefix("${HOME}/"));
    if let Some(r) = home_rel {
        return matches!(
            r.trim_end_matches('/'),
            ".cargo/bin" | ".local/bin" | ".local/share/mise/shims"
        ) || r.starts_with(".rustup/toolchains/");
    }
    !is_protected_governance_path_ctx(e, ctx)
}

pub(super) fn is_safe_dev_env_assign(tok: &str, ctx: &PathContext<'_>) -> bool {
    let Some((key, val)) = tok.split_once('=') else { return false };
    if matches!(key, "TMPDIR" | "TEMP" | "TMP" | "CARGO_TARGET_DIR") {
        let v = val.trim();
        let segs: Vec<&str> = v.split('/').filter(|s| !s.is_empty()).collect();
        return !v.contains("..") && (v == "/tmp" || v.starts_with("/tmp/")) && !is_protected_segments(&segs);
    }
    key == "PATH" && val.split(':').all(|e| is_safe_path_entry(e.trim(), ctx))
}

pub(super) fn normalize_home_env_token(tok: &str) -> String {
    let low = tok
        .to_ascii_lowercase()
        .replace('\\', "/")
        .replace("${env:userprofile}", "${home}")
        .replace("$env:userprofile", "$home")
        .replace("${env:home}", "${home}")
        .replace("$env:home", "$home")
        .replace("${env:cortex_home}", "${cortex_home}")
        .replace("$env:cortex_home", "$cortex_home")
        .replace("${env:xdg_config_home}", "${xdg_config_home}")
        .replace("$env:xdg_config_home", "$xdg_config_home");
    let (bytes, mut out, mut i) = (low.as_bytes(), String::with_capacity(low.len()), 0usize);
    while i < bytes.len() {
        if bytes[i..].starts_with(b"${")
            && let Some(rel) = bytes[i + 2..].iter().position(|&b| b == b'}')
        {
            let body = &low[i + 2..i + 2 + rel];
            let var = body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or(body);
            if matches!(var, "home" | "cortex_home" | "xdg_config_home") {
                out.push_str("${");
                out.push_str(var);
                out.push('}');
                i += rel + 3;
                continue;
            }
        }
        let ch = low[i..].chars().next().unwrap_or('\0');
        if !(ch == '/' && out.ends_with('/')) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    while out.contains("/./") {
        out = out.replace("/./", "/");
    }
    while let Some(stripped) = out.strip_suffix("/.") {
        out.truncate(stripped.len());
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HomeEnvMatch {
    /// Unconditionally Tier-1 non-grantable governance/bare `$HOME` reference (`$CORTEX_HOME`,
    /// `$HOME/.cortex`, `$HOME/.gemini`, `$HOME/.pi`, `$HOME/.config/opencode`, bare `$HOME`,
    /// or obfuscated parameter expansion).
    Tier1Invariant(String),
    /// Clean, single-path Tier-2B secret reference (`$HOME/.ssh/...`, `${HOME}/.aws/...`,
    /// `$HOME/.kube/...`, `$HOME/.env*`, etc.) routed through canonical Tier-2B Phase-2 lookup (`M10`).
    Tier2BExpandable {
        expanded_tilde: String,
        is_dir_hint: bool,
        matched_pat: String,
    },
}

/// Strip a clean, un-obfuscated `$HOME/`, `${HOME}/`, `$env:HOME/`, or `$env:USERPROFILE/` prefix
/// (case-insensitive) while preserving original path case on the suffix and rejecting `..`,
/// wildcards, or parameter expansions.
pub(super) fn try_expand_clean_home_env_to_tilde(tok: &str) -> Option<(String, bool)> {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slash_norm = trimmed.replace('\\', "/");
    let low = slash_norm.to_ascii_lowercase();
    let rest_opt = [
        "$home/",
        "${home}/",
        "$env:home/",
        "${env:home}/",
        "$env:userprofile/",
        "${env:userprofile}/",
    ]
    .iter()
    .find_map(|pfx| low.starts_with(pfx).then(|| &slash_norm[pfx.len()..]));
    let rest = rest_opt?.trim_start_matches('/');
    if rest.is_empty()
        || rest.contains(['\0', '*', '?', '[', '{', '}', '$', '`'])
        || rest.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    let is_dir_hint = rest.ends_with('/');
    let clean_rest = rest.trim_end_matches('/');
    if clean_rest.is_empty() {
        return None;
    }
    Some((format!("~/{clean_rest}"), is_dir_hint))
}

const TIER1_HOME_ENV_PATTERNS: &[&str] = &[
    "$cortex_home",
    "${cortex_home}",
    "$home/.cortex",
    "${home}/.cortex",
    "$home/.pi",
    "${home}/.pi",
    "$home/.claude",
    "${home}/.claude",
    "$home/.cursor",
    "${home}/.cursor",
    "$home/.config/opencode",
    "${home}/.config/opencode",
    "$xdg_config_home/opencode",
    "${xdg_config_home}/opencode",
];

fn match_tier1_gemini_home_env(norm: &str) -> Option<&'static str> {
    for pfx in ["$home/.gemini", "${home}/.gemini"] {
        let mut search = norm;
        while let Some(pos) = search.find(pfx) {
            let after = &search[pos + pfx.len()..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, ';' | '|' | '&' | '\'' | '"' | ')' | '(' | '>' | '<' | '`')
                })
                .unwrap_or(after.len());
            let tail = &after[..end];
            if tail.is_empty() || tail == "/" {
                return Some("$home/.gemini");
            }
            if let Some(rest) = tail.strip_prefix('/') {
                let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
                if let Some(&first) = segs.first() {
                    if first == "config"
                        || first == "settings.json"
                        || first == "settings.local.json"
                        || first.starts_with("oauth")
                    {
                        return Some("$home/.gemini/config-or-auth");
                    }
                    if first.starts_with("antigravity") {
                        if segs.get(1).is_some_and(|&s| {
                            s == "settings.json"
                                || s == "settings.local.json"
                                || s == "hooks.json"
                                || s == "config"
                                || s.starts_with("oauth")
                        }) {
                            return Some("$home/.gemini/antigravity/auth-or-config");
                        }
                        if segs[1..]
                            .windows(2)
                            .any(|w| w[0] == ".system_generated" && w[1] == "logs")
                        {
                            return Some("$home/.gemini/antigravity/.system_generated/logs");
                        }
                    }
                }
            }
            search = &after[end..];
        }
    }
    None
}

const TIER2B_HOME_ENV_PATTERNS: &[&str] = &[
    "$home/.ssh",
    "${home}/.ssh",
    "$home/.aws",
    "${home}/.aws",
    "$home/.gnupg",
    "${home}/.gnupg",
    "$home/.kube",
    "${home}/.kube",
    "$home/.netrc",
    "${home}/.netrc",
    "$home/.npmrc",
    "${home}/.npmrc",
    "$home/.git-credentials",
    "${home}/.git-credentials",
    "$home/.pypirc",
    "${home}/.pypirc",
    "$home/.docker",
    "${home}/.docker",
    "$home/.env",
    "${home}/.env",
    "$home/.config/gh",
    "${home}/.config/gh",
    "$home/.config/gcloud",
    "${home}/.config/gcloud",
    "$home/library/keychains",
    "${home}/library/keychains",
    "$xdg_config_home/",
    "${xdg_config_home}/",
];

pub(super) fn match_home_env_classified(tok: &str, is_cmd: bool) -> Option<HomeEnvMatch> {
    let norm = normalize_home_env_token(tok);
    if is_cmd {
        for pfx in ["$home/", "${home}/"] {
            if let Some(rest) = norm.strip_prefix(pfx) && !rest.contains("..") && is_benign_user_toolchain_rel(rest) {
                return None;
            }
        }
    }
    if let Some(&pat) = TIER1_HOME_ENV_PATTERNS.iter().find(|&&p| norm.contains(p)) {
        return Some(HomeEnvMatch::Tier1Invariant(pat.to_string()));
    }
    if let Some(pat) = match_tier1_gemini_home_env(&norm) {
        return Some(HomeEnvMatch::Tier1Invariant(pat.to_string()));
    }
    if matches!(norm.as_str(), "$home" | "${home}" | "$xdg_config_home" | "${xdg_config_home}") {
        return Some(HomeEnvMatch::Tier1Invariant(norm));
    }
    if let Some(&pat) = TIER2B_HOME_ENV_PATTERNS.iter().find(|&&p| norm.contains(p)) {
        if !is_cmd
            && let Some((expanded_tilde, is_dir_hint)) = try_expand_clean_home_env_to_tilde(tok)
        {
            return Some(HomeEnvMatch::Tier2BExpandable {
                expanded_tilde,
                is_dir_hint,
                matched_pat: pat.to_string(),
            });
        }
        return Some(HomeEnvMatch::Tier1Invariant(pat.to_string()));
    }
    None
}

pub(super) fn match_home_env(tok: &str, is_cmd: bool) -> Option<String> {
    match match_home_env_classified(tok, is_cmd)? {
        HomeEnvMatch::Tier1Invariant(pat) => Some(pat),
        HomeEnvMatch::Tier2BExpandable { matched_pat, .. } => Some(matched_pat),
    }
}

pub(super) fn check_home_env_path(
    cand: &str,
    is_cmd: bool,
    ro: bool,
    ctx: &PathContext<'_>,
) -> Option<String> {
    if ro && !is_cmd && is_allowed_read_only_skill_path_ctx(cand, ctx) {
        return None;
    }
    let is_denied = |p: &str| {
        if ro {
            is_secret_or_external_path_ctx(p, ctx)
        } else {
            is_protected_governance_path_ctx(p, ctx)
        }
    };
    if !is_cmd
        && let Some((tilde, _)) = try_expand_clean_home_env_to_tilde(cand)
        && is_denied(&tilde)
    {
        return Some(tilde);
    }
    let norm = normalize_home_env_token(cand);
    for pfx in ["$home/", "${home}/"] {
        if let Some(rest) = norm.strip_prefix(pfx) {
            if is_cmd && !rest.contains("..") && is_benign_user_toolchain_rel(rest) {
                return None;
            }
            if is_denied(&format!("~/{rest}")) {
                return Some(cand.to_string());
            }
        }
    }
    for pfx in ["$xdg_config_home/", "${xdg_config_home}/"] {
        if let Some(rest) = norm.strip_prefix(pfx) && is_denied(&format!("~/.config/{rest}")) {
            return Some(cand.to_string());
        }
    }
    if norm == "$cortex_home"
        || norm == "${cortex_home}"
        || norm.starts_with("$cortex_home/")
        || norm.starts_with("${cortex_home}/")
    {
        return Some(cand.to_string());
    }
    None
}

pub(super) fn detect_script_home_env_access(code: &str) -> Option<String> {
    let low = code.to_ascii_lowercase();
    for var in ["home", "cortex_home", "xdg_config_home"] {
        for pat in [
            format!("environ['{var}']"),
            format!("environ[\"{var}\"]"),
            format!("environ.get('{var}'"),
            format!("environ.get(\"{var}\""),
            format!("getenv('{var}'"),
            format!("getenv(\"{var}\""),
            format!("process.env.{var}"),
            format!("process.env['{var}']"),
            format!("process.env[\"{var}\"]"),
        ] {
            if low.contains(&pat) {
                return Some(pat);
            }
        }
    }
    None
}

pub(super) fn looks_like_shell_path(s: &str) -> bool {
    s.contains(['/', '\\'])
        || s.starts_with(['.', '~', '_'])
        || cortex_core::grants::tiers::TIER1_FILENAMES
            .iter()
            .any(|f| s.eq_ignore_ascii_case(f))
        || cortex_core::grants::tiers::is_tier2b_secret_filename(s)
        || cortex_core::grants::tiers::PROTECTED_ANCESTOR_ROOT_DIRS
            .iter()
            .any(|d| s.eq_ignore_ascii_case(d))
}

pub(super) fn looks_like_shell_path_with_policy(
    s: &str,
    policy: &cortex_core::RepoPathPolicy,
) -> bool {
    looks_like_shell_path(s)
        || policy.matches_single_segment_or_custom_root(s)
        || (!s.contains(['/', '\\']) && policy.is_strict_proper_ancestor_of_custom(&[s]))
}

pub(super) fn strip_file_uri(cand: &str) -> &str {
    cortex_core::grants::strip_file_uri_prefix(cand)
}

pub(super) fn has_inner_shell_delims(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || matches!(c, ';' | '|' | '&' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | '\'' | '"' | '<' | '>')
    })
}

pub(super) fn is_real_abs_in_script(abs: &str, ctx: &PathContext<'_>) -> bool {
    let segs: Vec<&str> = abs.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    let clean = if segs.is_empty() { "/".to_string() } else { format!("/{}", segs.join("/")) };
    let matches_root = |r: &str| eq_path_ci(&clean, r) || strip_path_prefix_ci(&clean, r).is_some();
    abs.contains("..")
        || ctx.home_roots.iter().any(|h| matches_root(h))
        || ctx.cortex_home_roots.iter().any(|ch| matches_root(ch))
        || matches_root(&ctx.ws_lex)
        || ctx.ws_canon.as_deref().is_some_and(matches_root)
        || is_protected_segments(&segs)
        || is_tier1c_os_root(&segs)
        || segs.first().is_some_and(|f| is_real_unix_root_first_seg(f))
        || Path::new(abs).symlink_metadata().is_ok()
}

fn is_script_escape_char(b: u8) -> bool {
    matches!(
        b,
        b'n' | b'r' | b't' | b's' | b'd' | b'w' | b'b' | b'S' | b'D' | b'W' | b'B' | b'A'
            | b'Z' | b'v' | b'f' | b'a' | b'0' | b'x' | b'u' | b'U' | b'+' | b'.' | b'*'
            | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|' | b'-'
            | b'_'
    )
}

/// Return `true` iff `norm` inside an inline script is either a non-real `/...` slash token or a
/// backslash string/regex escape literal (e.g. `\nversion`, `\tfoo`, `\d+`, `\s+`) rather than a
/// real Unix/Windows/UNC or protected path (`DF-314-13`).
pub(super) fn is_ignorable_script_root_or_escape(norm: &str, ctx: &PathContext<'_>) -> bool {
    if norm.starts_with('/') {
        return !is_real_abs_in_script(norm, ctx);
    }
    if !norm.starts_with('\\')
        || norm.contains(['/', '~', ':', '\0'])
        || norm.contains("..")
        || (norm.starts_with("\\\\") && norm[2..].contains(['\\', '/']))
    {
        return false;
    }
    let slash = norm.replace('\\', "/");
    if is_real_abs_in_script(&slash, ctx) {
        return false;
    }
    let segs: Vec<&str> = slash.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if ctx.policy.matches_custom_tier1(&segs)
        || ctx.policy.matches_custom_tier2a(&segs)
        || ctx.matches_managed_segments(&segs)
    {
        return false;
    }
    let body = if norm.len() > 2 && norm.ends_with('\\') && !norm.ends_with("\\\\") {
        &norm[..norm.len() - 1]
    } else {
        norm
    };
    let bytes = body.as_bytes();
    let mut i = if bytes.starts_with(b"\\\\") {
        if bytes.len() < 3 || !is_script_escape_char(bytes[2]) {
            return false;
        }
        3
    } else {
        0
    };
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() || !is_script_escape_char(bytes[i + 1]) {
                return false;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    true
}