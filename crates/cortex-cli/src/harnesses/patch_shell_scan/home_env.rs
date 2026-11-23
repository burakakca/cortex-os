//! Benign system/toolchain token allowlist, safe dev env-var rules (`TMPDIR`, `CARGO_TARGET_DIR`,
//! `PATH`), and parsed `$HOME` / `${HOME...}` / `$CORTEX_HOME` / `$XDG_CONFIG_HOME` normalization.

#![forbid(unsafe_code)]

use super::cmd_classifier::is_null_device;
use crate::harnesses::path_policy::{
    PathContext, is_protected_governance_path_ctx, is_protected_segments,
};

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
    if e.is_empty() {
        return true;
    }
    if e.contains("..") {
        return false;
    }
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
    let low = tok.to_ascii_lowercase().replace('\\', "/");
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
    out
}

pub(super) fn match_home_env(tok: &str, is_cmd: bool) -> Option<String> {
    let norm = normalize_home_env_token(tok);
    if is_cmd {
        for pfx in ["$home/", "${home}/"] {
            if let Some(rest) = norm.strip_prefix(pfx) && !rest.contains("..") && is_benign_user_toolchain_rel(rest) {
                return None;
            }
        }
    }
    [
        "$cortex_home", "${cortex_home}", "$xdg_config_home/opencode", "${xdg_config_home}/opencode",
        "$home/.gemini", "${home}/.gemini", "$home/.cortex", "${home}/.cortex",
        "$home/.pi", "${home}/.pi", "$home/.config/opencode", "${home}/.config/opencode",
        "$home/.config/gh", "${home}/.config/gh", "$home/.ssh", "${home}/.ssh",
        "$home/.aws", "${home}/.aws", "$home/.gnupg", "${home}/.gnupg",
        "$home/.kube", "${home}/.kube", "$home/.netrc", "${home}/.netrc",
        "$home/.npmrc", "${home}/.npmrc", "$home/.docker", "${home}/.docker",
        "$home/.env", "${home}/.env",
    ]
    .into_iter()
    .find(|&pat| norm.contains(pat))
    .map(str::to_string)
    .or_else(|| matches!(norm.as_str(), "$home" | "${home}").then_some(norm))
}

pub(super) fn deobfuscate_variants(tok: &str) -> Vec<String> {
    if !tok.contains("${") && !tok.contains("$(") && !tok.contains(['[', '{']) {
        return Vec::new();
    }
    let (chars, mut base, mut i) = (tok.chars().collect::<Vec<_>>(), String::with_capacity(tok.len()), 0usize);
    while i < chars.len() {
        if chars[i] == '$' && matches!(chars.get(i + 1), Some('{' | '(')) {
            let close = if chars[i + 1] == '{' { '}' } else { ')' };
            if let Some(end) = chars[i + 2..].iter().position(|&c| c == close) {
                i += end + 3;
                continue;
            }
        } else if chars[i] == '[' && i + 2 < chars.len() && chars[i + 2] == ']' && !matches!(chars[i + 1], '!' | '^') {
            base.push(chars[i + 1]);
            i += 3;
            continue;
        }
        base.push(chars[i]);
        i += 1;
    }
    let mut out = Vec::new();
    if let (Some(o), Some(c)) = (base.find('{'), base.find('}')) && c > o + 1 {
        for alt in base[o + 1..c].split(',').take(4) {
            let exp = format!("{}{alt}{}", &base[..o], &base[c + 1..]);
            if exp != tok && !out.contains(&exp) { out.push(exp); }
        }
    }
    if base != tok && !out.contains(&base) { out.push(base); }
    out
}
