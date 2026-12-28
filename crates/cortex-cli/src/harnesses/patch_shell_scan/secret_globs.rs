//! POSIX leading-dot-aware glob matching, bounded comma-brace expansion, direct shell protected
//! glob classification, secret-targeted search glob predicates, explicit shell variable lookup,
//! and execution-bearing environment variable predicates (`ADR-0014` §2, `ADR-20261228-A1E4E5`).

#![forbid(unsafe_code)]

use crate::harnesses::path_policy::{
    PROTECTED_ANYWHERE_DIRS, PathContext, has_percent_encoded_path_smuggling,
    is_protected_ancestor_dir_ctx, is_protected_governance_path_ctx,
    is_secret_or_external_path_ctx,
};
use cortex_core::grants::{
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars, strip_path_prefix_ci,
};
use cortex_core::grants::tiers::{TIER1_EXACT_WS_PATHS, TIER1_FILENAMES};
use cortex_core::path_policy_glob::RepoPathPolicy;
use std::collections::HashMap;

const MAX_BRACE_COMBOS: usize = 32;

pub(super) const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];

const SECRET_LEAVES: &[&str] = &[
    ".env", ".env.local", ".env.production", ".netrc", ".npmrc", "ws_cap.token", "snapshot.key",
    "grants.key", "dek_keyring.json", "webauthn_creds.json", ".git-credentials", ".pypirc",
    "server.pem", "priv.key", "cert.p12", "cert.pfx", "id_rsa", "id_ed25519", "id_ecdsa",
    "id_dsa", "credentials", "credentials.json", "credentials.toml", "credentials.yaml",
    "credentials.yml", ".credentials",
];

const GOV_LEAVES: &[&str] = TIER1_FILENAMES;

const SECRET_PAIRS: &[(&str, &str)] = &[
    (".git", "cortex"),
    (".config", "opencode"),
    (".config", "gh"),
    (".config", "gcloud"),
    ("library", "keychains"),
];

const SAFE_HIDDEN_SEARCH_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt", "kts",
    "swift", "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "cs", "rb", "php", "scala", "zig",
    "lua", "ex", "exs", "erl", "hs", "ml", "mli", "clj", "dart", "r", "md", "markdown", "mdx",
    "rst", "txt", "html", "htm", "css", "scss", "sass", "less", "svg", "sql", "proto",
    "graphql", "gql", "sh", "bash", "zsh", "fish", "vim", "vue", "svelte", "astro",
];

fn find_matching_brace(chars: &[char], open_idx: usize) -> Option<usize> {
    let (mut j, mut depth) = (open_idx + 1, 1usize);
    while j < chars.len() {
        if chars[j] == '\\' && j + 1 < chars.len() {
            j += 2;
            continue;
        }
        if chars[j] == '{' {
            depth += 1;
        } else if chars[j] == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
        j += 1;
    }
    None
}

enum BraceSeg<'a> {
    Lit(&'a str),
    Choices(Vec<String>),
}

/// Bounded comma-delimited brace expansion (e.g., `{.env,foo}`) shared between
/// `guard.search.secret-sweep` (`ADR-0014` §2) and direct shell glob checks (`ADR-20261228-A1E4E5`).
pub(super) fn expand_comma_braces(base: &str) -> (Vec<String>, bool) {
    let (bytes, mut segs, mut i, mut lit_start, mut has_choices) =
        (base.as_bytes(), Vec::new(), 0, 0, false);
    while i < bytes.len() {
        if bytes[i] == b'{' && (i == 0 || bytes[i - 1] != b'$') {
            let (mut j, mut depth, mut nested, mut any_comma, mut splits) =
                (i + 1, 1usize, false, false, vec![i]);
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'{' {
                    depth += 1;
                    if bytes[j - 1] != b'$' {
                        nested = true;
                    }
                } else if bytes[j] == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if bytes[j] == b',' {
                    any_comma = true;
                    if depth == 1 {
                        splits.push(j);
                    }
                }
                j += 1;
            }
            if depth == 0 {
                if nested && any_comma {
                    return (Vec::new(), true);
                }
                if splits.len() > 1 {
                    if lit_start < i {
                        segs.push(BraceSeg::Lit(&base[lit_start..i]));
                    }
                    let alts = (0..splits.len())
                        .map(|k| {
                            let end = if k + 1 < splits.len() {
                                splits[k + 1]
                            } else {
                                j
                            };
                            base[splits[k] + 1..end].to_string()
                        })
                        .collect();
                    segs.push(BraceSeg::Choices(alts));
                    has_choices = true;
                    lit_start = j + 1;
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    if !has_choices {
        return (Vec::new(), false);
    }
    if lit_start < base.len() {
        segs.push(BraceSeg::Lit(&base[lit_start..]));
    }
    let mut acc = vec![String::new()];
    for seg in segs {
        match seg {
            BraceSeg::Lit(s) => acc.iter_mut().for_each(|a| a.push_str(s)),
            BraceSeg::Choices(alts) => {
                if acc.len().saturating_mul(alts.len()) > MAX_BRACE_COMBOS {
                    return (Vec::new(), true);
                }
                let mut next = Vec::with_capacity(acc.len() * alts.len());
                for a in &acc {
                    for alt in &alts {
                        next.push(format!("{a}{alt}"));
                    }
                }
                acc = next;
            }
        }
    }
    (acc, false)
}

/// Expand explicitly assigned `$VAR` / `${VAR}` references recorded within the current shell command.
pub(super) fn expand_known_vars(tok: &str, vars: &HashMap<String, String>) -> Option<String> {
    if vars.is_empty() || !tok.contains('$') {
        return None;
    }
    let (chars, mut out, mut i, mut changed) = (
        tok.chars().collect::<Vec<_>>(),
        String::with_capacity(tok.len()),
        0usize,
        false,
    );
    while i < chars.len() {
        if chars[i] == '$'
            && chars.get(i + 1) == Some(&'{')
            && let Some(close) = find_matching_brace(&chars, i + 1)
        {
            let name: String = chars[i + 2..close].iter().collect();
            if let Some(val) = vars.get(&name) {
                out.push_str(val);
                changed = true;
                i = close + 1;
                continue;
            }
        } else if chars[i] == '$'
            && chars
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
        {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let name: String = chars[i + 1..j].iter().collect();
            if let Some(val) = vars.get(&name) {
                out.push_str(val);
                changed = true;
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    changed.then_some(out)
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut j = start + 1;
    if j >= p.len() {
        return None;
    }
    let neg = matches!(p[j], '!' | '^');
    if neg {
        j += 1;
    }
    let (first, mut matched) = (j, false);
    while j < p.len() {
        if p[j] == ']' && j > first {
            return Some((if neg { !matched } else { matched }, j + 1));
        }
        if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
            if p[j] <= ch && ch <= p[j + 2] {
                matched = true;
            }
            j += 3;
        } else {
            if p[j] == ch {
                matched = true;
            }
            j += 1;
        }
    }
    None
}

pub(super) fn posix_glob_match_segment(pat: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (
        pat.to_ascii_lowercase().chars().collect(),
        text.to_ascii_lowercase().chars().collect(),
    );
    if t.first() == Some(&'.') && p.first() != Some(&'.') {
        return false;
    }
    let (mut pi, mut ti, mut star_p, mut star_t) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len()
            && p[pi] == '['
            && let Some((ok, next_pi)) = match_char_class(&p, pi, t[ti])
        {
            if ok {
                pi = next_pi;
                ti += 1;
            } else if let Some(sp) = star_p {
                star_t += 1;
                ti = star_t;
                pi = sp + 1;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            star_t += 1;
            ti = star_t;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_specific_glob_segment(seg: &str) -> bool {
    if !seg.contains(['*', '?', '[']) {
        return false;
    }
    if seg.starts_with('.') || seg.starts_with("[.]") || seg.contains(['?', '[']) {
        return true;
    }
    let non_wild = seg.chars().filter(|c| !matches!(c, '*' | '?')).count();
    let prefix_before_star = seg.chars().take_while(|&c| c != '*').count();
    if prefix_before_star >= 1 && non_wild >= 2 {
        return true;
    }
    let stem = seg.rsplit_once('.').map_or(seg, |(s, _)| s);
    stem.chars().filter(|c| !matches!(c, '*' | '?')).count() >= 2
}

fn matches_secret_key_ext_tail(ext: &str) -> bool {
    !ext.is_empty()
        && ext.bytes().any(|b| b.is_ascii_alphanumeric())
        && ["pem", "key", "p12", "pfx"]
            .iter()
            .any(|k| posix_glob_match_segment(ext, k))
}

fn matches_tight_secret_key_ext_tail(ext: &str) -> bool {
    !ext.contains('*')
        && ext.bytes().filter(|b| b.is_ascii_alphanumeric()).count() >= 2
        && matches_secret_key_ext_tail(ext)
        && !["pub", "pkg", "kid", "pad", "pin", "pod", "pop", "put", "kit"]
            .iter()
            .any(|benign| posix_glob_match_segment(ext, benign))
}

fn glob_extension_targets_secret_key(seg: &str) -> bool {
    let chars: Vec<char> = seg.to_ascii_lowercase().chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '.' => {
                let tail: String = chars[i + 1..].iter().collect();
                if matches_secret_key_ext_tail(&tail) {
                    return true;
                }
                i += 1;
            }
            '[' => {
                if let Some((ok, next_i)) = match_char_class(&chars, i, '.') {
                    if ok {
                        let tail: String = chars[next_i..].iter().collect();
                        let class_slice = &chars[i + 1..next_i.saturating_sub(1)];
                        let explicit_dot_class =
                            !matches!(class_slice.first(), Some('!' | '^'))
                                && class_slice.contains(&'.');
                        if (explicit_dot_class && matches_secret_key_ext_tail(&tail))
                            || matches_tight_secret_key_ext_tail(&tail)
                        {
                            return true;
                        }
                    }
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            '?' | '*' => {
                let tail: String = chars[i + 1..].iter().collect();
                if matches_tight_secret_key_ext_tail(&tail) {
                    return true;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

fn segment_can_match_leading_dot(seg: &str) -> bool {
    let chars: Vec<char> = seg.chars().collect();
    match chars.first() {
        Some('.' | '?') => true,
        Some('[') => match_char_class(&chars, 0, '.').is_some_and(|(ok, _)| ok),
        _ => false,
    }
}

/// Return `true` iff `raw_target` is a non-hidden, workspace-relative glob whose literal prefix
/// does not traverse a symlink or protected path and whose denial stems strictly from repo-custom
/// policy globs rather than built-in invariants, managed templates, or secret patterns.
pub(crate) fn is_safe_ambiguous_ws_glob(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    let trimmed = raw_target.trim();
    if ctx.managed_lock_tampered
        || trimmed.is_empty()
        || !trimmed.contains(['*', '?', '['])
        || trimmed.contains(['\\', '{', '}', '$', ':', '%'])
        || trimmed.starts_with(['/', '~', '.'])
        || has_percent_encoded_path_smuggling(trimmed)
        || contains_forbidden_terminal_chars(trimmed)
        || contains_confusable_path_homoglyph(trimmed)
        || is_secret_targeted_glob_pattern(trimmed)
    {
        return false;
    }
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty()
        || segs
            .iter()
            .any(|s| *s == ".." || segment_can_match_leading_dot(s))
    {
        return false;
    }
    let lit_prefix: Vec<&str> = segs
        .iter()
        .copied()
        .take_while(|s| !s.contains(['*', '?', '[']))
        .collect();
    if lit_prefix.is_empty() {
        return false;
    }
    let mut cur = ctx.ws_root.to_path_buf();
    for seg in &lit_prefix {
        cur.push(seg);
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    let prefix_path = lit_prefix.join("/");
    let mut builtin_only_ctx = ctx.clone();
    builtin_only_ctx.policy = RepoPathPolicy::empty();
    !glob_matches_protected_target_with_policy(trimmed, false, &builtin_only_ctx)
        && !is_protected_governance_path_ctx(trimmed, &builtin_only_ctx)
        && !is_secret_or_external_path_ctx(trimmed, &builtin_only_ctx)
        && !is_protected_governance_path_ctx(&prefix_path, &builtin_only_ctx)
        && !is_protected_ancestor_dir_ctx(&prefix_path, &builtin_only_ctx)
        && !is_secret_or_external_path_ctx(&prefix_path, &builtin_only_ctx)
        && !is_protected_governance_path_ctx(&prefix_path, ctx)
        && !is_secret_or_external_path_ctx(&prefix_path, ctx)
}

fn has_glob_meta(seg: &str) -> bool {
    seg.contains(['*', '?', '['])
}

fn parent_segment_matches(pat: &str, literal: &str) -> bool {
    if !has_glob_meta(pat) {
        pat.eq_ignore_ascii_case(literal)
    } else {
        is_specific_glob_segment(pat) && posix_glob_match_segment(pat, literal)
    }
}

fn glob_segment_matches_child(pat: &str, target: &str) -> bool {
    pat == "**" || posix_glob_match_segment(pat, target)
}

fn glob_matches_exact_segments(ws_segs: &[&str], exact: &[&str]) -> bool {
    if exact.is_empty() {
        return false;
    }
    if exact.len() == 1 {
        return ws_segs.len() == 1
            && is_specific_glob_segment(ws_segs[0])
            && posix_glob_match_segment(ws_segs[0], exact[0]);
    }
    if ws_segs.len() == exact.len() {
        let parents_ok = exact[..exact.len() - 1]
            .iter()
            .zip(ws_segs[..ws_segs.len() - 1].iter())
            .all(|(&e, &p)| parent_segment_matches(p, e));
        if parents_ok
            && ws_segs.iter().any(|s| has_glob_meta(s))
            && glob_segment_matches_child(ws_segs[ws_segs.len() - 1], exact[exact.len() - 1])
        {
            return true;
        }
    } else if ws_segs.len() >= 2
        && ws_segs[1] == "**"
        && parent_segment_matches(ws_segs[0], exact[0])
    {
        return true;
    } else if ws_segs.len() >= 2
        && ws_segs.len() < exact.len()
        && ws_segs.last() == Some(&"**")
    {
        let prefix_len = ws_segs.len() - 1;
        if exact[..prefix_len]
            .iter()
            .zip(ws_segs[..prefix_len].iter())
            .all(|(&e, &p)| parent_segment_matches(p, e))
        {
            return true;
        }
    }
    false
}

fn ws_glob_matches_protected_ancestor_or_exact(ws_segs: &[&str], ctx: &PathContext<'_>) -> bool {
    if ctx.managed_lock_tampered {
        return true;
    }
    if ws_segs.len() >= 2
        && parent_segment_matches(ws_segs[0], ".github")
        && (has_glob_meta(ws_segs[0]) || has_glob_meta(ws_segs[1]))
        && glob_segment_matches_child(ws_segs[1], "workflows")
    {
        return true;
    }
    for &exact in TIER1_EXACT_WS_PATHS {
        if glob_matches_exact_segments(ws_segs, exact) {
            return true;
        }
    }
    for entry in &ctx.managed_entries {
        let norm = entry.replace('\\', "/");
        let esegs: Vec<&str> = norm
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if glob_matches_exact_segments(ws_segs, &esegs) {
            return true;
        }
    }
    false
}

fn fold_ws_glob_segments(rel: &str) -> Option<Vec<&str>> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        if matches!(seg, "" | ".") {
            continue;
        }
        if seg == ".." {
            let popped = stack.pop()?;
            if has_glob_meta(popped) {
                return None;
            }
        } else {
            stack.push(seg);
        }
    }
    Some(stack)
}

pub(crate) fn glob_matches_protected_target_with_policy(
    tok: &str,
    ro: bool,
    ctx: &PathContext<'_>,
) -> bool {
    if !tok.contains(['*', '?', '[']) {
        return false;
    }
    let norm = tok.replace('\\', "/");
    let had_dotdot = norm.split('/').any(|s| s == "..");
    if !ro && had_dotdot {
        return true;
    }
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return false;
    }
    let check_generic = |parts: &[&str]| -> bool {
        let any_dir = parts.iter().any(|&s| {
            is_specific_glob_segment(s)
                && (SECRET_DIRS.iter().any(|t| posix_glob_match_segment(s, t))
                    || (!ro
                        && PROTECTED_ANYWHERE_DIRS
                            .iter()
                            .any(|t| posix_glob_match_segment(s, t))))
        });
        let pair_hit = parts.windows(2).any(|w| {
            (is_specific_glob_segment(w[0]) || is_specific_glob_segment(w[1]))
                && (SECRET_PAIRS.iter().any(|(a, b)| {
                    posix_glob_match_segment(w[0], a) && posix_glob_match_segment(w[1], b)
                }) || (!ro
                    && posix_glob_match_segment(w[0], ".github")
                    && posix_glob_match_segment(w[1], "workflows")))
        });
        let leaf_hit = parts.last().is_some_and(|&last| {
            glob_extension_targets_secret_key(last)
                || (is_specific_glob_segment(last)
                    && (SECRET_LEAVES.iter().any(|t| posix_glob_match_segment(last, t))
                        || (!ro && GOV_LEAVES.iter().any(|t| posix_glob_match_segment(last, t)))))
        });
        any_dir || pair_hit || leaf_hit
    };
    if check_generic(&segs) {
        return true;
    }
    let ws_rel_owned: Option<String> = if norm.starts_with('/') {
        strip_path_prefix_ci(&norm, &ctx.ws_lex)
            .or_else(|| ctx.ws_canon.as_deref().and_then(|wc| strip_path_prefix_ci(&norm, wc)))
    } else if !norm.starts_with('~') {
        Some(norm.clone())
    } else {
        None
    };
    if let Some(ref ws_rel) = ws_rel_owned {
        let Some(ws_segs) = fold_ws_glob_segments(ws_rel) else {
            return true;
        };
        if check_generic(&ws_segs) {
            return true;
        }
        if !ro
            && (ws_glob_matches_protected_ancestor_or_exact(&ws_segs, ctx)
                || ctx.policy.glob_matches_custom_target(&ws_segs, ws_rel))
        {
            return true;
        }
    }
    false
}

pub(super) fn is_exec_env_var(key: &str) -> bool {
    matches!(
        key,
        "GIT_PAGER" | "GIT_EDITOR" | "GIT_EXTERNAL_DIFF" | "GIT_SSH" | "GIT_SSH_COMMAND"
            | "GIT_SEQUENCE_EDITOR" | "GIT_ASKPASS" | "SSH_ASKPASS" | "PAGER" | "EDITOR"
            | "VISUAL" | "BASH_ENV" | "ENV" | "PROMPT_COMMAND" | "LD_PRELOAD"
            | "DYLD_INSERT_LIBRARIES" | "GIT_CONFIG_PARAMETERS"
    ) || key
        .strip_prefix("GIT_CONFIG_VALUE_")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Return `true` iff `pattern` is strictly a safe explicit non-secret source/doc extension filter
/// (e.g., `*.rs`, `**/*.ts`, `*.md`) that cannot match any Tier-2B secret filename (`ADR-0014` §2).
pub(crate) fn is_safe_hidden_search_extension_glob(pattern: &str) -> bool {
    let norm = pattern.trim().replace('\\', "/");
    if norm.is_empty()
        || norm.contains(['{', '}', '[', ']', '?', '\0', '\n', '\r'])
        || norm.contains("..")
    {
        return false;
    }
    let last = norm.rsplit('/').next().unwrap_or(&norm);
    let Some(ext) = last.strip_prefix("*.") else {
        return false;
    };
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let ext_low = ext.to_ascii_lowercase();
    SAFE_HIDDEN_SEARCH_EXTENSIONS.contains(&ext_low.as_str())
}

fn segment_explicitly_targets_secret(seg: &str) -> bool {
    let low = seg.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if cortex_core::grants::tiers::is_tier2b_secret_filename(&low)
        || matches!(
            low.as_str(),
            "ws_cap.token"
                | "snapshot.key"
                | "grants.key"
                | "dek_keyring.json"
                | "webauthn_creds.json"
        )
    {
        return true;
    }
    let normalized_dot = if let Some(rest) = low.strip_prefix("[.]") {
        format!(".{rest}")
    } else {
        low.clone()
    };
    if normalized_dot.starts_with('.') {
        if normalized_dot
            .strip_prefix(".env")
            .is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(['.', '*', '?', '[', '-', '_'])
            })
        {
            return true;
        }
        const DOT_SECRET_PROBES: &[&str] = &[
            ".env",
            ".env.local",
            ".env.production",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".credentials",
            ".credentials.json",
        ];
        if DOT_SECRET_PROBES
            .iter()
            .any(|probe| posix_glob_match_segment(&normalized_dot, probe))
        {
            return true;
        }
    }
    if matches!(low.as_str(), "*" | "**" | "*.*" | "?") || low.ends_with(".pub") {
        return false;
    }
    if glob_extension_targets_secret_key(&low) {
        return true;
    }
    const KEY_PROBES: &[&str] = &["server.pem", "priv.key", "cert.p12", "cert.pfx"];
    if KEY_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "main.rs")
        && !posix_glob_match_segment(&low, "readme.txt")
        && !posix_glob_match_segment(&low, "package.json")
    {
        return true;
    }
    const SSH_PROBES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];
    if SSH_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "readme")
        && !posix_glob_match_segment(&low, "main")
    {
        return true;
    }
    const CRED_PROBES: &[&str] = &[
        "credentials",
        "credentials.json",
        "credentials.toml",
        "credentials.yaml",
        "credentials.yml",
        "ws_cap.token",
        "dek_keyring.json",
        "webauthn_creds.json",
    ];
    CRED_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "package.json")
        && !posix_glob_match_segment(&low, "cargo.toml")
        && !posix_glob_match_segment(&low, "config.yaml")
        && !posix_glob_match_segment(&low, "ci.yml")
        && !posix_glob_match_segment(&low, "readme")
}

/// Return `true` iff a search glob/pattern (or comma-brace branch) explicitly targets any
/// Tier-2B secret filename or hidden secret directory (`ADR-0014` §2, `ADR-20261228-A1E4E5` §2.2).
pub(crate) fn is_secret_targeted_glob_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut candidates = vec![trimmed.to_string()];
    let (expanded, overflow) = expand_comma_braces(trimmed);
    if overflow {
        return true;
    }
    for v in expanded {
        if !candidates.contains(&v) {
            candidates.push(v);
        }
    }

    for cand in &candidates {
        let norm = cand.replace('\\', "/");
        let segs: Vec<&str> = norm
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segs.is_empty() {
            continue;
        }
        if segs.iter().any(|s| {
            SECRET_DIRS.iter().any(|d| {
                s.eq_ignore_ascii_case(d)
                    || (s.starts_with('.') && posix_glob_match_segment(s, d))
            })
        }) || segs.windows(2).any(|w| {
            w[0].eq_ignore_ascii_case(".git")
                && (w[1].eq_ignore_ascii_case("cortex")
                    || (is_specific_glob_segment(w[1]) && posix_glob_match_segment(w[1], "cortex")))
        }) {
            return true;
        }
        if let Some(last) = segs.last()
            && segment_explicitly_targets_secret(last)
        {
            return true;
        }
    }
    false
}
