//! Shell token deobfuscation (unbraced `$IDENT` stripping, bounded multi-brace Cartesian
//! expansion), POSIX leading-dot-aware glob matching, inline script string-concatenation
//! collapsing, and execution-bearing environment variable predicates.

#![forbid(unsafe_code)]

use crate::harnesses::path_policy::{PROTECTED_ANYWHERE_DIRS, PROTECTED_ROOT_DIRS};

const MAX_BRACE_COMBOS: usize = 32;
const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];
const SECRET_LEAVES: &[&str] = &[
    ".env", ".env.local", ".env.production", ".netrc", ".npmrc", "ws_cap.token", "snapshot.key",
    "dek_keyring.json", "webauthn_creds.json", ".git-credentials", ".pypirc",
];
const GOV_LEAVES: &[&str] = &[
    "gemini.md", "agents.md", "claude.md", ".mcp.json", "opencode.json", "opencode.jsonc",
    "gemini-extension.json", ".srt-settings.json", "toolchains.lock.json", "policy.lock.json",
];
const SECRET_PAIRS: &[(&str, &str)] = &[
    (".git", "cortex"), (".config", "opencode"), (".config", "gh"), (".config", "gcloud"), ("library", "keychains"),
];

#[derive(Debug, Default, Clone)]
pub(super) struct DeobfuscateResult { pub variants: Vec<String>, pub overflow: bool }

fn is_preserved_env(name: &str) -> bool { matches!(name, "HOME" | "CORTEX_HOME" | "XDG_CONFIG_HOME") }

fn strip_vars_and_single_brackets(tok: &str) -> String {
    let (chars, mut out, mut i) = (tok.chars().collect::<Vec<_>>(), String::with_capacity(tok.len()), 0usize);
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{')
            && let Some(rel) = chars[i + 2..].iter().position(|&c| c == '}')
        {
            let var: String = chars[i + 2..i + 2 + rel].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').collect();
            if is_preserved_env(&var) { out.extend(&chars[i..=i + 2 + rel]); }
            i += rel + 3;
        } else if chars[i] == '$' && chars.get(i + 1) == Some(&'(') {
            let (mut j, mut d) = (i + 2, 1usize);
            while j < chars.len() && d > 0 { if chars[j] == '(' { d += 1; } else if chars[j] == ')' { d -= 1; } j += 1; }
            if d == 0 { i = j; } else { out.push(chars[i]); i += 1; }
        } else if chars[i] == '$' && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == '_') {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') { j += 1; }
            let ident: String = chars[i + 1..j].iter().collect();
            if is_preserved_env(&ident) { out.extend(&chars[i..j]); }
            i = j;
        } else if chars[i] == '$' && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit() || matches!(*c, '@' | '*')) {
            i += 2;
        } else if chars[i] == '[' && i + 2 < chars.len() && chars[i + 2] == ']' && !matches!(chars[i + 1], '!' | '^') {
            out.push(chars[i + 1]); i += 3;
        } else { out.push(chars[i]); i += 1; }
    }
    out
}

enum BraceSeg<'a> { Lit(&'a str), Choices(Vec<&'a str>) }

fn expand_comma_braces(base: &str) -> (Vec<String>, bool) {
    let (bytes, mut segs, mut i, mut lit_start, mut has_choices) = (base.as_bytes(), Vec::new(), 0, 0, false);
    while i < bytes.len() {
        if bytes[i] == b'{' && (i == 0 || bytes[i - 1] != b'$') {
            let (mut j, mut depth, mut nested, mut any_comma, mut splits) = (i + 1, 1usize, false, false, vec![i]);
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'{' && bytes[j - 1] != b'$' { depth += 1; nested = true; }
                else if bytes[j] == b'}' { depth -= 1; if depth == 0 { break; } }
                else if bytes[j] == b',' { any_comma = true; if depth == 1 { splits.push(j); } }
                j += 1;
            }
            if depth == 0 {
                if nested && any_comma { return (Vec::new(), true); }
                if splits.len() > 1 {
                    if lit_start < i { segs.push(BraceSeg::Lit(&base[lit_start..i])); }
                    let alts = (0..splits.len()).map(|k| &base[splits[k] + 1..if k + 1 < splits.len() { splits[k + 1] } else { j }]).collect();
                    segs.push(BraceSeg::Choices(alts));
                    has_choices = true; lit_start = j + 1;
                }
                i = j + 1; continue;
            }
        }
        i += 1;
    }
    if !has_choices { return (Vec::new(), false); }
    if lit_start < base.len() { segs.push(BraceSeg::Lit(&base[lit_start..])); }
    let mut acc = vec![String::new()];
    for seg in segs {
        match seg {
            BraceSeg::Lit(s) => acc.iter_mut().for_each(|a| a.push_str(s)),
            BraceSeg::Choices(alts) => {
                if acc.len().saturating_mul(alts.len()) > MAX_BRACE_COMBOS { return (Vec::new(), true); }
                let mut next = Vec::with_capacity(acc.len() * alts.len());
                for a in &acc { for alt in &alts { next.push(format!("{a}{alt}")); } }
                acc = next;
            }
        }
    }
    (acc, false)
}

pub(super) fn deobfuscate_variants(tok: &str) -> DeobfuscateResult {
    if !tok.contains(['$', '[', '{']) { return DeobfuscateResult::default(); }
    let base = strip_vars_and_single_brackets(tok);
    let (expanded, overflow) = expand_comma_braces(&base);
    let mut variants = Vec::new();
    for v in expanded { if v != tok && !variants.contains(&v) { variants.push(v); } }
    if base != tok && !variants.contains(&base) { variants.push(base); }
    DeobfuscateResult { variants, overflow }
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut j = start + 1;
    if j >= p.len() { return None; }
    let neg = matches!(p[j], '!' | '^');
    if neg { j += 1; }
    let (first, mut matched) = (j, false);
    while j < p.len() {
        if p[j] == ']' && j > first { return Some((if neg { !matched } else { matched }, j + 1)); }
        if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
            if p[j] <= ch && ch <= p[j + 2] { matched = true; }
            j += 3;
        } else { if p[j] == ch { matched = true; } j += 1; }
    }
    None
}

fn posix_glob_match_segment(pat: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.to_ascii_lowercase().chars().collect(), text.to_ascii_lowercase().chars().collect());
    if t.first() == Some(&'.') && p.first() != Some(&'.') { return false; }
    let (mut pi, mut ti, mut star_p, mut star_t) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' { star_p = Some(pi); star_t = ti; pi += 1; }
        else if pi < p.len() && p[pi] == '?' { pi += 1; ti += 1; }
        else if pi < p.len() && p[pi] == '[' && let Some((ok, next_pi)) = match_char_class(&p, pi, t[ti]) {
            if ok { pi = next_pi; ti += 1; }
            else if let Some(sp) = star_p { star_t += 1; ti = star_t; pi = sp + 1; }
            else { return false; }
        } else if pi < p.len() && p[pi] == t[ti] { pi += 1; ti += 1; }
        else if let Some(sp) = star_p { star_t += 1; ti = star_t; pi = sp + 1; }
        else { return false; }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

fn is_specific_glob_segment(seg: &str) -> bool {
    seg.contains(['*', '?', '['])
        && (seg.starts_with('.') || seg.starts_with("[.]") || seg.contains(['?', '['])
            || seg.chars().take_while(|&c| c != '*').count() >= 2)
}

pub(super) fn glob_matches_protected_target(tok: &str, ro: bool) -> bool {
    if !tok.contains(['*', '?', '[']) { return false; }
    let norm = tok.replace('\\', "/");
    let is_abs = norm.starts_with(['/', '~']);
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if segs.is_empty() { return false; }
    let any_dir = segs.iter().any(|&s| is_specific_glob_segment(s)
        && (SECRET_DIRS.iter().any(|t| posix_glob_match_segment(s, t))
            || (!ro && PROTECTED_ANYWHERE_DIRS.iter().any(|t| posix_glob_match_segment(s, t)))));
    let root_dir = !ro && !is_abs && is_specific_glob_segment(segs[0])
        && PROTECTED_ROOT_DIRS.iter().any(|t| posix_glob_match_segment(segs[0], t));
    let pair_hit = segs.windows(2).any(|w| (is_specific_glob_segment(w[0]) || is_specific_glob_segment(w[1]))
        && (SECRET_PAIRS.iter().any(|(a, b)| posix_glob_match_segment(w[0], a) && posix_glob_match_segment(w[1], b))
            || (!ro && posix_glob_match_segment(w[0], ".github") && posix_glob_match_segment(w[1], "workflows"))));
    let leaf_hit = segs.last().is_some_and(|&last| is_specific_glob_segment(last)
        && (SECRET_LEAVES.iter().any(|t| posix_glob_match_segment(last, t))
            || (!ro && GOV_LEAVES.iter().any(|t| posix_glob_match_segment(last, t)))));
    any_dir || root_dir || pair_hit || leaf_hit
}

pub(super) fn glob_matches_cortex(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    is_specific_glob_segment(base) && posix_glob_match_segment(base, "cortex")
}

pub(super) fn collapse_script_string_concats(code: &str) -> Option<String> {
    if !code.contains(['\'', '"', '`']) { return None; }
    let (chars, mut out, mut i, mut changed) = (code.chars().collect::<Vec<_>>(), String::with_capacity(code.len()), 0usize, false);
    while i < chars.len() {
        if !matches!(chars[i], '\'' | '"' | '`') { out.push(chars[i]); i += 1; continue; }
        let mut cur_q = chars[i]; out.push(cur_q); i += 1;
        loop {
            while i < chars.len() && chars[i] != cur_q {
                if chars[i] == '\\' && i + 1 < chars.len() { out.push(chars[i]); out.push(chars[i + 1]); i += 2; }
                else { out.push(chars[i]); i += 1; }
            }
            if i >= chars.len() { break; }
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_whitespace() { j += 1; }
            if j < chars.len() && matches!(chars[j], '+' | '.') {
                j += 1; while j < chars.len() && chars[j].is_ascii_whitespace() { j += 1; }
            }
            if j < chars.len() && matches!(chars[j], '\'' | '"' | '`') { changed = true; cur_q = chars[j]; i = j + 1; }
            else { out.push(chars[i]); i += 1; break; }
        }
    }
    changed.then_some(out)
}

pub(super) fn is_exec_env_var(key: &str) -> bool {
    matches!(
        key,
        "GIT_PAGER" | "GIT_EDITOR" | "GIT_EXTERNAL_DIFF" | "GIT_SSH" | "GIT_SSH_COMMAND"
            | "GIT_SEQUENCE_EDITOR" | "GIT_ASKPASS" | "SSH_ASKPASS" | "PAGER" | "EDITOR"
            | "VISUAL" | "BASH_ENV" | "ENV" | "PROMPT_COMMAND" | "LD_PRELOAD" | "DYLD_INSERT_LIBRARIES"
    )
}