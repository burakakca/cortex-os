//! Shell token deobfuscation (unbraced `$IDENT` stripping, bounded multi-brace Cartesian
//! expansion), POSIX leading-dot-aware glob matching, inline script string-concatenation
//! collapsing, and execution-bearing environment variable predicates.

#![forbid(unsafe_code)]

use crate::harnesses::path_policy::{PROTECTED_ANYWHERE_DIRS, PathContext};
use cortex_core::grants::strip_path_prefix_ci;
use cortex_core::grants::tiers::{TIER1_EXACT_WS_PATHS, TIER1_FILENAMES};
use std::collections::HashMap;

const MAX_BRACE_COMBOS: usize = 32;
const MAX_VAR_EXPAND_DEPTH: usize = 8;
const SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];
const SECRET_LEAVES: &[&str] = &[
    ".env", ".env.local", ".env.production", ".netrc", ".npmrc", "ws_cap.token", "snapshot.key",
    "grants.key", "dek_keyring.json", "webauthn_creds.json", ".git-credentials", ".pypirc",
    "server.pem", "priv.key", "cert.p12", "cert.pfx", "id_rsa", "id_ed25519", "id_ecdsa",
    "id_dsa", "credentials", "credentials.json", "credentials.toml", "credentials.yaml",
    "credentials.yml", ".credentials",
];
const GOV_LEAVES: &[&str] = TIER1_FILENAMES;
const SECRET_PAIRS: &[(&str, &str)] = &[
    (".git", "cortex"), (".config", "opencode"), (".config", "gh"), (".config", "gcloud"), ("library", "keychains"),
];

#[derive(Debug, Default, Clone)]
pub(super) struct DeobfuscateResult { pub variants: Vec<String>, pub overflow: bool }

fn is_preserved_env(name: &str) -> bool { matches!(name, "HOME" | "CORTEX_HOME" | "XDG_CONFIG_HOME") }

fn find_matching_brace(chars: &[char], open_idx: usize) -> Option<usize> {
    let (mut j, mut depth) = (open_idx + 1, 1usize);
    while j < chars.len() {
        if chars[j] == '\\' && j + 1 < chars.len() { j += 2; continue; }
        if chars[j] == '{' { depth += 1; }
        else if chars[j] == '}' {
            depth -= 1;
            if depth == 0 { return Some(j); }
        }
        j += 1;
    }
    None
}

fn extract_param_expansion_rhs(body: &[char]) -> Option<String> {
    let mut k = 0usize;
    while k < body.len() && (body[k].is_ascii_alphanumeric() || body[k] == '_') { k += 1; }
    if k == 0 || k >= body.len() { return None; }
    let rhs_start = if body[k] == ':' && body.get(k + 1).is_some_and(|c| matches!(*c, '-' | '=' | '+' | '?')) {
        k + 2
    } else if matches!(body[k], '-' | '=' | '+' | '?') {
        k + 1
    } else {
        return None;
    };
    Some(body[rhs_start..].iter().collect())
}

fn strip_vars_and_single_brackets(tok: &str, use_rhs: bool, depth: usize) -> String {
    if depth > MAX_VAR_EXPAND_DEPTH { return tok.to_string(); }
    let (chars, mut out, mut i) = (tok.chars().collect::<Vec<_>>(), String::with_capacity(tok.len()), 0usize);
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{')
            && let Some(close) = find_matching_brace(&chars, i + 1)
        {
            let body = &chars[i + 2..close];
            let var: String = body.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').collect();
            if is_preserved_env(&var) {
                out.extend(&chars[i..=close]);
            } else if use_rhs && let Some(rhs) = extract_param_expansion_rhs(body) {
                out.push_str(&strip_vars_and_single_brackets(&rhs, true, depth + 1));
            }
            i = close + 1;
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
        } else if chars[i] == '$'
            && chars.get(i + 1).is_some_and(|c| {
                c.is_ascii_digit() || matches!(*c, '@' | '*' | '!' | '?' | '-' | '$' | '#' | '_')
            })
        {
            i += 2;
        } else if chars[i] == '[' && i + 2 < chars.len() && chars[i + 2] == ']' && !matches!(chars[i + 1], '!' | '^') {
            out.push(chars[i + 1]); i += 3;
        } else { out.push(chars[i]); i += 1; }
    }
    out
}

fn expand_brace_range(inner: &str) -> Option<Result<Vec<String>, ()>> {
    let parts: Vec<&str> = inner.split("..").collect();
    if !matches!(parts.len(), 2 | 3) { return None; }
    let (a, b) = (parts[0], parts[1]);
    let step_raw = parts.get(2).copied();
    if a.len() == 1 && b.len() == 1 && a.as_bytes()[0].is_ascii_alphabetic() && b.as_bytes()[0].is_ascii_alphabetic() {
        let (ca, cb) = (a.as_bytes()[0], b.as_bytes()[0]);
        let step: u8 = match step_raw {
            Some(s) => match s.parse::<i64>().ok().map(i64::unsigned_abs) {
                Some(n) if (1..=128).contains(&n) => n as u8,
                _ => return Some(Err(())),
            },
            None => 1,
        };
        let mut vals = Vec::new();
        let mut cur = ca;
        loop {
            vals.push((cur as char).to_string());
            if vals.len() > MAX_BRACE_COMBOS { return Some(Err(())); }
            if cur == cb { break; }
            if ca < cb {
                if cur.saturating_add(step) > cb { break; }
                cur += step;
            } else {
                if cur.saturating_sub(step) < cb { break; }
                cur -= step;
            }
        }
        return Some(Ok(vals));
    }
    if let (Ok(na), Ok(nb)) = (a.parse::<i64>(), b.parse::<i64>()) {
        let step: i64 = match step_raw {
            Some(s) => match s.parse::<i64>().ok().map(i64::abs) {
                Some(n) if n >= 1 => n,
                _ => return Some(Err(())),
            },
            None => 1,
        };
        let pad_w = if (a.starts_with('0') && a.len() > 1) || (b.starts_with('0') && b.len() > 1) {
            a.len().max(b.len())
        } else {
            0
        };
        let diff = (na - nb).unsigned_abs();
        let count = diff / (step as u64) + 1;
        if count > MAX_BRACE_COMBOS as u64 { return Some(Err(())); }
        let mut vals = Vec::with_capacity(count as usize);
        let mut cur = na;
        for _ in 0..count {
            if pad_w > 0 && cur >= 0 {
                vals.push(format!("{cur:0pad_w$}"));
            } else {
                vals.push(cur.to_string());
            }
            cur = if na <= nb { cur + step } else { cur - step };
        }
        return Some(Ok(vals));
    }
    None
}

enum BraceSeg<'a> { Lit(&'a str), Choices(Vec<String>) }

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
                let inner = &base[i + 1..j];
                if nested && (any_comma || inner.contains("..")) { return (Vec::new(), true); }
                if splits.len() > 1 {
                    if lit_start < i { segs.push(BraceSeg::Lit(&base[lit_start..i])); }
                    let alts = (0..splits.len())
                        .map(|k| base[splits[k] + 1..if k + 1 < splits.len() { splits[k + 1] } else { j }].to_string())
                        .collect();
                    segs.push(BraceSeg::Choices(alts));
                    has_choices = true; lit_start = j + 1;
                } else if let Some(range_res) = expand_brace_range(inner) {
                    let Ok(alts) = range_res else { return (Vec::new(), true); };
                    if lit_start < i { segs.push(BraceSeg::Lit(&base[lit_start..i])); }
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
    let base_strip = strip_vars_and_single_brackets(tok, false, 0);
    let base_rhs = strip_vars_and_single_brackets(tok, true, 0);
    let mut variants = Vec::new();
    let mut overflow = false;
    for base in [base_strip, base_rhs] {
        let (expanded, ov) = expand_comma_braces(&base);
        overflow |= ov;
        for v in expanded { if v != tok && !variants.contains(&v) { variants.push(v); } }
        if base != tok && !variants.contains(&base) { variants.push(base); }
    }
    DeobfuscateResult { variants, overflow }
}

pub(super) fn expand_known_vars(tok: &str, vars: &HashMap<String, String>) -> Option<String> {
    if vars.is_empty() || !tok.contains('$') { return None; }
    let (chars, mut out, mut i, mut changed) = (tok.chars().collect::<Vec<_>>(), String::with_capacity(tok.len()), 0usize, false);
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{')
            && let Some(close) = find_matching_brace(&chars, i + 1)
        {
            let name: String = chars[i + 2..close].iter().collect();
            if let Some(val) = vars.get(&name) {
                out.push_str(val);
                changed = true;
                i = close + 1;
                continue;
            }
        } else if chars[i] == '$' && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == '_') {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') { j += 1; }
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

pub(super) fn expand_ifs_splits(tok: &str) -> Option<String> {
    if !tok.contains("$IFS") && !tok.contains("${IFS") { return None; }
    let (chars, mut out, mut i, mut changed) = (tok.chars().collect::<Vec<_>>(), String::with_capacity(tok.len()), 0usize, false);
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{')
            && let Some(close) = find_matching_brace(&chars, i + 1)
        {
            let body: String = chars[i + 2..close].iter().collect();
            if body == "IFS" || body.starts_with("IFS:") || body.starts_with("IFS-") {
                out.push(' ');
                changed = true;
                i = close + 1;
                continue;
            }
        } else if chars[i] == '$' && chars.get(i + 1..i + 4) == Some(&['I', 'F', 'S'])
            && chars.get(i + 4).is_none_or(|c| !(c.is_ascii_alphanumeric() || *c == '_'))
        {
            out.push(' ');
            changed = true;
            i += 4;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    changed.then_some(out)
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

pub(super) fn glob_matches_protected_target_with_policy(
    tok: &str,
    ro: bool,
    ctx: &PathContext<'_>,
) -> bool {
    if !tok.contains(['*', '?', '[']) { return false; }
    let norm = tok.replace('\\', "/");
    let had_dotdot = norm.split('/').any(|s| s == "..");
    if !ro && had_dotdot {
        return true;
    }
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if segs.is_empty() { return false; }
    let check_generic = |parts: &[&str]| -> bool {
        let any_dir = parts.iter().any(|&s| is_specific_glob_segment(s)
            && (SECRET_DIRS.iter().any(|t| posix_glob_match_segment(s, t))
                || (!ro && PROTECTED_ANYWHERE_DIRS.iter().any(|t| posix_glob_match_segment(s, t)))));
        let pair_hit = parts.windows(2).any(|w| (is_specific_glob_segment(w[0]) || is_specific_glob_segment(w[1]))
            && (SECRET_PAIRS.iter().any(|(a, b)| posix_glob_match_segment(w[0], a) && posix_glob_match_segment(w[1], b))
                || (!ro && posix_glob_match_segment(w[0], ".github") && posix_glob_match_segment(w[1], "workflows"))));
        let leaf_hit = parts.last().is_some_and(|&last| is_specific_glob_segment(last)
            && (SECRET_LEAVES.iter().any(|t| posix_glob_match_segment(last, t))
                || (!ro && GOV_LEAVES.iter().any(|t| posix_glob_match_segment(last, t)))));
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

pub(super) fn glob_matches_cortex(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    is_specific_glob_segment(base) && posix_glob_match_segment(base, "cortex")
}

pub(super) fn glob_matches_git(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    is_specific_glob_segment(base) && posix_glob_match_segment(base, "git")
}

fn decode_script_escape(chars: &[char], i: &mut usize) -> Option<char> {
    if *i + 1 >= chars.len() || chars[*i] != '\\' { return None; }
    let esc = chars[*i + 1];
    match esc {
        'x' if *i + 3 < chars.len() => {
            let hex: String = chars[*i + 2..*i + 4].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            let ch = char::from_u32(val)?;
            *i += 4;
            Some(ch)
        }
        'u' if chars.get(*i + 2) == Some(&'{') => {
            let end = chars[*i + 3..].iter().position(|&c| c == '}')?;
            if end == 0 || end > 8 { return None; }
            let hex: String = chars[*i + 3..*i + 3 + end].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            let ch = char::from_u32(val)?;
            *i += 4 + end;
            Some(ch)
        }
        'u' if *i + 5 < chars.len() => {
            let hex: String = chars[*i + 2..*i + 6].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            let ch = char::from_u32(val)?;
            *i += 6;
            Some(ch)
        }
        'U' if *i + 9 < chars.len() => {
            let hex: String = chars[*i + 2..*i + 10].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            let ch = char::from_u32(val)?;
            *i += 10;
            Some(ch)
        }
        '0'..='7' => {
            let (mut val, mut cnt) = (0u32, 0usize);
            let mut j = *i + 1;
            while cnt < 3 && j < chars.len() && matches!(chars[j], '0'..='7') {
                val = val * 8 + chars[j].to_digit(8)?;
                j += 1;
                cnt += 1;
            }
            if val == 0 || val > 0xFF { return None; }
            let ch = char::from_u32(val)?;
            *i = j;
            Some(ch)
        }
        _ => None,
    }
}

fn decode_chr_call(chars: &[char], start: usize) -> Option<(char, usize)> {
    if start > 0 && (chars[start - 1].is_ascii_alphanumeric() || chars[start - 1] == '_') {
        return None;
    }
    if chars.get(start..start + 4) != Some(&['c', 'h', 'r', '(']) {
        return None;
    }
    let mut j = start + 4;
    while j < chars.len() && chars[j].is_ascii_whitespace() {
        j += 1;
    }
    let num_start = j;
    while j < chars.len() && (chars[j].is_ascii_hexdigit() || matches!(chars[j], 'x' | 'X')) {
        j += 1;
    }
    if j == num_start {
        return None;
    }
    let num_str: String = chars[num_start..j].iter().collect();
    while j < chars.len() && chars[j].is_ascii_whitespace() {
        j += 1;
    }
    if chars.get(j) != Some(&')') {
        return None;
    }
    let val = if let Some(hex) = num_str.strip_prefix("0x").or_else(|| num_str.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        num_str.parse::<u32>().ok()?
    };
    if val == 0 {
        return None;
    }
    Some((char::from_u32(val)?, j + 1))
}

pub(super) fn collapse_script_string_concats(code: &str) -> Option<String> {
    if !code.contains(['\'', '"', '`']) && !code.contains("chr(") {
        return None;
    }
    let (chars, mut out, mut i, mut changed) = (
        code.chars().collect::<Vec<_>>(),
        String::with_capacity(code.len()),
        0usize,
        false,
    );
    while i < chars.len() {
        let mut cur_q = if matches!(chars[i], '\'' | '"' | '`') {
            let q = chars[i];
            out.push(q);
            i += 1;
            Some(q)
        } else if let Some((ch, next_i)) = decode_chr_call(&chars, i) {
            out.push('\'');
            out.push(ch);
            i = next_i;
            changed = true;
            None
        } else {
            out.push(chars[i]);
            i += 1;
            continue;
        };
        let open_q = cur_q.unwrap_or('\'');
        loop {
            if let Some(q) = cur_q {
                while i < chars.len() && chars[i] != q {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        if let Some(decoded) = decode_script_escape(&chars, &mut i) {
                            out.push(decoded);
                            changed = true;
                        } else {
                            out.push(chars[i]);
                            out.push(chars[i + 1]);
                            i += 2;
                        }
                    } else {
                        out.push(chars[i]);
                        i += 1;
                    }
                }
                if i >= chars.len() {
                    break;
                }
            }
            let resume_i = if cur_q.is_some() { i + 1 } else { i };
            let mut j = resume_i;
            while j < chars.len() && matches!(chars[j], ' ' | '\t' | '\r' | '\n' | ')') {
                j += 1;
            }
            let saw_op = j < chars.len() && matches!(chars[j], '+' | '.');
            if saw_op {
                j += 1;
                while j < chars.len() && matches!(chars[j], ' ' | '\t' | '\r' | '\n' | '(') {
                    j += 1;
                }
            } else {
                j = resume_i;
                while j < chars.len() && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            if j < chars.len() && matches!(chars[j], '\'' | '"' | '`') {
                changed = true;
                cur_q = Some(chars[j]);
                i = j + 1;
            } else if saw_op && let Some((ch, next_i)) = decode_chr_call(&chars, j) {
                changed = true;
                out.push(ch);
                cur_q = None;
                i = next_i;
            } else {
                out.push(if cur_q.is_some() { chars[i] } else { open_q });
                i = resume_i;
                break;
            }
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
            | "GIT_CONFIG_PARAMETERS"
    ) || key
        .strip_prefix("GIT_CONFIG_VALUE_")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

const SAFE_HIDDEN_SEARCH_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt", "kts",
    "swift", "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "cs", "rb", "php", "scala", "zig",
    "lua", "ex", "exs", "erl", "hs", "ml", "mli", "clj", "dart", "r", "md", "markdown", "mdx",
    "rst", "txt", "html", "htm", "css", "scss", "sass", "less", "svg", "sql", "proto",
    "graphql", "gql", "sh", "bash", "zsh", "fish", "vim", "vue", "svelte", "astro",
];

/// Return `true` iff `pattern` is strictly a safe explicit non-secret source/doc extension filter
/// (e.g., `*.rs`, `**/*.ts`, `*.md`) that cannot match any Tier-2B secret filename (`ADR-0014` §2).
/// Explicitly rejects `*.yml`, `*.yaml`, `*.json`, `*.toml`, `*.pem`, `*.key`, `*.p12`, `*.pfx`,
/// `*.env*`, brace expressions, char classes, and wildcards without an explicit safe extension.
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
            "ws_cap.token" | "snapshot.key" | "grants.key" | "dek_keyring.json" | "webauthn_creds.json"
        )
    {
        return true;
    }
    // Check dotfile globs (including `.*`, `.e[n]v`, `.en?`, `.env*`, `.cred*`, `[.]env`).
    let normalized_dot = if let Some(rest) = low.strip_prefix("[.]") {
        format!(".{rest}")
    } else {
        low.clone()
    };
    if normalized_dot.starts_with('.') {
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
    // Generic non-dot wildcards (`*`, `**`, `*.*`) do not explicitly target secrets.
    if matches!(low.as_str(), "*" | "**" | "*.*" | "?") {
        return false;
    }
    // Exclude public-key patterns like `id_ed25519.pub` or `*.pub`.
    if low.ends_with(".pub") {
        return false;
    }
    // Key/keystore extension globs (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.p[e]m`):
    // match a key probe WITHOUT matching generic `.txt`/`.rs`/`.json` files.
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
    // SSH private key stems (`id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, obfuscated `[i]d_rsa*`):
    const SSH_PROBES: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];
    if SSH_PROBES
        .iter()
        .any(|probe| posix_glob_match_segment(&low, probe))
        && !posix_glob_match_segment(&low, "readme")
        && !posix_glob_match_segment(&low, "main")
    {
        return true;
    }
    // Exact credential config globs (`credentials*`, `*credentials.json`, etc.) without flagging `*.json`/`*.yml`!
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

/// Return `true` iff a search glob/pattern (or brace/deobfuscated branch) explicitly targets any
/// Tier-2B secret filename or hidden secret directory (`ADR-0014` §2 & §4 `find -name` defense).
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
    let deob = deobfuscate_variants(trimmed);
    if deob.overflow {
        return true;
    }
    for v in deob.variants {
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
        // Any segment matching a secret directory (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.git/cortex`)
        if segs.iter().any(|s| {
            SECRET_DIRS.iter().any(|d| {
                s.eq_ignore_ascii_case(d)
                    || (s.starts_with('.') && posix_glob_match_segment(s, d))
            })
        }) || segs.windows(2).any(|w| {
            w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex")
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