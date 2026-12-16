//! PowerShell quote/backtick translation, string-concatenation collapsing, and `Start-Process`
//! argument-list normalization into POSIX-compatible forms for shell security scanning.

#![forbid(unsafe_code)]

use super::cmd_classifier::cmd_base_lower;
use super::deobfuscate::collapse_explicit_string_concats;
use super::powershell::{is_pwsh_workdir_flag_head, strip_powershell_dash_prefix};

fn decode_ps_unicode_escape(chars: &[char], i: usize) -> Option<(char, usize)> {
    if chars.get(i + 1) != Some(&'u') || chars.get(i + 2) != Some(&'{') {
        return None;
    }
    let mut end = i + 3;
    while end < chars.len() && end - (i + 3) <= 6 && chars[end].is_ascii_hexdigit() {
        end += 1;
    }
    if end == i + 3 || chars.get(end) != Some(&'}') {
        return None;
    }
    let hex: String = chars[i + 3..end].iter().collect();
    let ch = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)?;
    Some((ch, end + 1))
}

fn match_here_string_header(chars: &[char], i: usize) -> Option<(char, usize)> {
    if chars.get(i) != Some(&'@') {
        return None;
    }
    let q = *chars.get(i + 1)?;
    if !matches!(q, '\'' | '"') {
        return None;
    }
    let mut j = i + 2;
    while j < chars.len() && matches!(chars[j], ' ' | '\t') {
        j += 1;
    }
    if chars.get(j) == Some(&'\r') {
        j += 1;
    }
    (chars.get(j) == Some(&'\n')).then_some((q, j + 1))
}

fn emit_dq_backtick(chars: &[char], i: usize, expand_ws: bool, out: &mut String) -> usize {
    if let Some((decoded, next_i)) = decode_ps_unicode_escape(chars, i) {
        if matches!(decoded, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(decoded);
        return next_i;
    }
    let nxt = chars[i + 1];
    if nxt == '`' {
        out.push_str("\\\\");
    } else if nxt == '"' {
        out.push_str("\\\"");
    } else if nxt == '\n' {
        out.push(' ');
    } else if nxt == '\r' {
        out.push(' ');
        return i + if chars.get(i + 2) == Some(&'\n') { 3 } else { 2 };
    } else if expand_ws && matches!(nxt, 'n' | 'r') {
        out.push('\n');
    } else if expand_ws && matches!(nxt, 't' | '0') {
        out.push(' ');
    } else {
        out.push(nxt);
    }
    i + 2
}

fn translate_here_string(chars: &[char], start: usize, q: char, expand_ws: bool, out: &mut String) -> usize {
    out.push(q);
    let mut i = start;
    let mut at_line_start = true;
    while i < chars.len() {
        if at_line_start && chars[i] == q && chars.get(i + 1) == Some(&'@') {
            out.push(q);
            return i + 2;
        }
        let ch = chars[i];
        at_line_start = ch == '\n';
        if q == '\'' {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
            i += 1;
        } else if ch == '\\' {
            if chars.get(i + 1).is_some_and(|c| matches!(c, '"' | '\\' | '$' | '`' | '\n' | '\r')) {
                out.push_str("\\\\");
            } else {
                out.push('\\');
            }
            i += 1;
        } else if ch == '"' {
            out.push_str("\\\"");
            i += 1;
        } else if ch == '`' && i + 1 < chars.len() {
            i = emit_dq_backtick(chars, i, expand_ws, out);
        } else {
            out.push(ch);
            i += 1;
        }
    }
    i
}

/// Quote-stateful PowerShell-to-POSIX translation:
/// - Preserves `'...'` single-quoted strings literally (translating PowerShell `''` -> `'\''`).
/// - Inside `"..."`, doubles literal `\` preceding `"`, `\`, `$`, `` ` ``, or `\n` (eliminating
///   the PowerShell `\"` lexical differential), translates `""` -> `\"`, and decodes backtick escapes.
/// - Outside quotes, doubles literal `\` before POSIX shell metacharacters and decodes backticks.
fn translate_powershell_quotes_and_escapes(cmd: &str, expand_ws_escapes: bool) -> String {
    let chars: Vec<char> = cmd.chars().collect();
    let mut out = String::with_capacity(cmd.len() + 16);
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_sq {
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    out.push_str("'\\''");
                    i += 2;
                } else {
                    in_sq = false;
                    out.push('\'');
                    i += 1;
                }
            } else {
                out.push(ch);
                i += 1;
            }
            continue;
        }
        if in_dq {
            if ch == '\\' {
                if i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\' | '$' | '`' | '\n' | '\r')
                {
                    out.push('\\');
                    out.push('\\');
                } else {
                    out.push('\\');
                }
                i += 1;
                continue;
            }
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    out.push('\\');
                    out.push('"');
                    i += 2;
                } else {
                    in_dq = false;
                    out.push('"');
                    i += 1;
                }
                continue;
            }
            if ch == '`' && i + 1 < chars.len() {
                i = emit_dq_backtick(&chars, i, expand_ws_escapes, &mut out);
                continue;
            }
            out.push(ch);
            i += 1;
            continue;
        }
        if let Some((hq, body_start)) = match_here_string_header(&chars, i) {
            i = translate_here_string(&chars, body_start, hq, expand_ws_escapes, &mut out);
        } else if ch == '\'' {
            in_sq = true;
            out.push('\'');
            i += 1;
        } else if ch == '"' {
            in_dq = true;
            out.push('"');
            i += 1;
        } else if ch == '\\'
            && i + 1 < chars.len()
            && matches!(
                chars[i + 1],
                '"' | '\'' | ';' | '|' | '&' | '\\' | ' ' | '\t' | '\n' | '\r' | '(' | ')'
            )
        {
            out.push('\\');
            out.push('\\');
            i += 1;
        } else if ch == '`' && i + 1 < chars.len() {
            let nxt = chars[i + 1];
            if nxt.is_whitespace() && !matches!(nxt, '\n' | '\r') {
                out.push(' ');
                out.push(nxt);
                i += 2;
            } else {
                i = emit_dq_backtick(&chars, i, expand_ws_escapes, &mut out);
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn unwrap_paren_quoted_literals(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '(' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < chars.len() && matches!(chars[j], '\'' | '"') {
                let q = chars[j];
                let lit_start = j;
                j += 1;
                while j < chars.len() && chars[j] != q {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                if j < chars.len() && chars[j] == q {
                    let lit_end = j + 1;
                    let mut k = lit_end;
                    while k < chars.len() && chars[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < chars.len() && chars[k] == ')' {
                        out.push(' ');
                        for &ch in &chars[lit_start..lit_end] {
                            out.push(ch);
                        }
                        out.push(' ');
                        i = k + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_cmd_separator_tok(t: &str) -> bool {
    matches!(t, ";" | "&&" | "||" | "|" | "&" | "\n")
}

fn split_start_process_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut in_q: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = in_q {
            cur.push(ch);
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '\'' | '"') {
            in_q = Some(ch);
            cur.push(ch);
            i += 1;
        } else if ch == '\n' || ch == ';' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            tokens.push(if ch == '\n' { "\n" } else { ";" }.to_string());
            i += 1;
        } else if ch == '|' || ch == '&' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            if i + 1 < chars.len() && chars[i + 1] == ch {
                tokens.push(if ch == '|' { "||" } else { "&&" }.to_string());
                i += 2;
            } else {
                tokens.push(ch.to_string());
                i += 1;
            }
        } else if ch.is_whitespace() || ch == ',' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            cur.push(ch);
            i += 1;
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_sp_value_flag_head(fl: &str) -> bool {
    matches!(fl, "verb" | "windowstyle" | "credential" | "environment")
        || (fl.len() >= 3
            && ("redirectstandardoutput".starts_with(fl)
                || "redirectstandarderror".starts_with(fl)
                || "redirectstandardinput".starts_with(fl)
                || "windowstyle".starts_with(fl)
                || "credential".starts_with(fl)
                || "verb".starts_with(fl)))
}

fn flatten_start_process_arglists(input: &str) -> String {
    let low = input.to_ascii_lowercase();
    let may_have_sp = low.contains("start-process")
        || low.contains("saps")
        || low.contains("argumentlist")
        || low.starts_with("start ")
        || low.contains(" start ")
        || low.contains(";start ");
    if !may_have_sp {
        return input.to_string();
    }
    let tokens = split_start_process_tokens(input);
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        let base = cmd_base_lower(tokens[i].trim_matches(['"', '\'']));
        if !matches!(base.as_str(), "start-process" | "saps" | "start") {
            out.push(tokens[i].clone());
            i += 1;
            continue;
        }
        let cmd_tok = tokens[i].clone();
        i += 1;
        let mut file_target: Option<String> = None;
        let mut arg_list: Vec<String> = Vec::new();
        let mut prefix_flags: Vec<String> = Vec::new();
        let mut trailing: Vec<String> = Vec::new();
        let mut in_arglist = false;
        while i < tokens.len() {
            let t = &tokens[i];
            if is_cmd_separator_tok(t) {
                break;
            }
            if let Some(rest) = strip_powershell_dash_prefix(t) {
                if let Some((flag, val)) = rest.split_once([':', '=']) {
                    let fl = flag.to_ascii_lowercase();
                    if matches!(fl.as_str(), "filepath" | "file") {
                        in_arglist = false;
                        if !val.is_empty()
                            && let Some(prev) = file_target.replace(val.to_string())
                        {
                            trailing.push(prev);
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(fl.as_str(), "argumentlist" | "args" | "arg") {
                        in_arglist = true;
                        if !val.is_empty() {
                            arg_list.push(val.to_string());
                        }
                        i += 1;
                        continue;
                    }
                    if is_pwsh_workdir_flag_head(&fl) {
                        in_arglist = false;
                        prefix_flags.push(t.clone());
                        i += 1;
                        continue;
                    }
                } else {
                    let fl = rest.to_ascii_lowercase();
                    if matches!(fl.as_str(), "filepath" | "file") {
                        in_arglist = false;
                        i += 1;
                        if i < tokens.len() && !is_cmd_separator_tok(&tokens[i]) {
                            if let Some(prev) = file_target.replace(tokens[i].clone()) {
                                trailing.push(prev);
                            }
                            i += 1;
                        }
                        continue;
                    }
                    if matches!(fl.as_str(), "argumentlist" | "args" | "arg") {
                        in_arglist = true;
                        i += 1;
                        continue;
                    }
                    if is_pwsh_workdir_flag_head(&fl) {
                        in_arglist = false;
                        prefix_flags.push(t.clone());
                        i += 1;
                        if i < tokens.len() && !is_cmd_separator_tok(&tokens[i]) {
                            prefix_flags.push(tokens[i].clone());
                            i += 1;
                        }
                        continue;
                    }
                }
                let fl = rest.split([':', '=']).next().unwrap_or(rest).to_ascii_lowercase();
                if !in_arglist {
                    trailing.push(t.clone());
                    i += 1;
                    if !rest.contains([':', '='])
                        && is_sp_value_flag_head(&fl)
                        && i < tokens.len()
                        && !is_cmd_separator_tok(&tokens[i])
                    {
                        trailing.push(tokens[i].clone());
                        i += 1;
                    }
                    continue;
                }
                if matches!(fl.as_str(), "wait" | "nonewwindow" | "passthru")
                    || is_sp_value_flag_head(&fl)
                {
                    in_arglist = false;
                    trailing.push(t.clone());
                    i += 1;
                    if !rest.contains([':', '='])
                        && is_sp_value_flag_head(&fl)
                        && i < tokens.len()
                        && !is_cmd_separator_tok(&tokens[i])
                    {
                        trailing.push(tokens[i].clone());
                        i += 1;
                    }
                    continue;
                }
            }
            if in_arglist {
                arg_list.push(t.clone());
            } else if file_target.is_none() {
                file_target = Some(t.clone());
            } else {
                arg_list.push(t.clone());
            }
            i += 1;
        }
        out.push(cmd_tok);
        out.extend(prefix_flags);
        if let Some(ft) = file_target {
            out.push(ft);
        }
        out.extend(arg_list);
        out.extend(trailing);
    }
    out.join(" ")
}

fn normalize_powershell_command_mode(cmd: &str, expand_ws_escapes: bool) -> Option<String> {
    let translated = if cmd.contains(['`', '\\', '\'', '"']) {
        translate_powershell_quotes_and_escapes(cmd, expand_ws_escapes)
    } else {
        cmd.to_string()
    };
    let concated = collapse_explicit_string_concats(&translated).unwrap_or(translated);
    let unwrapped = if concated.contains('(') {
        unwrap_paren_quoted_literals(&concated)
    } else {
        concated
    };
    let flattened = flatten_start_process_arglists(&unwrapped);
    (flattened != cmd).then_some(flattened)
}

/// Normalize PowerShell backtick escapes, quoted string concatenations, parenthesized literals,
/// and `Start-Process -ArgumentList` comma lists into an equivalent scan form.
pub(crate) fn normalize_powershell_command(cmd: &str) -> Option<String> {
    normalize_powershell_command_mode(cmd, false)
}

/// Expand PowerShell whitespace backtick escapes (`` `n ``, `` `r ``, `` `t ``, `` `0 ``) into
/// actual whitespace/newlines so separator-obfuscated payloads are caught alongside literal
/// character de-escaping.
pub(crate) fn expand_powershell_whitespace_escapes(cmd: &str) -> Option<String> {
    if !(cmd.contains("`n") || cmd.contains("`r") || cmd.contains("`t") || cmd.contains("`0")) {
        return None;
    }
    normalize_powershell_command_mode(cmd, true)
}
