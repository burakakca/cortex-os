//! Shell command wrapper tables, POSIX reserved prefixes, legacy subtoken scanner,
//! `case ... esac`-safe `$(...)` / backtick extraction, and ANSI-C `$'...'` escape decoders.

#![forbid(unsafe_code)]

pub(super) fn is_shell_reserved_cmd_prefix(base: &str) -> bool {
    matches!(base, "!" | "if" | "then" | "else" | "elif" | "while" | "until" | "do" | "coproc")
}

pub(super) fn is_command_wrapper(base: &str) -> bool {
    matches!(
        base,
        "env" | "command" | "exec" | "nohup" | "time" | "nice" | "sudo"
            | "timeout" | "gtimeout" | "caffeinate" | "arch" | "stdbuf" | "setsid" | "xargs"
            | "builtin" | "flock" | "script" | "ionice" | "doas" | "strace" | "taskset"
            | "chrt"
    )
}

pub(super) fn is_fd_dup_target(s: &str) -> bool {
    s == "-" || { let core = s.strip_suffix('-').unwrap_or(s); !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit()) }
}

pub(super) fn is_long_abbrev(tok: &str, full: &str, min_prefix_len: usize) -> bool {
    tok.starts_with("--")
        && !tok.contains('=')
        && tok.len() >= 2 + min_prefix_len
        && full.starts_with(tok)
}

pub(super) fn strip_long_abbrev_eq<'a>(tok: &'a str, full: &str, min_prefix_len: usize) -> Option<&'a str> {
    let (lhs, rhs) = tok.split_once('=')?;
    (is_long_abbrev(lhs, full, min_prefix_len) && !rhs.is_empty()).then_some(rhs)
}

fn is_short_ending_any(tok: &str, chars: &[u8]) -> bool {
    let b = tok.as_bytes();
    b.len() >= 2
        && b[0] == b'-'
        && b[1] != b'-'
        && b[1..b.len() - 1].iter().all(u8::is_ascii_alphanumeric)
        && chars.contains(&b[b.len() - 1])
}

pub(super) enum WrapperFlagEffect { None, ExpectOptArg, ClearPos { take_opt_arg: bool }, StopWrapper }

pub(super) fn wrapper_flag_effect(wrapper: Option<&str>, tok: &str) -> WrapperFlagEffect {
    let has_short_c = tok.len() >= 2 && !tok.starts_with("--")
        && tok.as_bytes()[1..].iter().take_while(|b| b.is_ascii_alphanumeric()).any(|&b| b == b'c');
    if matches!(wrapper, Some("flock" | "script"))
        && (is_long_abbrev(tok, "--command", if wrapper == Some("script") { 1 } else { 3 })
            || strip_long_abbrev_eq(tok, "--command", if wrapper == Some("script") { 1 } else { 3 }).is_some()
            || has_short_c)
    {
        return WrapperFlagEffect::StopWrapper;
    }
    if wrapper == Some("taskset") {
        if matches!(tok, "-p") || is_long_abbrev(tok, "--pid", 1) || strip_long_abbrev_eq(tok, "--pid", 1).is_some() {
            return WrapperFlagEffect::StopWrapper;
        }
        if tok.starts_with("-c") || is_long_abbrev(tok, "--cpu-list", 1) || strip_long_abbrev_eq(tok, "--cpu-list", 1).is_some() {
            return WrapperFlagEffect::ClearPos { take_opt_arg: wrapper_flag_takes_arg(wrapper, tok) };
        }
    }
    if wrapper == Some("chrt")
        && (matches!(tok, "-p") || is_long_abbrev(tok, "--pid", 1) || strip_long_abbrev_eq(tok, "--pid", 1).is_some())
    {
        return WrapperFlagEffect::StopWrapper;
    }
    if wrapper_flag_takes_arg(wrapper, tok) { WrapperFlagEffect::ExpectOptArg } else { WrapperFlagEffect::None }
}

pub(super) fn wrapper_flag_takes_arg(wrapper: Option<&str>, tok: &str) -> bool {
    let Some(w) = wrapper else { return false };
    if tok.contains('=') { return false; }
    match w {
        "env" => {
            is_short_ending_any(tok, b"uCSPa")
                || is_long_abbrev(tok, "--unset", 1)
                || is_long_abbrev(tok, "--chdir", 1)
                || is_long_abbrev(tok, "--split-string", 1)
                || is_long_abbrev(tok, "--argv0", 1)
                || is_long_abbrev(tok, "--block-signal", 1)
                || is_long_abbrev(tok, "--default-signal", 1)
        }
        "nice" => is_short_ending_any(tok, b"n") || is_long_abbrev(tok, "--adjustment", 1),
        "sudo" => {
            is_short_ending_any(tok, b"ugChprtTU")
                || is_long_abbrev(tok, "--user", 1)
                || is_long_abbrev(tok, "--group", 1)
                || is_long_abbrev(tok, "--close-from", 2)
                || is_long_abbrev(tok, "--host", 2)
                || is_long_abbrev(tok, "--prompt", 2)
                || is_long_abbrev(tok, "--role", 2)
                || is_long_abbrev(tok, "--type", 2)
                || is_long_abbrev(tok, "--command-timeout", 2)
                || is_long_abbrev(tok, "--other-user", 2)
                || is_long_abbrev(tok, "--chdir", 2)
        }
        "timeout" | "gtimeout" => {
            is_short_ending_any(tok, b"ks")
                || is_long_abbrev(tok, "--kill-after", 1)
                || is_long_abbrev(tok, "--signal", 1)
        }
        "caffeinate" => is_short_ending_any(tok, b"tw"),
        "exec" => is_short_ending_any(tok, b"a"),
        "arch" => tok == "-arch" || is_short_ending_any(tok, b"ed"),
        "stdbuf" => {
            is_short_ending_any(tok, b"ioe")
                || is_long_abbrev(tok, "--input", 1)
                || is_long_abbrev(tok, "--output", 1)
                || is_long_abbrev(tok, "--error", 1)
        }
        "xargs" => {
            is_short_ending_any(tok, b"InPdLsJaERS")
                || is_long_abbrev(tok, "--replace", 2)
                || is_long_abbrev(tok, "--max-args", 5)
                || is_long_abbrev(tok, "--max-procs", 5)
                || is_long_abbrev(tok, "--max-lines", 5)
                || is_long_abbrev(tok, "--max-chars", 5)
                || is_long_abbrev(tok, "--delimiter", 1)
                || is_long_abbrev(tok, "--arg-file", 1)
                || is_long_abbrev(tok, "--eof", 2)
                || is_long_abbrev(tok, "--process-slot-var", 2)
        }
        "flock" => {
            is_short_ending_any(tok, b"wEc")
                || is_long_abbrev(tok, "--wait", 1)
                || is_long_abbrev(tok, "--timeout", 1)
                || is_long_abbrev(tok, "--conflict-exit-code", 2)
                || is_long_abbrev(tok, "--command", 3)
        }
        "script" => {
            is_short_ending_any(tok, b"ctTIOBmo")
                || is_long_abbrev(tok, "--command", 1)
                || is_long_abbrev(tok, "--timing", 1)
                || is_long_abbrev(tok, "--log-timing", 5)
                || is_long_abbrev(tok, "--log-in", 5)
                || is_long_abbrev(tok, "--log-out", 5)
                || is_long_abbrev(tok, "--log-io", 6)
                || is_long_abbrev(tok, "--logging-format", 4)
                || is_long_abbrev(tok, "--output-limit", 1)
        }
        "ionice" => {
            is_short_ending_any(tok, b"cnpPu")
                || is_long_abbrev(tok, "--class", 1)
                || is_long_abbrev(tok, "--classdata", 6)
                || is_long_abbrev(tok, "--pid", 2)
                || is_long_abbrev(tok, "--pgid", 2)
                || is_long_abbrev(tok, "--uid", 1)
        }
        "doas" => is_short_ending_any(tok, b"Cu"),
        "strace" => {
            is_short_ending_any(tok, b"oepusSPEIObUa")
                || is_long_abbrev(tok, "--output", 3)
                || is_long_abbrev(tok, "--trace", 2)
                || is_long_abbrev(tok, "--attach", 2)
                || is_long_abbrev(tok, "--user", 1)
                || is_long_abbrev(tok, "--string-limit", 2)
                || is_long_abbrev(tok, "--sort-by", 2)
                || is_long_abbrev(tok, "--trace-path", 7)
                || is_long_abbrev(tok, "--env", 1)
                || is_long_abbrev(tok, "--interruptible", 2)
                || is_long_abbrev(tok, "--overhead", 2)
                || is_long_abbrev(tok, "--detach-on", 2)
                || is_long_abbrev(tok, "--columns", 2)
        }
        "taskset" => is_short_ending_any(tok, b"c") || is_long_abbrev(tok, "--cpu-list", 1),
        "chrt" => {
            is_short_ending_any(tok, b"TPD")
                || is_long_abbrev(tok, "--sched-runtime", 8)
                || is_long_abbrev(tok, "--sched-deadline", 8)
                || is_long_abbrev(tok, "--sched-period", 8)
        }
        _ => false,
    }
}

/// Tokenize a shell/script `CommandLine` into `(subtoken, is_command_position)` pairs.
pub fn scan_command_subtokens(cmd_str: &str) -> Vec<(String, bool)> {
    let (mut out, mut buf, mut at_cmd, mut next_redir) = (Vec::new(), String::new(), true, false);
    let mut push = |buf: &mut String, at_cmd: &mut bool, next_redir: &mut bool, env_lhs: bool| {
        if buf.is_empty() { return; }
        let tok = std::mem::take(buf);
        if env_lhs { out.push((tok, false)); return; }
        let is_cmd = *at_cmd && !*next_redir;
        *next_redir = false;
        if is_cmd { *at_cmd = is_command_wrapper(tok.rsplit('/').next().unwrap_or(&tok)); }
        out.push((tok, is_cmd));
    };
    for ch in cmd_str.chars() {
        if ch.is_whitespace() || matches!(ch, ')' | '[' | ']' | '}' | ',' | '\'' | '"') {
            push(&mut buf, &mut at_cmd, &mut next_redir, false);
        } else if matches!(ch, ';' | '|' | '&' | '`' | '(' | '{') {
            push(&mut buf, &mut at_cmd, &mut next_redir, false);
            at_cmd = true; next_redir = false;
        } else if matches!(ch, '<' | '>') {
            if !buf.is_empty() && buf.bytes().all(|b| b.is_ascii_digit()) { buf.clear(); }
            else { push(&mut buf, &mut at_cmd, &mut next_redir, false); }
            next_redir = true;
        } else if ch == '=' {
            let is_env = at_cmd && !next_redir && !buf.is_empty() && buf.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            push(&mut buf, &mut at_cmd, &mut next_redir, is_env);
            if is_env { next_redir = true; }
        } else { buf.push(ch); }
    }
    push(&mut buf, &mut at_cmd, &mut next_redir, false);
    out
}

fn kw_at(chars: &[char], pos: usize, kw: &[char]) -> bool {
    pos + kw.len() <= chars.len()
        && &chars[pos..pos + kw.len()] == kw
        && (pos == 0 || matches!(chars[pos - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | '{'))
        && (pos + kw.len() == chars.len()
            || matches!(chars[pos + kw.len()], ' ' | '\t' | '\n' | ';' | '|' | '&' | ')' | '}'))
}

pub(super) fn extract_dollar_paren(chars: &[char], start: usize) -> (String, usize, bool) {
    let (mut j, mut depth, mut case_d, mut sq, mut ansi_sq, mut dq) = (start + 2, 1usize, 0usize, false, false, false);
    while j < chars.len() && depth > 0 {
        let c = chars[j];
        if sq { sq = c != '\''; j += 1; }
        else if ansi_sq {
            if c == '\\' && j + 1 < chars.len() { j += 2; } else { ansi_sq = c != '\''; j += 1; }
        } else if dq {
            if c == '\\' && j + 1 < chars.len() { j += 2; } else { dq = c != '"'; j += 1; }
        } else if c == '#' && (j == start + 2 || matches!(chars[j - 1], ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | '{')) {
            while j < chars.len() && chars[j] != '\n' { j += 1; }
        } else if c == '\\' && j + 1 < chars.len() { j += 2; }
        else if c == '$' && chars.get(j + 1) == Some(&'\'') { ansi_sq = true; j += 2; }
        else if c == '$' && chars.get(j + 1) == Some(&'"') { dq = true; j += 2; }
        else if c == '\'' { sq = true; j += 1; }
        else if c == '"' { dq = true; j += 1; }
        else if c == '(' { depth += 1; j += 1; }
        else if c == ')' { if !(depth == 1 && case_d > 0) { depth -= 1; } j += 1; }
        else if kw_at(chars, j, &['c', 'a', 's', 'e']) { case_d += 1; j += 4; }
        else if kw_at(chars, j, &['e', 's', 'a', 'c']) { case_d = case_d.saturating_sub(1); j += 4; }
        else { j += 1; }
    }
    let closed = depth == 0 && !sq && !ansi_sq && !dq;
    let end = if depth == 0 { j.saturating_sub(1) } else { j };
    (chars[start + 2..end].iter().collect(), j, closed)
}

pub(super) fn extract_backtick(chars: &[char], start: usize, in_dq: bool) -> (String, usize, bool) {
    let (mut j, mut inner) = (start + 1, String::new());
    while j < chars.len() {
        let c = chars[j];
        if c == '`' { return (inner, j + 1, true); }
        if c == '\\' && j + 1 < chars.len() {
            let next = chars[j + 1];
            if !matches!(next, '$' | '`' | '\\') && !(in_dq && next == '"') { inner.push('\\'); }
            inner.push(next); j += 2;
        } else { inner.push(c); j += 1; }
    }
    (inner, j, false)
}

fn decode_radix_digits(chars: &[char], i: &mut usize, radix: u32, max_d: usize, init: Option<u32>) -> Option<char> {
    let (mut val, mut cnt) = (init.unwrap_or(0), usize::from(init.is_some()));
    let limit = max_d + usize::from(init.is_some());
    while cnt < limit && *i < chars.len() {
        let Some(d) = chars[*i].to_digit(radix) else { break };
        val = val * radix + d; *i += 1; cnt += 1;
    }
    if cnt == 0 || val == 0 || (radix == 8 && val > 0xFF) { None } else { char::from_u32(val) }
}

pub(super) fn decode_ansi_c_quote(
    chars: &[char], i: &mut usize, assembled: &mut String, raw: &mut String, unclosed: &mut bool, undecodable: &mut bool,
) {
    *i += 2;
    while *i < chars.len() {
        let c = chars[*i];
        if c == '\'' { *i += 1; return; }
        if c == '\\' && *i + 1 < chars.len() {
            let esc = chars[*i + 1]; *i += 2;
            match esc {
                'n' => assembled.push('\n'), 't' => assembled.push('\t'), 'r' => assembled.push('\r'),
                'a' => assembled.push('\x07'), 'b' => assembled.push('\x08'), 'e' | 'E' => assembled.push('\x1b'),
                'f' => assembled.push('\x0c'), 'v' => assembled.push('\x0b'),
                '\'' | '"' | '\\' | '?' => assembled.push(esc),
                'x' | 'u' | 'U' => {
                    let max_d = match esc { 'x' => 2, 'u' => 4, _ => 8 };
                    match decode_radix_digits(chars, i, 16, max_d, None) { Some(ch) => assembled.push(ch), None => *undecodable = true }
                }
                '0'..='7' => {
                    let max_d = if esc == '0' { 3 } else { 2 };
                    match decode_radix_digits(chars, i, 8, max_d, esc.to_digit(8)) { Some(ch) => assembled.push(ch), None => *undecodable = true }
                }
                'c' => { *undecodable = true; *i = (*i + 1).min(chars.len()); }
                other => assembled.push(other),
            }
            raw.push('\\'); raw.push(esc);
        } else { assembled.push(c); raw.push(c); *i += 1; }
    }
    *unclosed = true;
}

pub(super) fn read_heredoc_body(chars: &[char], i: &mut usize, delim: &str, strip_tabs: bool) -> (String, bool) {
    let mut body = String::new();
    while *i < chars.len() {
        let start = *i;
        while *i < chars.len() && chars[*i] != '\n' { *i += 1; }
        let end = *i;
        if *i < chars.len() && chars[*i] == '\n' { *i += 1; }
        let line: String = chars[start..end].iter().collect();
        let cmp = if strip_tabs { line.trim_start_matches('\t') } else { line.as_str() };
        if cmp == delim { return (body, true); }
        body.push_str(&line); body.push('\n');
    }
    (body, false)
}

/// Parse `$((...))` arithmetic expansion without treating arithmetic `/` as a path; still extracts
/// any nested `$(...)` or backtick command substitutions inside it.
pub(super) fn extract_arith_subst(chars: &[char], start: usize) -> (Vec<String>, usize, bool) {
    let (mut j, mut pdepth, mut nested, mut closed) = (start + 3, 0usize, Vec::new(), true);
    while j < chars.len() {
        let c = chars[j];
        if c == ')' && pdepth == 0 && chars.get(j + 1) == Some(&')') { return (nested, j + 2, closed); }
        if c == '$' && chars.get(j + 1) == Some(&'(') && chars.get(j + 2) != Some(&'(') {
            let (inner, next_j, ok) = extract_dollar_paren(chars, j);
            closed &= ok;
            if !inner.trim().is_empty() { nested.push(inner); }
            j = next_j;
        } else if c == '`' {
            let (inner, next_j, ok) = extract_backtick(chars, j, true);
            closed &= ok;
            if !inner.trim().is_empty() { nested.push(inner); }
            j = next_j;
        } else if c == '(' { pdepth += 1; j += 1; }
        else if c == ')' { pdepth = pdepth.saturating_sub(1); j += 1; }
        else { j += 1; }
    }
    (nested, j, false)
}

/// Extract command substitutions (`$(...)` and backticks) from an unquoted heredoc body without
/// treating bare `'` characters inside prose as shell quotes.
pub(super) fn extract_unquoted_heredoc_substs(body: &str) -> (Vec<String>, bool) {
    let (chars, mut i, mut out, mut unclosed) = (body.chars().collect::<Vec<_>>(), 0usize, Vec::new(), false);
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && matches!(chars[i + 1], '$' | '`' | '\\' | '\n') { i += 2; }
        else if c == '$' && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
            let (nested, next_i, ok) = extract_arith_subst(&chars, i);
            if !ok { unclosed = true; }
            out.extend(nested); i = next_i;
        } else if c == '$' && chars.get(i + 1) == Some(&'(') {
            let (inner, next_i, ok) = extract_dollar_paren(&chars, i);
            if !ok { unclosed = true; }
            if !inner.trim().is_empty() { out.push(inner); }
            i = next_i;
        } else if c == '`' {
            let (inner, next_i, ok) = extract_backtick(&chars, i, true);
            if !ok { unclosed = true; }
            if !inner.trim().is_empty() { out.push(inner); }
            i = next_i;
        } else { i += 1; }
    }
    (out, unclosed)
}