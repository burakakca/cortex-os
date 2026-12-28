//! Per-command CLI flag classification rules for `grep`/`rg`, `git`, `env`, inline interpreters,
//! `cut`, hardened read-only utilities, and clustered short options shared by
//! [`super::cmd_classifier::CommandCursor`].

#![forbid(unsafe_code)]

use super::cmd_classifier::{ArgRole, is_python_cmd};
use super::shell_lexer::ShellWord;
use super::shell_quotes::{is_long_abbrev, strip_long_abbrev_eq};

pub(super) enum ClusteredFlag<'a> {
    None,
    ExpectNext,
    Inline(&'a str),
}

pub(super) fn find_clustered_script_flag<'a>(tok: &'a str, flags: &[u8]) -> ClusteredFlag<'a> {
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return ClusteredFlag::None;
    }
    let rest = &tok[1..];
    for (pos, &b) in rest.as_bytes().iter().enumerate() {
        if flags.contains(&b) {
            return if pos + 1 == rest.len() {
                ClusteredFlag::ExpectNext
            } else {
                ClusteredFlag::Inline(&rest[pos + 1..])
            };
        }
        if !b.is_ascii_alphabetic() {
            return ClusteredFlag::None;
        }
    }
    ClusteredFlag::None
}

pub(super) fn short_flag_ends_with(tok: &str, targets: &[u8]) -> bool {
    tok.starts_with('-')
        && !tok.starts_with("--")
        && tok.len() >= 2
        && tok.as_bytes()[1..].iter().all(u8::is_ascii_alphabetic)
        && tok.as_bytes().last().is_some_and(|b| targets.contains(b))
}

fn is_grep_long_opt_with_arg(base: &str, flag: &str) -> bool {
    if base == "rg" {
        matches!(
            flag,
            "--after-context" | "--before-context" | "--context" | "--max-count" | "--max-depth"
                | "--max-columns" | "--max-filesize" | "--type" | "--type-not" | "--type-add"
                | "--encoding" | "--replace" | "--color" | "--colors" | "--context-separator"
                | "--field-context-separator" | "--field-match-separator" | "--path-separator"
                | "--pre" | "--pre-glob" | "--sort" | "--sortr" | "--threads" | "--engine"
                | "--hostname-bin" | "--ignore-file"
        )
    } else {
        matches!(
            flag,
            "--after-context" | "--before-context" | "--context" | "--max-count" | "--devices"
                | "--directories" | "--binary-files" | "--color" | "--colour" | "--label"
                | "--include" | "--exclude" | "--exclude-dir" | "--exclude-from"
        )
    }
}

#[derive(Debug, Default)]
pub(super) struct CmdState {
    pub(super) active_cmd: Option<String>,
    pub(super) saw_dd: bool,
    pub(super) saw_sh_c: bool,
    pub(super) sh_c_done: bool,
    pub(super) expect_sh_opt: bool,
    pub(super) expect_script: bool,
    pub(super) deno_eval: bool,
    pub(super) awk_sed_script: bool,
    pub(super) awk_sed_opt: bool,
    pub(super) awk_sed_delim: bool,
    pub(super) sed_dash_i: bool,
    pub(super) grep_explicit: bool,
    pub(super) grep_pos_done: bool,
    pub(super) grep_pat_arg: bool,
    pub(super) grep_opt_arg: bool,
    pub(super) grep_dir_arg: bool,
    pub(super) grep_recursive: bool,
    pub(super) grep_unrestricted_or_hidden: bool,
    pub(super) git_sub: Option<String>,
    pub(super) git_msg_pat: bool,
    pub(super) git_opt_arg: bool,
    pub(super) git_config_val: bool,
    pub(super) env_expect_split_str: bool,
    pub(super) env_expect_chdir: bool,
    pub(super) unsafe_ro_flag: bool,
    pub(super) cut_delim: bool,
    pub(super) cd_saw_op: bool,
    pub(super) cd_to_home: bool,
    pub(super) find_seen_expr: bool,
    pub(super) find_expect_pat: bool,
}

/// Extract `-C <dir>` / `-C<dir>` / `--chdir <dir>` / `--chdir=<dir>` target from `env` arguments
/// while leaving `--split-string` / `-S` handling untouched.
pub(super) fn parse_env_chdir_arg<'a>(
    expect_next: &mut bool,
    saw_dd: &mut bool,
    tok: &'a str,
) -> Option<&'a str> {
    if *expect_next {
        *expect_next = false;
        return Some(tok);
    }
    if *saw_dd {
        return None;
    }
    if tok == "--" {
        *saw_dd = true;
        return None;
    }
    if is_long_abbrev(tok, "--split-string", 1)
        || strip_long_abbrev_eq(tok, "--split-string", 1).is_some()
        || !matches!(find_clustered_script_flag(tok, b"S"), ClusteredFlag::None)
    {
        return None;
    }
    if is_long_abbrev(tok, "--chdir", 1) {
        *expect_next = true;
        return None;
    }
    if let Some(dir) = strip_long_abbrev_eq(tok, "--chdir", 1) {
        return Some(dir);
    }
    match find_clustered_script_flag(tok, b"C") {
        ClusteredFlag::ExpectNext => {
            *expect_next = true;
            None
        }
        ClusteredFlag::Inline(dir) => Some(dir),
        ClusteredFlag::None => None,
    }
}

pub(super) fn classify_env<'a>(st: &mut CmdState, tok: &'a str) -> ArgRole<'a> {
    if st.env_expect_split_str {
        st.env_expect_split_str = false;
        return ArgRole::ShellCommand(tok);
    }
    if st.env_expect_chdir {
        st.env_expect_chdir = false;
        return ArgRole::FlagOnly;
    }
    if !st.saw_dd {
        if tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
        if is_long_abbrev(tok, "--split-string", 1) { st.env_expect_split_str = true; return ArgRole::FlagOnly; }
        if let Some(rest) = strip_long_abbrev_eq(tok, "--split-string", 1) {
            return ArgRole::ShellCommand(rest);
        }
        match find_clustered_script_flag(tok, b"S") {
            ClusteredFlag::ExpectNext => { st.env_expect_split_str = true; return ArgRole::FlagOnly; }
            ClusteredFlag::Inline(rest) => return ArgRole::ShellCommand(rest),
            ClusteredFlag::None => {}
        }
        if is_long_abbrev(tok, "--chdir", 1) {
            st.env_expect_chdir = true;
            return ArgRole::FlagOnly;
        }
        if strip_long_abbrev_eq(tok, "--chdir", 1).is_some() {
            return ArgRole::FlagOnly;
        }
        match find_clustered_script_flag(tok, b"C") {
            ClusteredFlag::ExpectNext => { st.env_expect_chdir = true; return ArgRole::FlagOnly; }
            ClusteredFlag::Inline(_) => return ArgRole::FlagOnly,
            ClusteredFlag::None => {}
        }
    }
    ArgRole::Operand
}

pub(super) fn classify_inline<'a>(st: &mut CmdState, cmd: &str, word: &'a ShellWord) -> ArgRole<'a> {
    let tok = word.assembled.as_str();
    if st.expect_script {
        st.expect_script = false;
        return ArgRole::InlineScript { code: tok, is_sed: false };
    }
    if cmd == "deno" {
        if !st.deno_eval {
            if tok == "eval" { st.deno_eval = true; return ArgRole::FlagOnly; }
            return ArgRole::Operand;
        }
        if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
        if !st.saw_dd && tok.starts_with('-') { return ArgRole::FlagOnly; }
        st.deno_eval = false;
        return ArgRole::InlineScript { code: tok, is_sed: false };
    }
    if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
    if !st.saw_dd {
        if matches!(cmd, "node" | "nodejs" | "bun") {
            if matches!(tok, "--eval" | "--print") { st.expect_script = true; return ArgRole::FlagOnly; }
            if let Some(code) = tok.strip_prefix("--eval=").or_else(|| tok.strip_prefix("--print=")) {
                return ArgRole::InlineScript { code, is_sed: false };
            }
        } else if cmd == "php" {
            if tok == "--run" { st.expect_script = true; return ArgRole::FlagOnly; }
            if let Some(code) = tok.strip_prefix("--run=") {
                return ArgRole::InlineScript { code, is_sed: false };
            }
        }
        let flags: &[u8] = if is_python_cmd(cmd) { b"c" }
            else if matches!(cmd, "node" | "nodejs" | "bun") { b"ep" }
            else if cmd == "perl" { b"eE" }
            else if cmd == "php" { b"r" }
            else { b"e" };
        match find_clustered_script_flag(tok, flags) {
            ClusteredFlag::ExpectNext => { st.expect_script = true; return ArgRole::FlagOnly; }
            ClusteredFlag::Inline(code) => return ArgRole::InlineScript { code, is_sed: false },
            ClusteredFlag::None => {}
        }
    }
    ArgRole::Operand
}

pub(super) fn classify_grep<'a>(st: &mut CmdState, cmd: &str, tok: &'a str) -> ArgRole<'a> {
    if st.grep_pat_arg { st.grep_pat_arg = false; return ArgRole::PatternOperand; }
    if st.grep_dir_arg {
        st.grep_dir_arg = false;
        if tok.eq_ignore_ascii_case("recurse") { st.grep_recursive = true; }
        return ArgRole::Operand;
    }
    if st.grep_opt_arg { st.grep_opt_arg = false; return ArgRole::Operand; }
    if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
    if !st.saw_dd && tok.starts_with("--") {
        if cmd == "rg"
            && (matches!(tok, "--pre" | "--pre-glob" | "--hostname-bin")
                || tok.starts_with("--pre=")
                || tok.starts_with("--pre-glob=")
                || tok.starts_with("--hostname-bin="))
        {
            st.unsafe_ro_flag = true;
        }
        if cmd != "rg"
            && (is_long_abbrev(tok, "--recursive", 3)
                || is_long_abbrev(tok, "--dereference-recursive", 5)
                || strip_long_abbrev_eq(tok, "--directories", 3)
                    .is_some_and(|v| v.eq_ignore_ascii_case("recurse")))
        {
            st.grep_recursive = true;
        }
        if cmd != "rg" && is_long_abbrev(tok, "--directories", 3) {
            st.grep_dir_arg = true;
            return ArgRole::FlagOnly;
        }
        if cmd == "rg"
            && (matches!(
                tok,
                "--unrestricted"
                    | "--hidden"
                    | "--no-ignore"
                    | "--no-ignore-vcs"
                    | "--no-ignore-dot"
                    | "--no-ignore-global"
                    | "--no-ignore-parent"
                    | "--no-ignore-exclude"
                    | "--no-ignore-files"
            ) || is_long_abbrev(tok, "--unrestricted", 4)
                || is_long_abbrev(tok, "--no-ignore", 5))
        {
            st.grep_unrestricted_or_hidden = true;
        }
        if cmd == "rg" && tok == "--files" { st.grep_explicit = true; return ArgRole::FlagOnly; }
        if is_long_abbrev(tok, "--regexp", 3) { st.grep_explicit = true; st.grep_pat_arg = true; return ArgRole::FlagOnly; }
        if strip_long_abbrev_eq(tok, "--regexp", 3).is_some() { st.grep_explicit = true; return ArgRole::PatternOperand; }
        if cmd == "rg" && matches!(tok, "--glob" | "--iglob") { st.grep_pat_arg = true; return ArgRole::FlagOnly; }
        if cmd == "rg" && (tok.starts_with("--glob=") || tok.starts_with("--iglob=")) { return ArgRole::PatternOperand; }
        if tok == "--file" { st.grep_explicit = true; st.grep_opt_arg = true; return ArgRole::FlagOnly; }
        if tok.starts_with("--file=") { st.grep_explicit = true; return ArgRole::Operand; }
        if !tok.contains('=') && is_grep_long_opt_with_arg(cmd, tok) { st.grep_opt_arg = true; return ArgRole::FlagOnly; }
        return ArgRole::Operand;
    }
    if !st.saw_dd && tok.starts_with('-') && tok.len() >= 2 {
        let rest = &tok[1..];
        let opt_shorts: &[u8] = if cmd == "rg" { b"ABCmtTMjEr" } else { b"ABCmdD" };
        for (pos, &b) in rest.as_bytes().iter().enumerate() {
            let is_last = pos + 1 == rest.len();
            if b == b'e' {
                st.grep_explicit = true;
                return if is_last { st.grep_pat_arg = true; ArgRole::FlagOnly } else { ArgRole::PatternOperand };
            }
            if b == b'f' {
                st.grep_explicit = true;
                return if is_last { st.grep_opt_arg = true; ArgRole::FlagOnly } else { ArgRole::Operand };
            }
            if cmd != "rg" && matches!(b, b'r' | b'R') {
                st.grep_recursive = true;
                continue;
            }
            if cmd != "rg" && b == b'd' {
                return if is_last {
                    st.grep_dir_arg = true;
                    ArgRole::FlagOnly
                } else {
                    if rest[pos + 1..].eq_ignore_ascii_case("recurse") {
                        st.grep_recursive = true;
                    }
                    ArgRole::Operand
                };
            }
            if cmd == "rg" && matches!(b, b'u' | b'.') {
                st.grep_unrestricted_or_hidden = true;
                continue;
            }
            if cmd == "rg" && b == b'g' {
                return if is_last { st.grep_pat_arg = true; ArgRole::FlagOnly } else { ArgRole::PatternOperand };
            }
            if opt_shorts.contains(&b) {
                return if is_last { st.grep_opt_arg = true; ArgRole::FlagOnly } else { ArgRole::Operand };
            }
            if b.is_ascii_digit() { continue; }
            if !b.is_ascii_alphabetic() { break; }
        }
        return ArgRole::Operand;
    }
    if !st.grep_explicit && !st.grep_pos_done {
        st.grep_pos_done = true;
        return ArgRole::PatternOperand;
    }
    ArgRole::Operand
}

pub(super) fn classify_git<'a>(st: &mut CmdState, tok: &'a str) -> ArgRole<'a> {
    if st.git_config_val {
        st.git_config_val = false;
        let val = tok.split_once('=').map_or(tok, |(_, v)| v);
        return ArgRole::ShellCommand(val.strip_prefix('!').unwrap_or(val));
    }
    if st.git_msg_pat {
        st.git_msg_pat = false;
        return if matches!(st.git_sub.as_deref(), Some("commit" | "checkout" | "switch" | "branch")) {
            ArgRole::MessageOrDelimOperand
        } else {
            ArgRole::PatternOperand
        };
    }
    if st.git_opt_arg { st.git_opt_arg = false; return ArgRole::Operand; }
    if st.git_sub.is_none() {
        if matches!(tok, "-c" | "--config-env") {
            st.unsafe_ro_flag = true; st.git_config_val = true; return ArgRole::FlagOnly;
        }
        if let Some(rest) = tok.strip_prefix("--config-env=").or_else(|| tok.strip_prefix("-c"))
            && !rest.is_empty()
        {
            st.unsafe_ro_flag = true;
            let val = rest.split_once('=').map_or(rest, |(_, v)| v);
            return ArgRole::ShellCommand(val.strip_prefix('!').unwrap_or(val));
        }
        if matches!(tok, "--exec-path" | "--git-dir" | "--work-tree") {
            st.unsafe_ro_flag = true; st.git_opt_arg = true; return ArgRole::FlagOnly;
        }
        if tok.starts_with("--exec-path=") || tok.starts_with("--git-dir=") || tok.starts_with("--work-tree=") {
            st.unsafe_ro_flag = true; return ArgRole::Operand;
        }
        if tok == "-C" { st.git_opt_arg = true; return ArgRole::FlagOnly; }
        if tok.starts_with("-C") && tok.len() > 2 {
            st.unsafe_ro_flag = true;
            return ArgRole::Operand;
        }
        if tok.starts_with('-') {
            return if tok.contains(['/', '$', '~']) { ArgRole::Operand } else { ArgRole::FlagOnly };
        }
        st.git_sub = Some(tok.to_ascii_lowercase());
        return ArgRole::FlagOnly;
    }
    let sub = st.git_sub.as_deref().unwrap_or("");
    if tok == "--output" || tok.starts_with("--output=") || tok == "--ext-diff" {
        st.unsafe_ro_flag = true;
        return if tok == "--output" { st.git_opt_arg = true; ArgRole::FlagOnly } else { ArgRole::Operand };
    }
    if sub == "grep" {
        if !st.saw_dd {
            if is_long_abbrev(tok, "--open-files-in-pager", 6) {
                st.unsafe_ro_flag = true;
                st.git_config_val = true;
                return ArgRole::FlagOnly;
            }
            if let Some(pager) = strip_long_abbrev_eq(tok, "--open-files-in-pager", 6) {
                st.unsafe_ro_flag = true;
                return ArgRole::ShellCommand(pager);
            }
            match find_clustered_script_flag(tok, b"O") {
                ClusteredFlag::ExpectNext => {
                    st.unsafe_ro_flag = true;
                    st.git_config_val = true;
                    return ArgRole::FlagOnly;
                }
                ClusteredFlag::Inline(pager) => {
                    st.unsafe_ro_flag = true;
                    return ArgRole::ShellCommand(pager);
                }
                ClusteredFlag::None => {}
            }
        }
        return classify_grep(st, "grep", tok);
    }
    if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
    if !st.saw_dd {
        if sub == "commit" {
            if tok == "--message" || short_flag_ends_with(tok, b"m") { st.git_msg_pat = true; return ArgRole::FlagOnly; }
            if tok.starts_with("--message=")
                || (tok.starts_with('-') && !tok.starts_with("--")
                    && matches!(find_clustered_script_flag(tok, b"m"), ClusteredFlag::Inline(_)))
            {
                return ArgRole::MessageOrDelimOperand;
            }
        } else if matches!(sub, "log" | "show" | "diff") {
            if matches!(tok, "-S" | "-G" | "--grep" | "--author" | "--format" | "--pretty") {
                st.git_msg_pat = true; return ArgRole::FlagOnly;
            }
            if tok.starts_with("-S") || tok.starts_with("-G") || tok.starts_with("--grep=")
                || tok.starts_with("--author=") || tok.starts_with("--format=") || tok.starts_with("--pretty=")
            {
                return ArgRole::PatternOperand;
            }
        } else if matches!(sub, "checkout" | "switch" | "branch") && matches!(tok, "-b" | "-B" | "-c" | "-C") {
            st.git_msg_pat = true; return ArgRole::FlagOnly;
        }
    }
    ArgRole::Operand
}

pub(super) fn classify_cut<'a>(st: &mut CmdState, tok: &'a str) -> ArgRole<'a> {
    if st.cut_delim { st.cut_delim = false; return ArgRole::MessageOrDelimOperand; }
    if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
    if !st.saw_dd {
        if matches!(tok, "-d" | "--delimiter" | "-f" | "--fields" | "-c" | "-b") {
            st.cut_delim = true; return ArgRole::FlagOnly;
        }
        if tok.starts_with("-d") || tok.starts_with("--delimiter=") || tok.starts_with("-f")
            || tok.starts_with("-c") || tok.starts_with("-b")
        {
            return ArgRole::MessageOrDelimOperand;
        }
    }
    ArgRole::Operand
}

fn skip_sed_delimited(script: &str, start: usize, delim: char, allow_class: bool) -> Option<usize> {
    let bytes = script.as_bytes();
    let (mut i, mut in_class, mut class_start) = (start, false, 0usize);
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let next_ch = script.get(i + 1..)?.chars().next()?;
            i += 1 + next_ch.len_utf8();
            continue;
        }
        let ch = script[i..].chars().next()?;
        if allow_class {
            if in_class {
                if ch == ']' && i > class_start { in_class = false; }
                i += ch.len_utf8();
                continue;
            }
            if ch == '[' {
                in_class = true;
                class_start = i + 1 + usize::from(bytes.get(i + 1) == Some(&b'^'));
                i += 1;
                continue;
            }
        }
        if ch == delim { return Some(i + ch.len_utf8()); }
        i += ch.len_utf8();
    }
    None
}

/// Strictly validate a single inline `sed`/`gsed` script expression as read-only (`ADR-0020` §2):
/// rejects `e`/`w`/`W`/`r`/`R` commands & substitution flags, unclosed delimiters/braces, and any
/// unknown command (fail closed on ambiguity).
pub(super) fn is_strict_ro_sed_script(script: &str) -> bool {
    if script.trim().is_empty()
        || script.bytes().any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return false;
    }
    let bytes = script.as_bytes();
    let (mut i, mut brace_depth, mut saw_cmd) = (0usize, 0usize, false);
    let is_sep = |b: u8| matches!(b, b';' | b'\n' | b'\r' | b'}' | b'#');
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b';') { i += 1; }
        if i >= bytes.len() { break; }
        if bytes[i] == b'}' {
            if brace_depth == 0 { return false; }
            brace_depth -= 1; i += 1; continue;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' | b',' | b'$' | b'!' | b'+' | b'~' | b' ' | b'\t' => i += 1,
                b'/' => { i = match skip_sed_delimited(script, i + 1, '/', true) { Some(n) => n, None => return false }; }
                b'\\' => {
                    let Some(d) = script.get(i + 1..).and_then(|s| s.chars().next()) else { return false };
                    if matches!(d, '\n' | '\r') { return false; }
                    i = match skip_sed_delimited(script, i + 1 + d.len_utf8(), d, true) { Some(n) => n, None => return false };
                }
                _ => break,
            }
        }
        if i >= bytes.len() { break; }
        match bytes[i] {
            b'{' => { brace_depth += 1; i += 1; }
            b'}' => { if brace_depth == 0 { return false; } brace_depth -= 1; i += 1; }
            b';' | b'\n' | b'\r' => i += 1,
            b'#' => { while i < bytes.len() && bytes[i] != b'\n' { i += 1; } }
            b'e' | b'w' | b'W' | b'r' | b'R' => return false,
            b's' => {
                saw_cmd = true;
                let Some(d) = script.get(i + 1..).and_then(|s| s.chars().next()) else { return false };
                if d.is_ascii_whitespace() || d == '\\' { return false; }
                let Some(r) = skip_sed_delimited(script, i + 1 + d.len_utf8(), d, true) else { return false };
                let Some(mut f) = skip_sed_delimited(script, r, d, false) else { return false };
                while f < bytes.len() && !is_sep(bytes[f]) {
                    if !matches!(bytes[f], b'g' | b'p' | b'I' | b'i' | b'M' | b'm' | b'0'..=b'9' | b' ' | b'\t') {
                        return false;
                    }
                    f += 1;
                }
                i = f;
            }
            b'y' => {
                saw_cmd = true;
                let Some(d) = script.get(i + 1..).and_then(|s| s.chars().next()) else { return false };
                if d.is_ascii_whitespace() || d == '\\' { return false; }
                let Some(dst) = skip_sed_delimited(script, i + 1 + d.len_utf8(), d, false) else { return false };
                let Some(mut end) = skip_sed_delimited(script, dst, d, false) else { return false };
                while end < bytes.len() && matches!(bytes[end], b' ' | b'\t') { end += 1; }
                if end < bytes.len() && !is_sep(bytes[end]) { return false; }
                i = end;
            }
            b'p' | b'P' | b'd' | b'D' | b'n' | b'N' | b'h' | b'H' | b'g' | b'G' | b'x' | b'=' | b'z' => {
                saw_cmd = true; i += 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') { i += 1; }
                if i < bytes.len() && !is_sep(bytes[i]) { return false; }
            }
            b'q' | b'Q' | b'l' => {
                saw_cmd = true; i += 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') { i += 1; }
                while i < bytes.len() && bytes[i].is_ascii_digit() { i += 1; }
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') { i += 1; }
                if i < bytes.len() && !is_sep(bytes[i]) { return false; }
            }
            b':' | b'b' | b't' | b'T' => {
                saw_cmd = true; i += 1;
                while i < bytes.len() && !is_sep(bytes[i]) { i += 1; }
            }
            _ => return false,
        }
    }
    brace_depth == 0 && saw_cmd
}

/// Inspect all argument words of a `sed`/`gsed` invocation up front and return `true` ONLY when
/// `-n`/`--quiet`/`--silent` is set, zero `-i`/`--in-place`/`-f`/`--file`/`--follow-symlinks`
/// flags appear anywhere, zero dynamic/var flag expansions exist, and every script expression
/// passes [`is_strict_ro_sed_script`].
pub(super) fn evaluate_sed_command_ro_safe(args: &[&ShellWord]) -> bool {
    let (mut saw_quiet, mut saw_dd, mut expect_expr, mut expect_len, mut explicit_expr) =
        (false, false, false, false, false);
    let mut scripts: Vec<&str> = Vec::new();
    for w in args {
        let tok = w.assembled.as_str();
        if w.had_cmd_subst || w.has_unquoted_glob || w.has_unquoted_brace || !w.nested_cmds.is_empty() {
            return false;
        }
        let is_script_slot = expect_expr || (!explicit_expr && scripts.is_empty());
        if (!saw_dd || is_script_slot) && w.has_expandable_dollar {
            return false;
        }
        if expect_expr {
            expect_expr = false; explicit_expr = true; scripts.push(tok); continue;
        }
        if expect_len {
            if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) { return false; }
            expect_len = false; continue;
        }
        if !saw_dd && tok == "--" { saw_dd = true; continue; }
        if !saw_dd && tok.starts_with("--") {
            if matches!(tok, "--quiet" | "--silent") { saw_quiet = true; }
            else if matches!(tok, "--regexp-extended" | "--unbuffered" | "--posix" | "--null-data" | "--separate") {}
            else if is_long_abbrev(tok, "--expression", 2) { expect_expr = true; }
            else if let Some(c) = strip_long_abbrev_eq(tok, "--expression", 2) { explicit_expr = true; scripts.push(c); }
            else if tok == "--line-length" { expect_len = true; }
            else if tok.strip_prefix("--line-length=").is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())) {}
            else { return false; }
            continue;
        }
        if !saw_dd && tok.starts_with('-') && tok.len() >= 2 {
            let rest = &tok[1..];
            for (pos, &b) in rest.as_bytes().iter().enumerate() {
                match b {
                    b'n' => saw_quiet = true,
                    b'E' | b'r' | b'u' | b'z' | b's' => {}
                    b'e' => {
                        if pos + 1 == rest.len() { expect_expr = true; }
                        else { explicit_expr = true; scripts.push(&rest[pos + 1..]); }
                        break;
                    }
                    b'l' => {
                        if pos + 1 == rest.len() { expect_len = true; }
                        else if !rest.as_bytes()[pos + 1..].iter().all(u8::is_ascii_digit) { return false; }
                        break;
                    }
                    _ => return false,
                }
            }
            continue;
        }
        if !explicit_expr && scripts.is_empty() {
            scripts.push(tok);
        }
    }
    saw_quiet && !expect_expr && !expect_len && !scripts.is_empty() && scripts.iter().all(|s| is_strict_ro_sed_script(s))
}

/// Extract candidate file targets from an unsafe `sed` script by walking addresses, `s<d>…`
/// substitutions, and `w`/`W`/`r`/`R` filename tails (plus subtoken fallback for arbitrary forms).
pub(super) fn extract_sed_script_file_targets(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = script.as_bytes();
    let mut i = 0usize;
    let is_sep = |b: u8| matches!(b, b';' | b'\n' | b'\r' | b'}' | b'#');
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'{' | b'}') {
            i += 1;
        }
        if i >= bytes.len() { break; }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' | b',' | b'$' | b'!' | b'+' | b'~' | b' ' | b'\t' => i += 1,
                b'/' => {
                    let Some(n) = skip_sed_delimited(script, i + 1, '/', true) else { i = bytes.len(); break; };
                    i = n;
                }
                b'\\' => {
                    let Some(d) = script.get(i + 1..).and_then(|s| s.chars().next()) else { i = bytes.len(); break; };
                    if matches!(d, '\n' | '\r') { i += 1; break; }
                    let Some(n) = skip_sed_delimited(script, i + 1 + d.len_utf8(), d, true) else { i = bytes.len(); break; };
                    i = n;
                }
                _ => break,
            }
        }
        if i >= bytes.len() { break; }
        match bytes[i] {
            b'w' | b'W' | b'r' | b'R' => {
                i += 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') { i += 1; }
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') { i += 1; }
                let tail = script[start..i].trim();
                if !tail.is_empty() { out.push(tail.to_string()); }
            }
            b's' => {
                let Some(d) = script.get(i + 1..).and_then(|s| s.chars().next()) else { break; };
                if d.is_ascii_whitespace() || d == '\\' { i += 1; continue; }
                let Some(r) = skip_sed_delimited(script, i + 1 + d.len_utf8(), d, true) else { break; };
                let Some(mut f) = skip_sed_delimited(script, r, d, false) else { break; };
                while f < bytes.len() && !is_sep(bytes[f]) {
                    if matches!(bytes[f], b'w' | b'W') {
                        f += 1;
                        while f < bytes.len() && matches!(bytes[f], b' ' | b'\t') { f += 1; }
                        let start = f;
                        while f < bytes.len() && !matches!(bytes[f], b'\n' | b'\r') { f += 1; }
                        let tail = script[start..f].trim();
                        if !tail.is_empty() { out.push(tail.to_string()); }
                        break;
                    }
                    f += 1;
                }
                i = f;
            }
            _ => {
                while i < bytes.len() && !is_sep(bytes[i]) { i += 1; }
            }
        }
    }
    for (sub, _) in super::shell_quotes::scan_command_subtokens(script) {
        out.push(sub);
    }
    out
}

/// Return `true` iff an `awk` script performs file/pipe redirection (`>`, `>>`, `|`) or invokes
/// `system(...)` outside `"..."` string literals and `/.../` regex literals.
pub(super) fn awk_script_has_write_or_pipe_redir(code: &str) -> bool {
    let bytes = code.as_bytes();
    let (mut i, mut paren_depth, mut in_print, mut can_start_regex) = (0usize, 0usize, false, true);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() { i += 2; continue; }
                let done = bytes[i] == b'"';
                i += 1;
                if done { break; }
            }
            can_start_regex = false;
            continue;
        }
        if b == b'/' && can_start_regex {
            i += 1;
            let mut in_cls = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() { i += 2; continue; }
                if bytes[i] == b'[' { in_cls = true; i += 1; continue; }
                if bytes[i] == b']' && in_cls { in_cls = false; i += 1; continue; }
                let done = !in_cls && bytes[i] == b'/';
                i += 1;
                if done { break; }
            }
            can_start_regex = false;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            let ident = &code[start..i];
            if ident.eq_ignore_ascii_case("system") {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
                if bytes.get(j) == Some(&b'(') {
                    return true;
                }
            } else if matches!(ident, "print" | "printf") {
                in_print = true;
            }
            can_start_regex = matches!(ident, "print" | "printf" | "return" | "if" | "while" | "for" | "in");
            continue;
        }
        match b {
            b'>' => {
                if bytes.get(i + 1) == Some(&b'>') { return true; }
                if bytes.get(i + 1) == Some(&b'=') { i += 2; can_start_regex = true; continue; }
                if in_print && paren_depth == 0 { return true; }
                can_start_regex = true;
            }
            b'|' => {
                if bytes.get(i + 1) == Some(&b'|') { i += 2; can_start_regex = true; continue; }
                return true;
            }
            b'(' => { paren_depth += 1; can_start_regex = true; }
            b')' => { paren_depth = paren_depth.saturating_sub(1); can_start_regex = false; }
            b'{' | b'}' | b';' | b'\n' => { in_print = false; can_start_regex = true; }
            b',' | b'!' | b'~' | b'&' | b'?' | b':' | b'=' | b'<' | b'+' | b'-' | b'*' | b'%' | b'^' => {
                can_start_regex = true;
            }
            b']' | b'$' => { can_start_regex = false; }
            _ if b.is_ascii_digit() => { can_start_regex = false; }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Detect indirect file-list, manifest, magic-file, or preprocessor-exec flags across hardened
/// read-only shell utilities regardless of option ordering (`ADR-0020` §2).
pub(super) fn detect_unsafe_ro_indirect_flag(base: &str, args: &[&ShellWord]) -> Option<&'static str> {
    let (mut saw_dd, mut skip_next) = (false, false);
    for w in args {
        let t = w.assembled.as_str();
        if skip_next { skip_next = false; continue; }
        if !saw_dd && t == "--" { saw_dd = true; continue; }
        if saw_dd { continue; }
        match base {
            "shasum" | "sha256sum" | "sha512sum" | "sha1sum" | "md5" | "md5sum" | "b3sum" => {
                if t == "--check" || t.starts_with("--check=") || is_long_abbrev(t, "--check", 3) {
                    return Some("shasum_check_indirect");
                }
                if matches!(t, "-a" | "--algorithm" | "-s") { skip_next = true; continue; }
                if t.starts_with('-') && !t.starts_with("--") && t.len() >= 2 {
                    for &b in &t.as_bytes()[1..] {
                        if b == b'c' { return Some("shasum_check_indirect"); }
                        if matches!(b, b'a' | b's') || !b.is_ascii_alphabetic() { break; }
                    }
                }
            }
            "file" => {
                if t == "--files-from" || t.starts_with("--files-from=") || is_long_abbrev(t, "--files-from", 6)
                    || t == "--magic-file" || t.starts_with("--magic-file=") || is_long_abbrev(t, "--magic-file", 4)
                    || t == "--compile" || is_long_abbrev(t, "--compile", 4)
                {
                    return Some("file_indirect_flag");
                }
                if matches!(t, "-F" | "--separator" | "-P" | "--parameter" | "-e" | "--exclude") { skip_next = true; continue; }
                if t.starts_with('-') && !t.starts_with("--") && t.len() >= 2 {
                    for &b in &t.as_bytes()[1..] {
                        if matches!(b, b'f' | b'm' | b'C') { return Some("file_indirect_flag"); }
                        if matches!(b, b'F' | b'P' | b'e') || !b.is_ascii_alphabetic() { break; }
                    }
                }
            }
            "wc" if t == "--files0-from" || t.starts_with("--files0-from=") || is_long_abbrev(t, "--files0-from", 7) => {
                return Some("wc_files0_from_indirect");
            }
            "rg" if matches!(t, "--pre" | "--pre-glob" | "--hostname-bin")
                || t.starts_with("--pre=") || t.starts_with("--pre-glob=") || t.starts_with("--hostname-bin=") =>
            {
                return Some("rg_exec_flag");
            }
            "find" if t.eq_ignore_ascii_case("-files0-from")
                || t.get(..13).is_some_and(|p| p.eq_ignore_ascii_case("-files0-from=")) =>
            {
                return Some("find_files0_from_indirect");
            }
            _ => {}
        }
    }
    None
}

/// Return `true` iff `tok` targets `.git` (bare `.git`, `./.git`, `<path>/.git`, or `..`-folded
/// `.git`) or `.git/cortex` (`ADR-0020` §1–§2).
pub(super) fn targets_git_or_git_cortex_dir(tok: &str) -> bool {
    if super::shell_cwd::ends_with_git_dir(tok) {
        return true;
    }
    let norm = tok.trim().replace('\\', "/");
    let raw_segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if raw_segs.windows(2).any(|w| w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex")) {
        return true;
    }
    let mut folded: Vec<&str> = Vec::with_capacity(raw_segs.len());
    for seg in raw_segs {
        if seg == ".." && folded.last().is_some_and(|&s| s != "..") {
            folded.pop();
        } else {
            folded.push(seg);
        }
    }
    folded.last().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
        || folded.windows(2).any(|w| w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex"))
}

pub(super) fn classify_find<'a>(st: &mut CmdState, tok: &'a str, ro_safe: bool) -> ArgRole<'a> {
    if st.find_expect_pat {
        st.find_expect_pat = false;
        return if ro_safe {
            ArgRole::PatternOperand
        } else {
            ArgRole::Operand
        };
    }
    if !st.find_seen_expr
        && (matches!(tok, "!" | "(" | ")" | "\\(" | "\\)")
            || (tok.starts_with('-')
                && !matches!(tok, "-P" | "-E" | "-X" | "-d" | "-s")
                && !tok.starts_with("-O")))
    {
        st.find_seen_expr = true;
    }
    if matches!(
        tok.to_ascii_lowercase().as_str(),
        "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" | "-regex" | "-iregex"
    ) {
        st.find_expect_pat = true;
        return ArgRole::FlagOnly;
    }
    ArgRole::Operand
}
