//! Per-command CLI flag classification rules for `grep`/`rg`, `git`, `env`, `flock`/`script`,
//! inline interpreters, `cut`, and clustered short options shared by [`super::cmd_classifier::CommandCursor`].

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

pub(super) fn classify_flock_script<'a>(st: &mut CmdState, tok: &'a str) -> ArgRole<'a> {
    if st.env_expect_split_str {
        st.env_expect_split_str = false;
        return ArgRole::ShellCommand(tok);
    }
    if !st.saw_dd {
        if tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
        if is_long_abbrev(tok, "--command", 1) { st.env_expect_split_str = true; return ArgRole::FlagOnly; }
        if let Some(rest) = strip_long_abbrev_eq(tok, "--command", 1) {
            return ArgRole::ShellCommand(rest);
        }
        match find_clustered_script_flag(tok, b"c") {
            ClusteredFlag::ExpectNext => { st.env_expect_split_str = true; return ArgRole::FlagOnly; }
            ClusteredFlag::Inline(rest) => return ArgRole::ShellCommand(rest),
            ClusteredFlag::None => {}
        }
    }
    ArgRole::Operand
}

pub(super) fn classify_inline<'a>(st: &mut CmdState, cmd: &str, word: &'a ShellWord) -> ArgRole<'a> {
    let tok = word.assembled.as_str();
    if st.expect_script {
        st.expect_script = false;
        return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: true, is_sed: false };
    }
    if cmd == "deno" {
        if !st.deno_eval {
            if tok == "eval" { st.deno_eval = true; return ArgRole::FlagOnly; }
            return ArgRole::Operand;
        }
        if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
        if !st.saw_dd && tok.starts_with('-') { return ArgRole::FlagOnly; }
        st.deno_eval = false;
        return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: true, is_sed: false };
    }
    if !st.saw_dd && tok == "--" { st.saw_dd = true; return ArgRole::FlagOnly; }
    if !st.saw_dd {
        if matches!(cmd, "node" | "nodejs" | "bun") {
            if matches!(tok, "--eval" | "--print") { st.expect_script = true; return ArgRole::FlagOnly; }
            if let Some(code) = tok.strip_prefix("--eval=").or_else(|| tok.strip_prefix("--print=")) {
                return ArgRole::InlineScript { code, raw: None, recurse_shell: true, is_sed: false };
            }
        } else if cmd == "php" {
            if tok == "--run" { st.expect_script = true; return ArgRole::FlagOnly; }
            if let Some(code) = tok.strip_prefix("--run=") {
                return ArgRole::InlineScript { code, raw: None, recurse_shell: true, is_sed: false };
            }
        }
        let flags: &[u8] = if is_python_cmd(cmd) { b"c" }
            else if matches!(cmd, "node" | "nodejs" | "bun") { b"ep" }
            else if cmd == "perl" { b"eE" }
            else if cmd == "php" { b"r" }
            else { b"e" };
        match find_clustered_script_flag(tok, flags) {
            ClusteredFlag::ExpectNext => { st.expect_script = true; return ArgRole::FlagOnly; }
            ClusteredFlag::Inline(code) => return ArgRole::InlineScript { code, raw: None, recurse_shell: true, is_sed: false },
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