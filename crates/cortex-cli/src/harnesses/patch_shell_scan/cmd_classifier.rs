//! Unified per-command argument classifier (`CommandCursor` + `ArgRole`) shared across
//! governance-bypass scanning and shell target/suppression/`$HOME` scanning.

#![forbid(unsafe_code)]

use super::cmd_flag_rules::{
    ClusteredFlag, CmdState, classify_cut, classify_env, classify_git, classify_grep,
    find_clustered_script_flag, short_flag_ends_with,
};
use super::shell_lexer::{ParsedShell, ShellWord};

pub(super) fn cmd_base_lower(tok: &str) -> String {
    tok.rsplit(['/', '\\']).next().unwrap_or(tok).to_ascii_lowercase()
}

pub(super) fn is_shell_interpreter(b: &str) -> bool {
    matches!(b, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish")
}

pub(super) fn is_python_cmd(b: &str) -> bool {
    matches!(b, "python" | "python3") || b.starts_with("python3.")
}

pub(super) fn is_inline_code_interpreter(b: &str) -> bool {
    is_python_cmd(b)
        || matches!(b, "node" | "nodejs" | "ruby" | "perl" | "bun" | "deno" | "php" | "osascript")
}

pub(super) fn is_bypass_interpreter(b: &str) -> bool {
    is_shell_interpreter(b) || is_inline_code_interpreter(b) || matches!(b, "eval" | "xargs")
}

pub(super) fn is_awk_cmd(b: &str) -> bool {
    matches!(b, "awk" | "gawk" | "mawk" | "nawk")
}

pub(super) fn is_sed_cmd(b: &str) -> bool {
    matches!(b, "sed" | "gsed")
}

pub(super) fn is_grep_cmd(b: &str) -> bool {
    matches!(b, "grep" | "egrep" | "fgrep" | "rg")
}

pub(super) fn is_null_device(tok: &str) -> bool {
    matches!(tok, "/dev/null" | "/dev/stdout" | "/dev/stderr")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArgRole<'a> {
    ShellCommand(&'a str),
    EvalPart(&'a str),
    InlineScript { code: &'a str, raw: Option<&'a str>, recurse_shell: bool },
    PatternOperand,
    MessageOrDelimOperand,
    FlagOnly,
    Operand,
}

#[derive(Debug, Default, Clone)]
pub(super) struct CmdMeta {
    pub(super) cmd_base: Option<String>,
    pub(super) is_piped: bool,
    pub(super) pipe_has_interpreter: bool,
    pub(super) pipe_has_shell_interp: bool,
    pub(super) has_file_redir: bool,
    pub(super) has_heredoc: bool,
}

pub(super) fn summarize_commands(parsed: &ParsedShell) -> Vec<CmdMeta> {
    let max_cmd = parsed
        .words
        .iter()
        .map(|w| w.cmd_idx)
        .chain(parsed.heredoc_bodies.iter().map(|h| h.cmd_idx))
        .max()
        .map_or(0, |m| m + 1);
    let max_pg = parsed.words.iter().map(|w| w.pipe_group).max().map_or(0, |m| m + 1);
    let mut meta = vec![CmdMeta::default(); max_cmd];
    let (mut pg_min, mut pg_max) = (vec![usize::MAX; max_pg], vec![0; max_pg]);
    let (mut pg_interp, mut pg_shell) = (vec![false; max_pg], vec![false; max_pg]);

    for w in &parsed.words {
        let pg = w.pipe_group;
        pg_min[pg] = pg_min[pg].min(w.cmd_idx);
        pg_max[pg] = pg_max[pg].max(w.cmd_idx);
        if w.is_cmd_pos {
            let base = cmd_base_lower(&w.assembled);
            if is_shell_interpreter(&base) {
                pg_shell[pg] = true;
            }
            if is_bypass_interpreter(&base) || is_awk_cmd(&base) || is_sed_cmd(&base) {
                pg_interp[pg] = true;
            }
            meta[w.cmd_idx].cmd_base = Some(base);
        }
        if w.is_redir_target && !w.is_fd_dup && !is_null_device(&w.assembled) {
            meta[w.cmd_idx].has_file_redir = true;
        }
    }
    for hd in &parsed.heredoc_bodies {
        if let Some(m) = meta.get_mut(hd.cmd_idx) {
            m.has_heredoc = true;
        }
    }
    for w in &parsed.words {
        let pg = w.pipe_group;
        meta[w.cmd_idx].is_piped |= pg_min[pg] < pg_max[pg];
        meta[w.cmd_idx].pipe_has_interpreter |= pg_interp[pg];
        meta[w.cmd_idx].pipe_has_shell_interp |= pg_shell[pg];
    }
    meta
}

#[derive(Debug, Default)]
pub(super) struct CommandCursor {
    pub(super) current_cmd_idx: usize,
    pub(super) eval_args: Vec<String>,
    st: CmdState,
}

impl CommandCursor {
    pub(super) fn new() -> Self {
        Self { current_cmd_idx: usize::MAX, ..Self::default() }
    }

    pub(super) fn reset_command_state(&mut self) {
        self.st = CmdState::default();
    }

    pub(super) fn active_cmd(&self) -> Option<&str> {
        self.st.active_cmd.as_deref()
    }

    pub(super) fn cd_targets_home(&self) -> bool {
        self.st.active_cmd.as_deref() == Some("cd") && (!self.st.cd_saw_op || self.st.cd_to_home)
    }

    pub(super) fn enter_cmd_pos(&mut self, base_low: String) {
        self.st = CmdState { active_cmd: Some(base_low), ..CmdState::default() };
    }

    pub(super) fn is_read_only_safe(&self, meta: &CmdMeta) -> bool {
        if meta.has_file_redir || meta.has_heredoc || self.st.unsafe_ro_flag {
            return false;
        }
        match self.st.active_cmd.as_deref() {
            Some("ls" | "cat" | "head" | "tail" | "wc" | "stat" | "file" | "rg" | "grep" | "egrep" | "fgrep") => true,
            Some("git") => matches!(
                self.st.git_sub.as_deref(),
                Some("status" | "diff" | "log" | "show" | "grep" | "ls-files" | "rev-parse" | "describe" | "blame")
            ),
            _ => false,
        }
    }

    pub(super) fn classify_arg<'a>(&mut self, word: &'a ShellWord, meta: &CmdMeta, in_subst: bool) -> ArgRole<'a> {
        let Some(cmd) = self.st.active_cmd.clone() else { return ArgRole::Operand };
        let tok = word.assembled.as_str();
        if cmd == "env" { return classify_env(&mut self.st, tok); }
        if is_shell_interpreter(&cmd) { return self.classify_shell(tok); }
        if cmd == "eval" {
            if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; return ArgRole::FlagOnly; }
            self.eval_args.push(tok.to_string());
            return ArgRole::EvalPart(tok);
        }
        if is_inline_code_interpreter(&cmd) { return self.classify_inline(&cmd, word); }
        if is_awk_cmd(&cmd) || is_sed_cmd(&cmd) { return self.classify_awk_sed(&cmd, word); }
        if is_grep_cmd(&cmd) { return classify_grep(&mut self.st, &cmd, tok); }
        if cmd == "git" { return classify_git(&mut self.st, tok); }
        if matches!(cmd.as_str(), "echo" | "printf") {
            return if !meta.is_piped && !meta.has_file_redir && !in_subst && !word.had_cmd_subst {
                ArgRole::MessageOrDelimOperand
            } else { ArgRole::Operand };
        }
        if cmd == "tr" { return ArgRole::MessageOrDelimOperand; }
        if cmd == "cut" { return classify_cut(&mut self.st, tok); }
        if cmd == "cd" && !tok.starts_with('-') {
            self.st.cd_saw_op = true;
            let low = tok.to_ascii_lowercase();
            if tok == "~" || tok.starts_with("~/") || low == "$home" || low.starts_with("$home/")
                || low.starts_with("${home")
            {
                self.st.cd_to_home = true;
            }
        }
        ArgRole::Operand
    }

    fn classify_shell<'a>(&mut self, tok: &'a str) -> ArgRole<'a> {
        if self.st.expect_sh_opt { self.st.expect_sh_opt = false; return ArgRole::FlagOnly; }
        if !self.st.saw_dd {
            if tok == "--" { self.st.saw_dd = true; return ArgRole::FlagOnly; }
            if matches!(tok, "-o" | "+o") { self.st.expect_sh_opt = true; return ArgRole::FlagOnly; }
            if tok.starts_with('-') && tok.len() >= 2 && !tok.starts_with("--") {
                if tok == "-c" || (tok.as_bytes()[1..].iter().all(u8::is_ascii_alphabetic) && tok[1..].contains('c')) {
                    self.st.saw_sh_c = true;
                    return ArgRole::FlagOnly;
                }
                if let Some(rest) = tok.strip_prefix("-c") && !rest.is_empty() {
                    self.st.sh_c_done = true;
                    return ArgRole::ShellCommand(rest);
                }
                return ArgRole::FlagOnly;
            }
            if tok.starts_with('+') && tok.len() >= 2 { return ArgRole::FlagOnly; }
        }
        if self.st.saw_sh_c && !self.st.sh_c_done {
            self.st.sh_c_done = true;
            return ArgRole::ShellCommand(tok);
        }
        ArgRole::Operand
    }

    fn classify_inline<'a>(&mut self, cmd: &str, word: &'a ShellWord) -> ArgRole<'a> {
        let tok = word.assembled.as_str();
        if self.st.expect_script {
            self.st.expect_script = false;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: true };
        }
        if cmd == "deno" {
            if !self.st.deno_eval {
                if tok == "eval" { self.st.deno_eval = true; return ArgRole::FlagOnly; }
                return ArgRole::Operand;
            }
            if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; return ArgRole::FlagOnly; }
            if !self.st.saw_dd && tok.starts_with('-') { return ArgRole::FlagOnly; }
            self.st.deno_eval = false;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: true };
        }
        if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; return ArgRole::FlagOnly; }
        if !self.st.saw_dd {
            if matches!(cmd, "node" | "nodejs" | "bun") {
                if matches!(tok, "--eval" | "--print") { self.st.expect_script = true; return ArgRole::FlagOnly; }
                if let Some(code) = tok.strip_prefix("--eval=").or_else(|| tok.strip_prefix("--print=")) {
                    return ArgRole::InlineScript { code, raw: None, recurse_shell: true };
                }
            } else if cmd == "php" {
                if tok == "--run" { self.st.expect_script = true; return ArgRole::FlagOnly; }
                if let Some(code) = tok.strip_prefix("--run=") {
                    return ArgRole::InlineScript { code, raw: None, recurse_shell: true };
                }
            }
            let flags: &[u8] = if is_python_cmd(cmd) { b"c" }
                else if matches!(cmd, "node" | "nodejs" | "bun") { b"ep" }
                else if cmd == "perl" { b"eE" }
                else if cmd == "php" { b"r" }
                else { b"e" };
            match find_clustered_script_flag(tok, flags) {
                ClusteredFlag::ExpectNext => { self.st.expect_script = true; return ArgRole::FlagOnly; }
                ClusteredFlag::Inline(code) => return ArgRole::InlineScript { code, raw: None, recurse_shell: true },
                ClusteredFlag::None => {}
            }
        }
        ArgRole::Operand
    }

    fn classify_awk_sed<'a>(&mut self, cmd: &str, word: &'a ShellWord) -> ArgRole<'a> {
        let tok = word.assembled.as_str();
        if self.st.expect_script {
            self.st.expect_script = false;
            self.st.awk_sed_script = true;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: false };
        }
        if self.st.awk_sed_opt {
            self.st.awk_sed_opt = false;
            let delim = std::mem::take(&mut self.st.awk_sed_delim);
            return if delim { ArgRole::MessageOrDelimOperand } else { ArgRole::Operand };
        }
        if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; self.st.sed_dash_i = false; return ArgRole::FlagOnly; }
        if !self.st.saw_dd && tok.starts_with("--") {
            self.st.sed_dash_i = false;
            if (is_sed_cmd(cmd) && tok == "--expression") || (is_awk_cmd(cmd) && tok == "--source") {
                self.st.expect_script = true; return ArgRole::FlagOnly;
            }
            if let Some(code) = is_sed_cmd(cmd).then(|| tok.strip_prefix("--expression=")).flatten()
                .or_else(|| is_awk_cmd(cmd).then(|| tok.strip_prefix("--source=")).flatten())
            {
                self.st.awk_sed_script = true;
                return ArgRole::InlineScript { code, raw: None, recurse_shell: false };
            }
            if tok == "--file" || (is_awk_cmd(cmd) && tok == "--exec") {
                self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly;
            }
            if tok.starts_with("--file=") || (is_awk_cmd(cmd) && tok.starts_with("--exec=")) {
                self.st.awk_sed_script = true; return ArgRole::Operand;
            }
            if is_sed_cmd(cmd) && tok == "--line-length" {
                self.st.awk_sed_opt = true; return ArgRole::FlagOnly;
            }
            if is_awk_cmd(cmd) {
                if tok == "--field-separator" { self.st.awk_sed_opt = true; self.st.awk_sed_delim = true; return ArgRole::FlagOnly; }
                if tok.starts_with("--field-separator=") { return ArgRole::MessageOrDelimOperand; }
                if matches!(tok, "--assign" | "--include" | "--load") { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            }
            return ArgRole::Operand;
        }
        if !self.st.saw_dd && tok.starts_with('-') && tok.len() >= 2 {
            self.st.sed_dash_i = is_sed_cmd(cmd) && tok == "-i";
            let rest = &tok[1..];
            if is_sed_cmd(cmd) && short_flag_ends_with(tok, b"l") {
                self.st.awk_sed_opt = true; return ArgRole::FlagOnly;
            }
            if is_awk_cmd(cmd) {
                if rest == "F" { self.st.awk_sed_opt = true; self.st.awk_sed_delim = true; return ArgRole::FlagOnly; }
                if rest.starts_with('F') { return ArgRole::MessageOrDelimOperand; }
                if rest == "E" { self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
                if rest.starts_with('E') { self.st.awk_sed_script = true; return ArgRole::Operand; }
                if matches!(rest, "v" | "i" | "l") { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            }
            match find_clustered_script_flag(tok, b"e") {
                ClusteredFlag::ExpectNext => { self.st.expect_script = true; return ArgRole::FlagOnly; }
                ClusteredFlag::Inline(code) => { self.st.awk_sed_script = true; return ArgRole::InlineScript { code, raw: None, recurse_shell: false }; }
                ClusteredFlag::None => {}
            }
            if short_flag_ends_with(tok, b"f") { self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            if rest.starts_with('f') { self.st.awk_sed_script = true; }
            return ArgRole::Operand;
        }
        if self.st.sed_dash_i {
            self.st.sed_dash_i = false;
            if tok.is_empty() || (tok.starts_with('.') && !tok.contains('/') && !tok.chars().any(char::is_whitespace)) {
                return ArgRole::FlagOnly;
            }
        }
        if !self.st.awk_sed_script {
            self.st.awk_sed_script = true;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: false };
        }
        ArgRole::Operand
    }
}
