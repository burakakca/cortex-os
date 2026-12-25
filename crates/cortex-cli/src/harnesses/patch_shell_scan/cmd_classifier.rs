//! Unified per-command argument classifier (`CommandCursor` + `ArgRole`) shared across
//! governance-bypass scanning and shell target/suppression/`$HOME` scanning.

#![forbid(unsafe_code)]

use super::cmd_flag_rules::{
    ClusteredFlag, CmdState, classify_cut, classify_env, classify_find, classify_flock_script,
    classify_git, classify_grep, classify_inline, detect_unsafe_ro_indirect_flag,
    evaluate_sed_command_ro_safe, find_clustered_script_flag, short_flag_ends_with,
    targets_git_or_git_cortex_dir,
};
use super::powershell::{
    is_known_pwsh_slash_flag, is_powershell_bin, is_powershell_file_value_flag,
    is_powershell_value_flag, strip_powershell_flag_prefix,
};
use super::shell_lexer::{ParsedShell, ShellWord};
use super::shell_quotes::{is_long_abbrev, strip_long_abbrev_eq};

pub(super) fn cmd_base_lower(tok: &str) -> String {
    tok.rsplit(['/', '\\']).next().unwrap_or(tok).to_ascii_lowercase()
}

pub(super) fn is_shell_interpreter(b: &str) -> bool {
    matches!(
        b,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish"
            | "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe"
    )
}

pub(super) fn is_python_cmd(b: &str) -> bool {
    matches!(b, "python" | "python3") || b.starts_with("python3.")
}

pub(super) fn is_inline_code_interpreter(b: &str) -> bool {
    is_python_cmd(b)
        || matches!(b, "node" | "nodejs" | "ruby" | "perl" | "bun" | "deno" | "php" | "osascript")
}

pub(super) fn is_bypass_interpreter(b: &str) -> bool {
    is_shell_interpreter(b)
        || is_inline_code_interpreter(b)
        || matches!(
            b,
            "eval" | "xargs" | "iex" | "invoke-expression" | "invoke-command" | "icm"
                | "start-process" | "saps" | "start"
        )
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
    InlineScript { code: &'a str, raw: Option<&'a str>, recurse_shell: bool, is_sed: bool },
    PatternOperand,
    MessageOrDelimOperand,
    FlagOnly,
    Operand,
}

/// Extract shell commands executed by GNU `sed` `e` commands (`[addr]e <cmd>`) or substitution
/// `s<d>...<d><repl><d>[flags]e` (`#34`).
pub(super) fn extract_sed_exec_commands(script: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    for line in script.split('\n') {
        let mut rest = line.trim();
        while !rest.is_empty() {
            // Skip optional address prefixes: digits, `,`, `$`, `!`, `+`, `~`, spaces, or `/regex/`.
            let bytes = rest.as_bytes();
            let mut idx = 0usize;
            while idx < bytes.len() {
                match bytes[idx] {
                    b'0'..=b'9' | b',' | b'$' | b'!' | b'+' | b'~' | b' ' | b'\t' | b';' => idx += 1,
                    b'/' => {
                        idx += 1;
                        while idx < bytes.len() {
                            if bytes[idx] == b'\\' && idx + 1 < bytes.len() { idx += 2; }
                            else if bytes[idx] == b'/' { idx += 1; break; }
                            else { idx += 1; }
                        }
                    }
                    b'\\' if idx + 1 < bytes.len() => {
                        let delim = bytes[idx + 1];
                        idx += 2;
                        while idx < bytes.len() {
                            if bytes[idx] == b'\\' && idx + 1 < bytes.len() { idx += 2; }
                            else if bytes[idx] == delim { idx += 1; break; }
                            else { idx += 1; }
                        }
                    }
                    _ => break,
                }
            }
            let tail = &rest[idx..];
            if tail.is_empty() { break; }
            if let Some(after_e) = tail.strip_prefix('e')
                && after_e.starts_with([' ', '\t'])
            {
                let cmd = after_e.trim();
                if !cmd.is_empty() {
                    cmds.push(cmd.to_string());
                }
                break;
            }
            if let Some(after_s) = tail.strip_prefix('s')
                && let Some(delim) = after_s.chars().next()
                && !delim.is_ascii_alphanumeric()
                && !delim.is_ascii_whitespace()
            {
                let dlen = delim.len_utf8();
                let mut parts = Vec::new();
                let mut cur = &after_s[dlen..];
                for _ in 0..2 {
                    let mut p = 0usize;
                    let cb = cur.as_bytes();
                    while p < cb.len() {
                        if cb[p] == b'\\' && p + 1 < cb.len() { p += 2; }
                        else if cur[p..].starts_with(delim) { break; }
                        else { p += cur[p..].chars().next().map_or(1, char::len_utf8); }
                    }
                    parts.push(&cur[..p]);
                    if p + dlen <= cur.len() && cur[p..].starts_with(delim) {
                        cur = &cur[p + dlen..];
                    } else {
                        cur = "";
                        break;
                    }
                }
                let flags_end = cur.find(|c: char| c == ';' || c == '\n' || c.is_ascii_whitespace()).unwrap_or(cur.len());
                let flags = &cur[..flags_end];
                if flags.contains('e') && parts.len() == 2 && !parts[1].trim().is_empty() {
                    cmds.push(parts[1].trim().to_string());
                }
                rest = cur.get(flags_end..).unwrap_or("").trim_start_matches([';', ' ', '\t']);
                continue;
            }
            if let Some(semi) = tail.find(';') {
                rest = tail[semi + 1..].trim();
            } else {
                break;
            }
        }
    }
    cmds
}

#[derive(Debug, Default, Clone)]
pub(super) struct CmdMeta {
    pub(super) cmd_base: Option<String>,
    pub(super) is_piped: bool,
    pub(super) pipe_has_interpreter: bool,
    pub(super) pipe_has_non_sed_interp: bool,
    pub(super) pipe_has_shell_interp: bool,
    pub(super) pipe_has_inline_interp: bool,
    pub(super) pipe_has_reader_or_xargs: bool,
    pub(super) has_file_redir: bool,
    pub(super) has_custom_fd_dup: bool,
    pub(super) has_heredoc: bool,
    pub(super) has_find_exec: bool,
    pub(super) has_find_unsafe_ro_flag: bool,
    pub(super) has_find_symlink_follow: bool,
    pub(super) sed_ro_safe: bool,
    pub(super) unsafe_ro_indirect_flag: Option<&'static str>,
    pub(super) in_proc_subst: bool,
    pub(super) has_proc_subst_arg: bool,
    pub(super) is_link_op: bool,
}

/// Return `true` iff `tok` is a numeric FD-dup target other than standard stdout (`1`) or
/// stderr (`2`) (e.g., `>&3`, `>&4`, `>&3-`), which may feed a persistent `exec 3> >(bash)` fd.
pub(super) fn is_non_stdio_fd_dup(tok: &str) -> bool {
    if tok == "-" {
        return false;
    }
    let core = tok.strip_suffix('-').unwrap_or(tok);
    !core.is_empty()
        && core.bytes().all(|b| b.is_ascii_digit())
        && !matches!(core, "1" | "2")
}

fn is_shell_or_source_cmd(b: &str) -> bool {
    is_shell_interpreter(b) || matches!(b, "source" | "." | "eval")
}

fn is_file_reader_or_exec_pipe_cmd(b: &str) -> bool {
    is_bypass_interpreter(b)
        || is_awk_cmd(b)
        || is_sed_cmd(b)
        || matches!(
            b,
            "cat" | "less" | "more" | "grep" | "egrep" | "fgrep" | "rg"
                | "tar" | "zip" | "cp" | "mv" | "rm" | "curl" | "base64" | "xxd" | "od"
                | "hexdump" | "strings" | "tee" | "dd" | "cpio" | "pax" | "rsync" | "parallel"
        )
}

fn is_cp_link_flag(tok: &str) -> bool {
    if tok == "--link" || is_long_abbrev(tok, "--symbolic-link", 3) {
        return true;
    }
    if tok.starts_with('-') && !tok.starts_with("--") && tok.len() >= 2 {
        return tok.as_bytes()[1..].iter().any(|&b| matches!(b, b's' | b'l'));
    }
    false
}

struct PipeGroupFlags {
    min: Vec<usize>,
    max: Vec<usize>,
    interp: Vec<bool>,
    non_sed_interp: Vec<bool>,
    shell: Vec<bool>,
    inline: Vec<bool>,
    piped: Vec<bool>,
    reader: Vec<bool>,
}

impl PipeGroupFlags {
    fn new(max_pg: usize) -> Self {
        Self {
            min: vec![usize::MAX; max_pg],
            max: vec![0; max_pg],
            interp: vec![false; max_pg],
            non_sed_interp: vec![false; max_pg],
            shell: vec![false; max_pg],
            inline: vec![false; max_pg],
            piped: vec![false; max_pg],
            reader: vec![false; max_pg],
        }
    }

    fn mark_cmd(&mut self, pg: usize, base: &str, include_source: bool) {
        if is_shell_or_source_cmd(base) {
            self.shell[pg] = true;
        }
        if is_inline_code_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) {
            self.inline[pg] = true;
        }
        if is_bypass_interpreter(base)
            || is_awk_cmd(base)
            || (include_source && matches!(base, "source" | "."))
        {
            self.non_sed_interp[pg] = true;
            self.interp[pg] = true;
        } else if is_sed_cmd(base) {
            self.interp[pg] = true;
        }
        if is_file_reader_or_exec_pipe_cmd(base) {
            self.reader[pg] = true;
        }
    }
}

fn record_cmd_arg_flags(meta: &mut CmdMeta, tok: &str, cp_saw_dd: &mut bool) {
    if meta.cmd_base.as_deref() == Some("cp") && !*cp_saw_dd {
        if tok == "--" {
            *cp_saw_dd = true;
        } else if is_cp_link_flag(tok) {
            meta.is_link_op = true;
        }
    } else if meta.cmd_base.as_deref() == Some("find") {
        let low = tok.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete" | "-fls"
                | "-fprint" | "-fprint0" | "-fprintf"
        ) || low.starts_with("-exec")
            || low.starts_with("-ok")
            || low.starts_with("-fprint")
        {
            meta.has_find_exec = true;
        }
        if matches!(tok, "-L" | "-H") || low == "-follow" {
            meta.has_find_symlink_follow = true;
            meta.has_find_unsafe_ro_flag = true;
        } else if low == "-files0-from" || low.starts_with("-files0-from=") {
            meta.has_find_unsafe_ro_flag = true;
        }
    }
}

fn propagate_group_edges(parsed: &ParsedShell, meta: &mut [CmdMeta], pgf: &mut PipeGroupFlags) {
    for edge in &parsed.group_edges {
        if let Some(src_pg) = edge.piped_from_pipe_group {
            pgf.piped[src_pg] = true;
            for ci in edge.start_cmd_idx..=edge.end_cmd_idx {
                if let Some(base) = meta.get(ci).and_then(|m| m.cmd_base.as_deref()) {
                    pgf.mark_cmd(src_pg, base, false);
                }
            }
        }
        if let Some(dst_pg) = edge.piped_to_pipe_group {
            pgf.piped[dst_pg] = true;
        }
    }
    for w in &parsed.words {
        let pg = w.pipe_group;
        let piped = pgf.piped[pg] || pgf.min[pg] < pgf.max[pg];
        meta[w.cmd_idx].is_piped |= piped;
        meta[w.cmd_idx].pipe_has_interpreter |= pgf.interp[pg];
        meta[w.cmd_idx].pipe_has_non_sed_interp |= pgf.non_sed_interp[pg];
        meta[w.cmd_idx].pipe_has_shell_interp |= pgf.shell[pg];
        meta[w.cmd_idx].pipe_has_inline_interp |= pgf.inline[pg];
        if piped && pgf.reader[pg] {
            meta[w.cmd_idx].pipe_has_reader_or_xargs = true;
        }
    }
    for edge in &parsed.group_edges {
        let post_redir = meta.get(edge.post_group_cmd_idx).is_some_and(|m| m.has_file_redir);
        let post_hd = meta.get(edge.post_group_cmd_idx).is_some_and(|m| m.has_heredoc);
        let (has_pipe, p_interp, p_non_sed, p_shell, p_inline, p_reader) = match edge.piped_to_pipe_group {
            Some(pg) => (true, pgf.interp[pg], pgf.non_sed_interp[pg], pgf.shell[pg], pgf.inline[pg], pgf.reader[pg]),
            None => (false, false, false, false, false, false),
        };
        let (mut grp_shell, mut grp_interp, mut grp_inline) = (false, false, false);
        for ci in edge.start_cmd_idx..=edge.end_cmd_idx {
            if let Some(m) = meta.get_mut(ci) {
                if let Some(base) = m.cmd_base.as_deref() {
                    if is_shell_or_source_cmd(base) { grp_shell = true; }
                    if is_inline_code_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) { grp_inline = true; }
                    if is_bypass_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) { grp_interp = true; }
                }
                m.has_file_redir |= post_redir;
                m.has_heredoc |= post_hd;
                m.is_piped |= has_pipe;
                m.pipe_has_interpreter |= p_interp;
                m.pipe_has_non_sed_interp |= p_non_sed;
                m.pipe_has_shell_interp |= p_shell;
                m.pipe_has_inline_interp |= p_inline;
                m.pipe_has_reader_or_xargs |= p_reader;
            }
        }
        if post_hd && let Some(pm) = meta.get_mut(edge.post_group_cmd_idx) {
            pm.pipe_has_shell_interp |= grp_shell;
            pm.pipe_has_interpreter |= grp_interp;
            pm.pipe_has_inline_interp |= grp_inline;
        }
    }
}

fn propagate_proc_subst_and_exec_taint(parsed: &ParsedShell, meta: &mut [CmdMeta]) {
    let ps_passes = parsed.proc_subst_edges.len().clamp(1, 8);
    for _ in 0..ps_passes {
        for edge in &parsed.proc_subst_edges {
            if edge.is_output {
                let (mut inner_shell, mut inner_inline, mut inner_interp) = (false, false, false);
                for ci in edge.start_cmd_idx..=edge.end_cmd_idx {
                    if let Some(m) = meta.get_mut(ci) {
                        m.in_proc_subst = true;
                        let base = m.cmd_base.as_deref().unwrap_or("");
                        inner_shell |= is_shell_or_source_cmd(base) || m.pipe_has_shell_interp;
                        inner_inline |= is_inline_code_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) || m.pipe_has_inline_interp;
                        inner_interp |= is_bypass_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) || m.pipe_has_interpreter;
                    }
                }
                if let Some(outer) = meta.get_mut(edge.outer_cmd_idx) {
                    outer.has_proc_subst_arg = true;
                    outer.is_piped = true;
                    outer.pipe_has_shell_interp |= inner_shell;
                    outer.pipe_has_inline_interp |= inner_inline;
                    outer.pipe_has_interpreter |= inner_interp || inner_shell || inner_inline;
                }
            } else {
                let (outer_shell, outer_inline, outer_interp) = meta.get(edge.outer_cmd_idx).map_or((false, false, false), |om| {
                    let base = om.cmd_base.as_deref().unwrap_or("");
                    let sh = is_shell_or_source_cmd(base) || om.pipe_has_shell_interp;
                    let inl = is_inline_code_interpreter(base) || is_awk_cmd(base) || is_sed_cmd(base) || om.pipe_has_inline_interp;
                    let intp = sh || inl || is_bypass_interpreter(base) || om.pipe_has_interpreter;
                    (sh, inl, intp)
                });
                if let Some(outer) = meta.get_mut(edge.outer_cmd_idx) {
                    outer.has_proc_subst_arg = true;
                }
                for ci in edge.start_cmd_idx..=edge.end_cmd_idx {
                    if let Some(m) = meta.get_mut(ci) {
                        m.in_proc_subst = true;
                        m.pipe_has_shell_interp |= outer_shell;
                        m.pipe_has_inline_interp |= outer_inline;
                        m.pipe_has_interpreter |= outer_interp;
                    }
                }
            }
        }
    }
    // Propagate `exec 3> >(bash)` / `exec > >(sh)` persistent FD interpreter taint to subsequent commands.
    let (mut exec_shell, mut exec_inline, mut exec_interp) = (false, false, false);
    for m in meta.iter_mut() {
        if m.cmd_base.as_deref() == Some("exec") && m.has_proc_subst_arg && m.pipe_has_interpreter {
            exec_shell |= m.pipe_has_shell_interp;
            exec_inline |= m.pipe_has_inline_interp;
            exec_interp |= m.pipe_has_interpreter;
        } else if exec_interp {
            m.pipe_has_interpreter |= exec_interp;
            m.pipe_has_non_sed_interp |= exec_interp;
            m.pipe_has_shell_interp |= exec_shell;
            m.pipe_has_inline_interp |= exec_inline;
            m.has_file_redir = true;
        }
    }
}

pub(super) fn summarize_commands(parsed: &ParsedShell) -> Vec<CmdMeta> {
    let max_cmd = parsed
        .words
        .iter()
        .map(|w| w.cmd_idx)
        .chain(parsed.heredoc_bodies.iter().map(|h| h.cmd_idx))
        .chain(parsed.group_edges.iter().map(|e| e.post_group_cmd_idx.max(e.end_cmd_idx)))
        .chain(parsed.proc_subst_edges.iter().map(|e| e.outer_cmd_idx.max(e.end_cmd_idx)))
        .max()
        .map_or(0, |m| m + 1);
    let max_pg = parsed
        .words
        .iter()
        .map(|w| w.pipe_group)
        .chain(parsed.group_edges.iter().filter_map(|e| e.piped_to_pipe_group))
        .chain(parsed.group_edges.iter().filter_map(|e| e.piped_from_pipe_group))
        .max()
        .map_or(0, |m| m + 1);
    let mut meta = vec![CmdMeta::default(); max_cmd];
    let mut cmd_args: Vec<Vec<&ShellWord>> = vec![Vec::new(); max_cmd];
    let mut cp_saw_dd = vec![false; max_cmd];
    let mut pgf = PipeGroupFlags::new(max_pg);

    for w in &parsed.words {
        let pg = w.pipe_group;
        pgf.min[pg] = pgf.min[pg].min(w.cmd_idx);
        pgf.max[pg] = pgf.max[pg].max(w.cmd_idx);
        meta[w.cmd_idx].in_proc_subst |= w.in_proc_subst;
        meta[w.cmd_idx].has_proc_subst_arg |= w.has_proc_subst_arg;
        if w.is_cmd_pos {
            let base = cmd_base_lower(&w.assembled);
            pgf.mark_cmd(pg, &base, true);
            if matches!(base.as_str(), "ln" | "link") {
                meta[w.cmd_idx].is_link_op = true;
            }
            cmd_args[w.cmd_idx].clear();
            meta[w.cmd_idx].cmd_base = Some(base);
        } else if !w.is_redir_target && !w.is_fd_dup && !w.is_env_assign && !w.is_herestring_operand {
            cmd_args[w.cmd_idx].push(w);
            record_cmd_arg_flags(&mut meta[w.cmd_idx], &w.assembled, &mut cp_saw_dd[w.cmd_idx]);
        }
        if w.is_redir_target && !is_null_device(&w.assembled) {
            if !w.is_fd_dup {
                meta[w.cmd_idx].has_file_redir = true;
            } else if is_non_stdio_fd_dup(&w.assembled) {
                meta[w.cmd_idx].has_file_redir = true;
                meta[w.cmd_idx].has_custom_fd_dup = true;
            }
        }
    }
    for (ci, m) in meta.iter_mut().enumerate() {
        if let Some(base) = m.cmd_base.as_deref() {
            if is_sed_cmd(base) {
                m.sed_ro_safe = evaluate_sed_command_ro_safe(&cmd_args[ci]);
            }
            m.unsafe_ro_indirect_flag = detect_unsafe_ro_indirect_flag(base, &cmd_args[ci]);
        }
    }
    for hd in &parsed.heredoc_bodies {
        if let Some(m) = meta.get_mut(hd.cmd_idx) { m.has_heredoc = true; }
    }
    propagate_group_edges(parsed, &mut meta, &mut pgf);
    propagate_proc_subst_and_exec_taint(parsed, &mut meta);
    meta
}

#[derive(Debug)]
pub(super) struct CommandCursor {
    pub(super) current_cmd_idx: usize,
    pub(super) eval_args: Vec<String>,
    pub(super) pwsh_cmd_args: Vec<String>,
    pub(super) shadow_args: Vec<String>,
    expect_ps_file: bool,
    st: CmdState,
}

impl CommandCursor {
    pub(super) fn new() -> Self {
        Self {
            current_cmd_idx: usize::MAX,
            eval_args: Vec::new(),
            pwsh_cmd_args: Vec::new(),
            shadow_args: Vec::new(),
            expect_ps_file: false,
            st: CmdState::default(),
        }
    }

    pub(super) fn reset_command_state(&mut self) {
        self.expect_ps_file = false;
        self.st = CmdState::default();
    }

    pub(super) fn active_cmd(&self) -> Option<&str> {
        self.st.active_cmd.as_deref()
    }

    pub(super) fn is_active_shadowed(&self, shadowed: &[String], eval_tainted: bool) -> bool {
        eval_tainted
            || self
                .st
                .active_cmd
                .as_deref()
                .is_some_and(|c| shadowed.iter().any(|s| s == c))
    }

    pub(super) fn is_recursive_grep(&self) -> bool {
        self.st.active_cmd.as_deref() == Some("rg")
            || (self.st.active_cmd.as_deref().is_some_and(is_grep_cmd) && self.st.grep_recursive)
    }

    /// Return `true` iff the active read-only command performs directory/recursive inspection
    /// targeting `.git` or `.git/cortex` (`ADR-0020` §1–§2: denies `rg`, recursive `grep`, `find`,
    /// and `ls` on `.git` / `.git/cortex` while keeping `cat .git/HEAD` allowed).
    pub(super) fn denies_git_dir_inspection(&self, tok: &str) -> bool {
        targets_git_or_git_cortex_dir(tok)
            && (self.is_recursive_grep()
                || self.st.active_cmd.as_deref() == Some("ls")
                || (self.st.active_cmd.as_deref() == Some("find") && !self.st.find_seen_expr))
    }

    pub(super) fn is_unrestricted_rg(&self) -> bool {
        self.st.active_cmd.as_deref() == Some("rg") && self.st.grep_unrestricted_or_hidden
    }

    pub(super) fn cd_targets_home(&self) -> bool {
        self.st.active_cmd.as_deref() == Some("cd") && (!self.st.cd_saw_op || self.st.cd_to_home)
    }

    pub(super) fn enter_cmd_pos(&mut self, base_low: String) {
        self.expect_ps_file = false;
        self.st = CmdState { active_cmd: Some(base_low), ..CmdState::default() };
    }

    pub(super) fn is_read_only_safe(&self, meta: &CmdMeta, shadowed: &[String], eval_tainted: bool) -> bool {
        if meta.has_file_redir
            || meta.has_heredoc
            || self.st.unsafe_ro_flag
            || meta.unsafe_ro_indirect_flag.is_some()
            || self.is_active_shadowed(shadowed, eval_tainted)
        {
            return false;
        }
        if let Some("sed" | "gsed") = self.st.active_cmd.as_deref() {
            return meta.sed_ro_safe
                && !meta.pipe_has_non_sed_interp
                && !meta.in_proc_subst
                && !meta.has_proc_subst_arg;
        }
        if meta.pipe_has_interpreter {
            return false;
        }
        match self.st.active_cmd.as_deref() {
            Some(
                "ls" | "cat" | "head" | "tail" | "wc" | "stat" | "file" | "rg" | "grep" | "egrep"
                | "fgrep" | "shasum" | "sha256sum" | "sha512sum" | "sha1sum" | "md5" | "md5sum"
                | "b3sum" | "cksum" | "diff" | "cmp" | "comm" | "test" | "[" | "[[" | "readlink"
                | "realpath",
            ) => true,
            Some("find") => {
                !meta.has_find_exec
                    && !meta.has_find_unsafe_ro_flag
                    && !meta.pipe_has_reader_or_xargs
            }
            Some("git" | "git.exe") => matches!(
                self.st.git_sub.as_deref(),
                Some("status" | "diff" | "log" | "show" | "grep" | "ls-files" | "rev-parse" | "describe" | "blame")
            ),
            _ => false,
        }
    }

    pub(super) fn classify_arg<'a>(
        &mut self,
        word: &'a ShellWord,
        meta: &CmdMeta,
        in_subst: bool,
        shadowed: &[String],
        eval_tainted: bool,
    ) -> ArgRole<'a> {
        let Some(cmd) = self.st.active_cmd.clone() else { return ArgRole::Operand };
        let tok = word.assembled.as_str();
        let role = if cmd == "env" {
            classify_env(&mut self.st, tok)
        } else if matches!(cmd.as_str(), "flock" | "script") {
            classify_flock_script(&mut self.st, tok)
        } else if is_shell_interpreter(&cmd) {
            self.classify_shell(&cmd, tok)
        } else if cmd == "eval" {
            if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; ArgRole::FlagOnly }
            else { self.eval_args.push(tok.to_string()); ArgRole::EvalPart(tok) }
        } else if is_inline_code_interpreter(&cmd) {
            classify_inline(&mut self.st, &cmd, word)
        } else if is_awk_cmd(&cmd) || is_sed_cmd(&cmd) {
            self.classify_awk_sed(&cmd, word)
        } else if is_grep_cmd(&cmd) {
            classify_grep(&mut self.st, &cmd, tok)
        } else if matches!(cmd.as_str(), "git" | "git.exe") {
            classify_git(&mut self.st, tok)
        } else if matches!(cmd.as_str(), "echo" | "printf") {
            if !meta.is_piped
                && !meta.has_file_redir
                && !meta.in_proc_subst
                && !in_subst
                && !word.had_cmd_subst
                && !word.in_proc_subst
                && !word.has_proc_subst_arg
            {
                ArgRole::MessageOrDelimOperand
            } else {
                ArgRole::Operand
            }
        } else if cmd == "tr" {
            ArgRole::MessageOrDelimOperand
        } else if cmd == "cut" {
            classify_cut(&mut self.st, tok)
        } else if cmd == "find" {
            let ro_safe = self.is_read_only_safe(meta, shadowed, eval_tainted);
            classify_find(&mut self.st, tok, ro_safe)
        } else {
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
        };
        if self.is_active_shadowed(shadowed, eval_tainted)
            && matches!(role, ArgRole::MessageOrDelimOperand | ArgRole::PatternOperand)
        {
            ArgRole::Operand
        } else {
            role
        }
    }

    fn classify_shell<'a>(&mut self, cmd: &str, tok: &'a str) -> ArgRole<'a> {
        if self.st.expect_sh_opt {
            self.st.expect_sh_opt = false;
            let as_file = std::mem::take(&mut self.expect_ps_file);
            return if as_file { ArgRole::Operand } else { ArgRole::FlagOnly };
        }
        if is_powershell_bin(cmd) {
            if self.st.saw_sh_c {
                self.pwsh_cmd_args.push(tok.to_string());
                return ArgRole::EvalPart(tok);
            }
            if !self.st.saw_dd {
                if tok == "--" { self.st.saw_dd = true; return ArgRole::FlagOnly; }
                if let Some(rest) = strip_powershell_flag_prefix(tok) {
                    if tok.trim().starts_with('/') && !is_known_pwsh_slash_flag(rest) {
                        return ArgRole::Operand;
                    }
                    if let Some((flag_raw, val)) = rest.split_once([':', '=']) {
                        let flag_low = flag_raw.to_ascii_lowercase();
                        if flag_low == "c"
                            || (flag_low.len() >= 2 && "command".starts_with(&flag_low))
                        {
                            self.st.saw_sh_c = true;
                            if !val.is_empty() {
                                self.pwsh_cmd_args.push(val.to_string());
                            }
                            return ArgRole::EvalPart(val);
                        }
                        return ArgRole::Operand;
                    }
                    let low = rest.to_ascii_lowercase();
                    if low == "c" || (low.len() >= 2 && "command".starts_with(&low)) {
                        self.st.saw_sh_c = true;
                    } else if low == "f" || (low.len() >= 2 && "file".starts_with(&low)) {
                        self.st.saw_dd = true;
                    } else if is_powershell_value_flag(tok) {
                        self.st.expect_sh_opt = true;
                        self.expect_ps_file = is_powershell_file_value_flag(tok);
                    }
                    return ArgRole::FlagOnly;
                }
            }
            return ArgRole::Operand;
        }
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

    fn classify_awk_sed<'a>(&mut self, cmd: &str, word: &'a ShellWord) -> ArgRole<'a> {
        let tok = word.assembled.as_str();
        let is_sed = is_sed_cmd(cmd);
        if self.st.expect_script {
            self.st.expect_script = false;
            self.st.awk_sed_script = true;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: false, is_sed };
        }
        if self.st.awk_sed_opt {
            self.st.awk_sed_opt = false;
            let delim = std::mem::take(&mut self.st.awk_sed_delim);
            return if delim { ArgRole::MessageOrDelimOperand } else { ArgRole::Operand };
        }
        if !self.st.saw_dd && tok == "--" { self.st.saw_dd = true; self.st.sed_dash_i = false; return ArgRole::FlagOnly; }
        if !self.st.saw_dd && tok.starts_with("--") {
            self.st.sed_dash_i = false;
            if (is_sed && is_long_abbrev(tok, "--expression", 1))
                || (is_awk_cmd(cmd) && is_long_abbrev(tok, "--source", 2))
            {
                self.st.expect_script = true; return ArgRole::FlagOnly;
            }
            if let Some(code) = is_sed.then(|| strip_long_abbrev_eq(tok, "--expression", 1)).flatten()
                .or_else(|| is_awk_cmd(cmd).then(|| strip_long_abbrev_eq(tok, "--source", 2)).flatten())
            {
                self.st.awk_sed_script = true;
                return ArgRole::InlineScript { code, raw: None, recurse_shell: false, is_sed };
            }
            if tok == "--file" || (is_awk_cmd(cmd) && is_long_abbrev(tok, "--exec", 2)) {
                self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly;
            }
            if tok.starts_with("--file=") || (is_awk_cmd(cmd) && strip_long_abbrev_eq(tok, "--exec", 2).is_some()) {
                self.st.awk_sed_script = true; return ArgRole::Operand;
            }
            if is_sed && tok == "--line-length" { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            if is_awk_cmd(cmd) {
                if tok == "--field-separator" { self.st.awk_sed_opt = true; self.st.awk_sed_delim = true; return ArgRole::FlagOnly; }
                if tok.starts_with("--field-separator=") { return ArgRole::MessageOrDelimOperand; }
                if matches!(tok, "--assign" | "--include" | "--load") { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            }
            return ArgRole::Operand;
        }
        if !self.st.saw_dd && tok.starts_with('-') && tok.len() >= 2 {
            self.st.sed_dash_i = cmd == "sed" && tok == "-i";
            let rest = &tok[1..];
            if is_sed && short_flag_ends_with(tok, b"l") { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            if is_awk_cmd(cmd) {
                if rest == "F" { self.st.awk_sed_opt = true; self.st.awk_sed_delim = true; return ArgRole::FlagOnly; }
                if rest.starts_with('F') { return ArgRole::MessageOrDelimOperand; }
                if rest == "E" { self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
                if rest.starts_with('E') { self.st.awk_sed_script = true; return ArgRole::Operand; }
                if matches!(rest, "v" | "i" | "l") { self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            }
            match find_clustered_script_flag(tok, b"e") {
                ClusteredFlag::ExpectNext => { self.st.expect_script = true; return ArgRole::FlagOnly; }
                ClusteredFlag::Inline(code) => { self.st.awk_sed_script = true; return ArgRole::InlineScript { code, raw: None, recurse_shell: false, is_sed }; }
                ClusteredFlag::None => {}
            }
            if short_flag_ends_with(tok, b"f") { self.st.awk_sed_script = true; self.st.awk_sed_opt = true; return ArgRole::FlagOnly; }
            if rest.starts_with('f') { self.st.awk_sed_script = true; }
            return ArgRole::Operand;
        }
        if self.st.sed_dash_i {
            self.st.sed_dash_i = false;
            if tok.is_empty()
                || (!self.st.awk_sed_script && matches!(tok, ".bak" | ".orig" | ".backup" | ".old" | ".tmp"))
            {
                return ArgRole::FlagOnly;
            }
        }
        if !self.st.awk_sed_script {
            self.st.awk_sed_script = true;
            return ArgRole::InlineScript { code: tok, raw: Some(&word.raw), recurse_shell: false, is_sed };
        }
        ArgRole::Operand
    }
}