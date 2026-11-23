//! POSIX shell word lexer (`ShellLexer`, `ShellWord`, `ParsedShell`) with `#` comment handling,
//! heredoc (`<<`, `<<-`) body capture, here-string (`<<<`) tagging, wrapper option tracking,
//! `find -exec` splitting, and fail-closed quote/ANSI-C status flags.

#![forbid(unsafe_code)]

use super::shell_quotes::{
    decode_ansi_c_quote, extract_arith_subst, extract_backtick, extract_dollar_paren,
    is_command_wrapper, read_heredoc_body, wrapper_flag_takes_arg,
};
use std::collections::VecDeque;

#[derive(Debug, Clone)]
pub(crate) struct HeredocBody {
    pub(crate) cmd_idx: usize,
    pub(crate) body: String,
    pub(crate) delim_quoted: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ShellWord {
    pub(crate) assembled: String,
    pub(crate) raw: String,
    pub(crate) is_cmd_pos: bool,
    pub(crate) is_redir_target: bool,
    pub(crate) is_herestring_operand: bool,
    pub(crate) is_fd_dup: bool,
    pub(crate) is_env_assign: bool,
    pub(crate) cmd_idx: usize,
    pub(crate) pipe_group: usize,
    pub(crate) nested_cmds: Vec<String>,
    pub(crate) had_cmd_subst: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedShell {
    pub(crate) words: Vec<ShellWord>,
    pub(crate) heredoc_bodies: Vec<HeredocBody>,
    pub(crate) unclosed_quote: bool,
    pub(crate) undecodable_ansi_c: bool,
}

#[derive(Default)]
struct ShellLexer {
    out: Vec<ShellWord>,
    heredoc_bodies: Vec<HeredocBody>,
    pending_heredocs: VecDeque<(usize, String, bool, bool)>,
    expect_heredoc_delim: Option<(usize, bool)>,
    assembled: String,
    raw: String,
    nested_cmds: Vec<String>,
    had_cmd_subst: bool,
    word_had_quotes: bool,
    in_word: bool,
    at_cmd_start: bool,
    after_cmd_wrapper: bool,
    active_wrapper: Option<String>,
    wrapper_expect_opt_arg: bool,
    wrapper_expect_pos: bool,
    cur_cmd_base: Option<String>,
    next_is_redir: bool,
    next_is_herestring: bool,
    next_is_fd_dup: bool,
    cmd_idx: usize,
    pipe_group: usize,
    env_eq_valid: bool,
    has_unquoted_env_assign: bool,
    unclosed_quote: bool,
    undecodable_ansi_c: bool,
}

impl ShellLexer {
    fn new() -> Self {
        Self { at_cmd_start: true, env_eq_valid: true, ..Self::default() }
    }

    fn start_next_cmd(&mut self, new_pg: bool) {
        self.at_cmd_start = true;
        self.after_cmd_wrapper = false;
        self.active_wrapper = None;
        self.wrapper_expect_opt_arg = false;
        self.wrapper_expect_pos = false;
        self.cur_cmd_base = None;
        self.next_is_redir = false;
        self.next_is_herestring = false;
        self.next_is_fd_dup = false;
        self.cmd_idx += 1;
        if new_pg { self.pipe_group += 1; }
    }

    fn flush(&mut self) {
        if !self.in_word { return; }
        let (assembled, raw) = (std::mem::take(&mut self.assembled), std::mem::take(&mut self.raw));
        let nested_cmds = std::mem::take(&mut self.nested_cmds);
        let had_cmd_subst = std::mem::take(&mut self.had_cmd_subst);
        let word_had_quotes = std::mem::take(&mut self.word_had_quotes);
        self.in_word = false;
        self.env_eq_valid = true;
        let has_env = std::mem::take(&mut self.has_unquoted_env_assign);

        if let Some((hd_idx, strip_tabs)) = self.expect_heredoc_delim.take() {
            self.pending_heredocs.push_back((hd_idx, assembled, strip_tabs, word_had_quotes));
            return;
        }
        let is_redir_target = std::mem::take(&mut self.next_is_redir);
        let is_herestring_operand = std::mem::take(&mut self.next_is_herestring);
        let is_fd_dup = std::mem::take(&mut self.next_is_fd_dup);
        let is_env_assign = has_env && self.at_cmd_start && !is_redir_target;
        let mut is_cmd_pos = false;

        if self.at_cmd_start && !is_redir_target && !is_env_assign {
            if !self.after_cmd_wrapper {
                is_cmd_pos = true;
            } else if self.wrapper_expect_opt_arg {
                self.wrapper_expect_opt_arg = false;
            } else if assembled == "--" {
                self.after_cmd_wrapper = false;
                self.active_wrapper = None;
            } else if assembled.starts_with('-') {
                self.wrapper_expect_opt_arg =
                    wrapper_flag_takes_arg(self.active_wrapper.as_deref(), &assembled);
            } else if self.wrapper_expect_pos {
                self.wrapper_expect_pos = false;
            } else {
                is_cmd_pos = true;
            }
        }
        if is_cmd_pos {
            let base = assembled.rsplit(['/', '\\']).next().unwrap_or(&assembled).to_ascii_lowercase();
            let is_wrap = is_command_wrapper(&base);
            self.at_cmd_start = is_wrap;
            self.after_cmd_wrapper = is_wrap;
            self.wrapper_expect_opt_arg = false;
            self.wrapper_expect_pos = matches!(base.as_str(), "timeout" | "gtimeout");
            self.active_wrapper = is_wrap.then(|| base.clone());
            self.cur_cmd_base = Some(base);
        }
        let is_find_exec = !is_cmd_pos && !is_redir_target
            && self.cur_cmd_base.as_deref() == Some("find")
            && matches!(assembled.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
        self.out.push(ShellWord {
            assembled, raw, is_cmd_pos, is_redir_target, is_herestring_operand, is_fd_dup,
            is_env_assign, cmd_idx: self.cmd_idx, pipe_group: self.pipe_group,
            nested_cmds, had_cmd_subst,
        });
        if is_find_exec { self.start_next_cmd(true); }
    }

    fn consume_heredocs(&mut self, chars: &[char], i: &mut usize) {
        while let Some((hd_idx, delim, strip_tabs, delim_quoted)) = self.pending_heredocs.pop_front() {
            let body = read_heredoc_body(chars, i, &delim, strip_tabs);
            self.heredoc_bodies.push(HeredocBody { cmd_idx: hd_idx, body, delim_quoted });
        }
    }

    fn push_span(&mut self, chars: &[char], start: usize, end: usize) {
        for &c in &chars[start..end] {
            self.assembled.push(c);
            self.raw.push(c);
        }
    }

    fn scan_arith(&mut self, chars: &[char], i: &mut usize) {
        let (nested, next_i, closed) = extract_arith_subst(chars, *i);
        if !closed { self.unclosed_quote = true; }
        self.in_word = true;
        self.env_eq_valid = false;
        if !nested.is_empty() { self.had_cmd_subst = true; self.nested_cmds.extend(nested); }
        self.push_span(chars, *i, next_i);
        *i = next_i;
    }

    fn scan_cmd_subst(&mut self, chars: &[char], i: &mut usize, backtick: bool, in_dq: bool) {
        let (inner, next_i, closed) =
            if backtick { extract_backtick(chars, *i, in_dq) } else { extract_dollar_paren(chars, *i) };
        if !closed { self.unclosed_quote = true; }
        self.in_word = true;
        self.env_eq_valid = false;
        self.had_cmd_subst = true;
        if !inner.trim().is_empty() { self.nested_cmds.push(inner); }
        self.push_span(chars, *i, next_i);
        *i = next_i;
    }

    fn scan_double_quote(&mut self, chars: &[char], i: &mut usize) {
        self.in_word = true;
        self.word_had_quotes = true;
        self.env_eq_valid = false;
        *i += 1;
        while *i < chars.len() {
            let c = chars[*i];
            if c == '"' { *i += 1; return; }
            if c == '\\' && *i + 1 < chars.len() {
                let next = chars[*i + 1];
                if next != '\n' {
                    if !matches!(next, '"' | '\\' | '$' | '`') { self.assembled.push('\\'); self.raw.push('\\'); }
                    self.assembled.push(next);
                    self.raw.push(next);
                }
                *i += 2;
            } else if c == '$' && chars.get(*i + 1) == Some(&'(') && chars.get(*i + 2) == Some(&'(') {
                self.scan_arith(chars, i);
            } else if (c == '$' && chars.get(*i + 1) == Some(&'(')) || c == '`' {
                self.scan_cmd_subst(chars, i, c == '`', true);
            } else {
                self.assembled.push(c);
                self.raw.push(c);
                *i += 1;
            }
        }
        self.unclosed_quote = true;
    }

    fn scan_redir_op(&mut self, chars: &[char], i: &mut usize) {
        let ch = chars[*i];
        if self.in_word && !self.word_had_quotes && !self.assembled.is_empty() && self.assembled == self.raw
            && self.assembled.bytes().all(|b| b.is_ascii_digit())
        {
            self.assembled.clear();
            self.raw.clear();
            self.nested_cmds.clear();
            self.had_cmd_subst = false;
            self.in_word = false;
            self.env_eq_valid = true;
            self.has_unquoted_env_assign = false;
        } else {
            self.flush();
        }
        let (next, next2) = (chars.get(*i + 1).copied(), chars.get(*i + 2).copied());
        if ch == '<' && next == Some('<') && next2 == Some('<') {
            self.next_is_redir = true;
            self.next_is_herestring = true;
            *i += 3;
        } else if ch == '<' && next == Some('<') {
            let strip_tabs = next2 == Some('-');
            self.expect_heredoc_delim = Some((self.cmd_idx, strip_tabs));
            *i += if strip_tabs { 3 } else { 2 };
        } else if matches!((ch, next), ('>', Some('&')) | ('<', Some('&'))) {
            self.next_is_redir = true;
            self.next_is_fd_dup = true;
            *i += 2;
        } else {
            self.next_is_redir = true;
            *i += if matches!((ch, next), ('>', Some('>')) | ('<', Some('>')) | ('>', Some('|'))) { 2 } else { 1 };
        }
    }

    fn lex(mut self, cmd_str: &str) -> ParsedShell {
        let chars: Vec<char> = cmd_str.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            if ch == '\n' {
                self.flush();
                i += 1;
                if !self.pending_heredocs.is_empty() { self.consume_heredocs(&chars, &mut i); }
                self.start_next_cmd(true);
            } else if ch == '#' && !self.in_word {
                while i < chars.len() && chars[i] != '\n' { i += 1; }
            } else if ch.is_whitespace() {
                self.flush();
                i += 1;
            } else if ch == '|' {
                self.flush();
                let is_or = chars.get(i + 1) == Some(&'|');
                i += if is_or || chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
                self.start_next_cmd(is_or);
            } else if matches!(ch, ';' | '(' | ')')
                || (matches!(ch, '{' | '}') && !self.in_word && chars.get(i + 1).is_none_or(|n| {
                    n.is_whitespace() || matches!(n, ';' | '|' | '&' | '(' | ')')
                }))
            {
                self.flush();
                i += if ch == ';' && chars.get(i + 1) == Some(&';') { 2 } else { 1 };
                self.start_next_cmd(true);
            } else if ch == '&' {
                self.flush();
                if chars.get(i + 1) == Some(&'>') {
                    self.next_is_redir = true;
                    i += if chars.get(i + 2) == Some(&'>') { 3 } else { 2 };
                } else {
                    i += if chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
                    self.start_next_cmd(true);
                }
            } else if matches!(ch, '<' | '>') {
                self.scan_redir_op(&chars, &mut i);
            } else if ch == '$' && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
                self.scan_arith(&chars, &mut i);
            } else if (ch == '$' && chars.get(i + 1) == Some(&'(')) || ch == '`' {
                self.scan_cmd_subst(&chars, &mut i, ch == '`', false);
            } else if ch == '$' && chars.get(i + 1) == Some(&'\'') {
                self.in_word = true; self.word_had_quotes = true; self.env_eq_valid = false;
                decode_ansi_c_quote(&chars, &mut i, &mut self.assembled, &mut self.raw, &mut self.unclosed_quote, &mut self.undecodable_ansi_c);
            } else if ch == '\'' {
                self.in_word = true; self.word_had_quotes = true; self.env_eq_valid = false;
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '\'' { i += 1; closed = true; break; }
                    self.assembled.push(chars[i]); self.raw.push(chars[i]);
                    i += 1;
                }
                if !closed { self.unclosed_quote = true; }
            } else if ch == '"' {
                self.scan_double_quote(&chars, &mut i);
            } else if ch == '\\' {
                self.in_word = true; self.word_had_quotes = true; self.env_eq_valid = false;
                if i + 1 < chars.len() {
                    if chars[i + 1] != '\n' {
                        self.assembled.push(chars[i + 1]); self.raw.push('\\'); self.raw.push(chars[i + 1]);
                    }
                    i += 2;
                } else {
                    self.assembled.push('\\'); self.raw.push('\\'); i += 1;
                }
            } else {
                self.in_word = true;
                if ch == '=' {
                    if self.env_eq_valid && !self.assembled.is_empty() && self.at_cmd_start && !self.next_is_redir {
                        self.has_unquoted_env_assign = true;
                    }
                    self.env_eq_valid = false;
                } else if self.env_eq_valid {
                    let ok = if self.assembled.is_empty() { ch.is_ascii_alphabetic() || ch == '_' } else { ch.is_ascii_alphanumeric() || ch == '_' };
                    if !ok { self.env_eq_valid = false; }
                }
                self.assembled.push(ch); self.raw.push(ch);
                i += 1;
            }
        }
        self.flush();
        ParsedShell {
            words: self.out, heredoc_bodies: self.heredoc_bodies,
            unclosed_quote: self.unclosed_quote, undecodable_ansi_c: self.undecodable_ansi_c,
        }
    }
}

pub(crate) fn parse_shell_command(cmd_str: &str) -> ParsedShell {
    ShellLexer::new().lex(cmd_str)
}
