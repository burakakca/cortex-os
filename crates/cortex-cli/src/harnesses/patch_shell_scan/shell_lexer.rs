//! POSIX shell word lexer (`ShellLexer`, `ShellWord`, `ParsedShell`) with `#` comment handling,
//! heredoc (`<<`, `<<-`) body capture, here-string (`<<<`) tagging, wrapper/reserved-word tracking,
//! subshell/brace-group edge propagation, function/alias shadowing, and fail-closed quote flags.

#![forbid(unsafe_code)]

use super::shell_quotes::{
    WrapperFlagEffect, decode_ansi_c_quote, extract_arith_subst, extract_backtick,
    extract_dollar_paren, is_command_wrapper, is_fd_dup_target, is_shell_reserved_cmd_prefix,
    read_heredoc_body, wrapper_flag_effect,
};
use std::collections::VecDeque;

#[derive(Debug, Clone)]
pub(crate) struct HeredocBody { pub(crate) cmd_idx: usize, pub(crate) body: String, pub(crate) delim_quoted: bool }

#[derive(Debug, Clone, Copy)]
pub(crate) struct GroupEdge {
    pub(crate) start_cmd_idx: usize, pub(crate) end_cmd_idx: usize, pub(crate) post_group_cmd_idx: usize,
    pub(crate) piped_to_pipe_group: Option<usize>, pub(crate) piped_from_pipe_group: Option<usize>,
    pub(crate) is_subshell: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProcSubstEdge {
    pub(crate) start_cmd_idx: usize,
    pub(crate) end_cmd_idx: usize,
    pub(crate) outer_cmd_idx: usize,
    pub(crate) is_output: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ShellWord {
    pub(crate) assembled: String, pub(crate) raw: String, pub(crate) is_cmd_pos: bool,
    pub(crate) is_redir_target: bool, pub(crate) is_herestring_operand: bool, pub(crate) is_fd_dup: bool,
    pub(crate) is_env_assign: bool, pub(crate) has_unquoted_brace: bool, pub(crate) has_unquoted_glob: bool,
    pub(crate) has_expandable_dollar: bool, pub(crate) has_unquoted_dollar_or_subst: bool,
    pub(crate) cmd_idx: usize, pub(crate) pipe_group: usize, pub(crate) nested_cmds: Vec<String>,
    pub(crate) had_cmd_subst: bool, pub(crate) in_proc_subst: bool, pub(crate) has_proc_subst_arg: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedShell {
    pub(crate) words: Vec<ShellWord>, pub(crate) heredoc_bodies: Vec<HeredocBody>,
    pub(crate) shadowed_cmds: Vec<String>, pub(crate) group_edges: Vec<GroupEdge>,
    pub(crate) proc_subst_edges: Vec<ProcSubstEdge>,
    pub(crate) unclosed_quote: bool, pub(crate) undecodable_ansi_c: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupKind {
    Paren,
    Brace,
    If,
    Loop,
    Case,
    ProcSubstInput,
    ProcSubstOutput,
}

struct ProcSubstFrame {
    is_output: bool,
    start_cmd_idx: usize,
    outer_cmd_idx: usize,
    outer_pipe_group: usize,
    outer_at_cmd_start: bool,
    outer_after_cmd_wrapper: bool,
    outer_active_wrapper: Option<String>,
    outer_wrapper_expect_opt_arg: bool,
    outer_wrapper_expect_pos: bool,
    outer_expect_func_name: bool,
    outer_cur_cmd_base: Option<String>,
    outer_after_pipe: bool,
    buffered_words: Vec<ShellWord>,
}

#[derive(Default)]
struct ShellLexer {
    out: Vec<ShellWord>, deferred_words: Vec<ShellWord>, heredoc_bodies: Vec<HeredocBody>,
    pending_heredocs: VecDeque<(usize, String, bool, bool)>, expect_heredoc_delim: Option<(usize, bool)>,
    shadowed_cmds: Vec<String>, group_stack: Vec<(GroupKind, usize, Option<usize>)>, group_edges: Vec<GroupEdge>,
    proc_subst_stack: Vec<ProcSubstFrame>, proc_subst_edges: Vec<ProcSubstEdge>,
    last_closed_groups: Vec<usize>, assembled: String, raw: String, nested_cmds: Vec<String>,
    had_cmd_subst: bool, has_proc_subst_arg: bool, word_had_quotes: bool, has_unquoted_brace: bool,
    has_unquoted_glob: bool, has_expandable_dollar: bool, has_unquoted_dollar_or_subst: bool,
    in_word: bool, at_cmd_start: bool, after_cmd_wrapper: bool,
    active_wrapper: Option<String>, wrapper_expect_opt_arg: bool, wrapper_expect_pos: bool,
    expect_func_name: bool, cur_cmd_base: Option<String>, next_is_redir: bool, next_is_herestring: bool,
    next_is_fd_dup_cand: bool, after_pipe: bool, cmd_idx: usize, max_cmd_idx: usize, pipe_group: usize,
    max_pipe_group: usize, env_eq_valid: bool, has_unquoted_env_assign: bool, unclosed_quote: bool,
    undecodable_ansi_c: bool, allow_func_shadow: bool,
}

impl ShellLexer {
    fn new() -> Self { Self { at_cmd_start: true, env_eq_valid: true, allow_func_shadow: true, ..Self::default() } }

    fn new_no_shadow() -> Self { Self { at_cmd_start: true, env_eq_valid: true, allow_func_shadow: false, ..Self::default() } }

    fn record_shadowed(&mut self, name: &str) {
        if !self.allow_func_shadow { return; }
        let low = name.rsplit(['/', '\\']).next().unwrap_or(name).to_ascii_lowercase();
        if !low.is_empty() && !self.shadowed_cmds.iter().any(|s| s == &low) { self.shadowed_cmds.push(low); }
    }

    fn push_word(&mut self, word: ShellWord) {
        if let Some(frame) = self.proc_subst_stack.last_mut() {
            frame.buffered_words.push(word);
        } else {
            self.out.push(word);
        }
    }

    fn last_emitted_word(&self) -> Option<&ShellWord> {
        if let Some(frame) = self.proc_subst_stack.last() {
            frame.buffered_words.last()
        } else {
            self.out.last()
        }
    }

    fn start_next_cmd(&mut self, new_pg: bool) {
        self.at_cmd_start = true; self.after_cmd_wrapper = false; self.active_wrapper = None;
        self.wrapper_expect_opt_arg = false; self.wrapper_expect_pos = false; self.expect_func_name = false;
        self.cur_cmd_base = None; self.next_is_redir = false; self.next_is_herestring = false;
        self.next_is_fd_dup_cand = false;
        self.max_cmd_idx += 1;
        self.cmd_idx = self.max_cmd_idx;
        if new_pg {
            self.max_pipe_group += 1;
            self.pipe_group = self.max_pipe_group;
        }
    }

    fn enter_proc_subst(&mut self, is_output: bool) {
        if self.in_word {
            self.has_proc_subst_arg = true;
            self.flush();
        } else {
            let is_redir_target = std::mem::take(&mut self.next_is_redir);
            self.next_is_herestring = false;
            self.next_is_fd_dup_cand = false;
            let marker = if is_output { ">(...)" } else { "<(...)" };
            let in_ps = !self.proc_subst_stack.is_empty();
            self.push_word(ShellWord {
                assembled: marker.to_string(),
                raw: marker.to_string(),
                is_cmd_pos: false,
                is_redir_target,
                is_herestring_operand: false,
                is_fd_dup: false,
                is_env_assign: false,
                has_unquoted_brace: false,
                has_unquoted_glob: false,
                has_expandable_dollar: false,
                has_unquoted_dollar_or_subst: false,
                cmd_idx: self.cmd_idx,
                pipe_group: self.pipe_group,
                nested_cmds: Vec::new(),
                had_cmd_subst: false,
                in_proc_subst: in_ps,
                has_proc_subst_arg: true,
            });
        }
        let frame = ProcSubstFrame {
            is_output,
            start_cmd_idx: 0,
            outer_cmd_idx: self.cmd_idx,
            outer_pipe_group: self.pipe_group,
            outer_at_cmd_start: self.at_cmd_start,
            outer_after_cmd_wrapper: self.after_cmd_wrapper,
            outer_active_wrapper: self.active_wrapper.clone(),
            outer_wrapper_expect_opt_arg: self.wrapper_expect_opt_arg,
            outer_wrapper_expect_pos: self.wrapper_expect_pos,
            outer_expect_func_name: self.expect_func_name,
            outer_cur_cmd_base: self.cur_cmd_base.clone(),
            outer_after_pipe: self.after_pipe,
            buffered_words: Vec::new(),
        };
        self.after_pipe = false;
        self.start_next_cmd(true);
        let start_cmd_idx = self.cmd_idx;
        let mut frame = frame;
        frame.start_cmd_idx = start_cmd_idx;
        self.proc_subst_stack.push(frame);
        let kind = if is_output { GroupKind::ProcSubstOutput } else { GroupKind::ProcSubstInput };
        self.group_stack.push((kind, start_cmd_idx, None));
    }

    fn close_proc_subst(&mut self) -> bool {
        if !matches!(
            self.group_stack.last(),
            Some((GroupKind::ProcSubstInput | GroupKind::ProcSubstOutput, _, _))
        ) {
            return false;
        }
        let _ = self.group_stack.pop();
        let Some(frame) = self.proc_subst_stack.pop() else {
            return false;
        };
        self.proc_subst_edges.push(ProcSubstEdge {
            start_cmd_idx: frame.start_cmd_idx,
            end_cmd_idx: self.max_cmd_idx,
            outer_cmd_idx: frame.outer_cmd_idx,
            is_output: frame.is_output,
        });
        self.deferred_words.extend(frame.buffered_words);
        self.cmd_idx = frame.outer_cmd_idx;
        self.pipe_group = frame.outer_pipe_group;
        self.at_cmd_start = frame.outer_at_cmd_start;
        self.after_cmd_wrapper = frame.outer_after_cmd_wrapper;
        self.active_wrapper = frame.outer_active_wrapper;
        self.wrapper_expect_opt_arg = frame.outer_wrapper_expect_opt_arg;
        self.wrapper_expect_pos = frame.outer_wrapper_expect_pos;
        self.expect_func_name = frame.outer_expect_func_name;
        self.cur_cmd_base = frame.outer_cur_cmd_base;
        self.after_pipe = frame.outer_after_pipe;
        self.next_is_redir = false;
        self.next_is_herestring = false;
        self.next_is_fd_dup_cand = false;
        true
    }

    fn break_chain(&mut self) {
        self.last_closed_groups.clear(); self.after_pipe = false; self.start_next_cmd(true);
    }

    fn close_group(&mut self, want: GroupKind, strict_top: bool) {
        let end_cmd_idx = self.cmd_idx;
        self.after_pipe = false;
        self.start_next_cmd(true);
        let popped = if strict_top {
            self.group_stack
                .last()
                .is_some_and(|(k, _, _)| *k == want)
                .then(|| self.group_stack.pop())
                .flatten()
        } else {
            self.group_stack
                .iter()
                .rposition(|(k, _, _)| *k == want)
                .map(|idx| self.group_stack.remove(idx))
        };
        if let Some((kind, start_cmd_idx, piped_from_pipe_group)) = popped {
            self.last_closed_groups.push(self.group_edges.len());
            self.group_edges.push(GroupEdge {
                start_cmd_idx,
                end_cmd_idx,
                post_group_cmd_idx: self.cmd_idx,
                piped_to_pipe_group: None,
                piped_from_pipe_group,
                is_subshell: kind == GroupKind::Paren,
            });
        }
    }

    fn flush(&mut self) {
        if !self.in_word { return; }
        let (assembled, raw) = (std::mem::take(&mut self.assembled), std::mem::take(&mut self.raw));
        let mut nested_cmds = std::mem::take(&mut self.nested_cmds);
        let had_cmd_subst = std::mem::take(&mut self.had_cmd_subst);
        let has_proc_subst_arg = std::mem::take(&mut self.has_proc_subst_arg);
        let word_had_quotes = std::mem::take(&mut self.word_had_quotes);
        let has_unquoted_brace = std::mem::take(&mut self.has_unquoted_brace);
        let has_unquoted_glob = std::mem::take(&mut self.has_unquoted_glob);
        let has_expandable_dollar = std::mem::take(&mut self.has_expandable_dollar);
        let has_unquoted_dollar_or_subst = std::mem::take(&mut self.has_unquoted_dollar_or_subst);
        self.in_word = false; self.env_eq_valid = true;
        let was_after_pipe = std::mem::take(&mut self.after_pipe);
        let has_env = std::mem::take(&mut self.has_unquoted_env_assign);

        if let Some((hd_idx, strip_tabs)) = self.expect_heredoc_delim.take() {
            self.pending_heredocs.push_back((hd_idx, assembled, strip_tabs, word_had_quotes));
            return;
        }
        let is_redir_target = std::mem::take(&mut self.next_is_redir);
        let is_herestring_operand = std::mem::take(&mut self.next_is_herestring);
        let fd_cand = std::mem::take(&mut self.next_is_fd_dup_cand);
        let is_fd_dup = fd_cand && !had_cmd_subst && !assembled.is_empty() && is_fd_dup_target(&assembled);
        let is_env_assign = has_env
            && self.at_cmd_start
            && !is_redir_target
            && !self.wrapper_expect_opt_arg
            && !self.wrapper_expect_pos;
        let mut is_cmd_pos = false;

        if self.expect_func_name && !is_redir_target {
            self.expect_func_name = false;
            self.record_shadowed(assembled.trim_end_matches("()"));
        } else if self.at_cmd_start && !is_redir_target && !is_env_assign {
            if !self.after_cmd_wrapper { is_cmd_pos = true; }
            else if self.wrapper_expect_opt_arg { self.wrapper_expect_opt_arg = false; }
            else if assembled == "--" { self.after_cmd_wrapper = false; self.active_wrapper = None; }
            else if assembled.starts_with('-') {
                match wrapper_flag_effect(self.active_wrapper.as_deref(), &assembled) {
                    WrapperFlagEffect::StopWrapper => {
                        self.at_cmd_start = false; self.after_cmd_wrapper = false;
                        self.active_wrapper = None; self.wrapper_expect_pos = false;
                    }
                    WrapperFlagEffect::ClearPos { take_opt_arg } => {
                        self.wrapper_expect_pos = false; self.wrapper_expect_opt_arg = take_opt_arg;
                    }
                    WrapperFlagEffect::ExpectOptArg => self.wrapper_expect_opt_arg = true,
                    WrapperFlagEffect::None => {}
                }
            } else if self.wrapper_expect_pos { self.wrapper_expect_pos = false; }
            else { is_cmd_pos = true; }
        }
        let mut compound_close: Option<GroupKind> = None;
        if is_cmd_pos {
            let base = assembled.rsplit(['/', '\\']).next().unwrap_or(&assembled).to_ascii_lowercase();
            if !word_had_quotes {
                match assembled.as_str() {
                    "if" => self.group_stack.push((GroupKind::If, self.cmd_idx, was_after_pipe.then_some(self.pipe_group))),
                    "for" | "while" | "until" => self.group_stack.push((GroupKind::Loop, self.cmd_idx, was_after_pipe.then_some(self.pipe_group))),
                    "case" => self.group_stack.push((GroupKind::Case, self.cmd_idx, was_after_pipe.then_some(self.pipe_group))),
                    "fi" => compound_close = Some(GroupKind::If),
                    "done" => compound_close = Some(GroupKind::Loop),
                    "esac" => compound_close = Some(GroupKind::Case),
                    _ => {}
                }
            }
            if is_shell_reserved_cmd_prefix(&base) {
                self.at_cmd_start = true; self.after_cmd_wrapper = false; self.active_wrapper = None;
                self.wrapper_expect_opt_arg = false; self.wrapper_expect_pos = false;
            } else {
                if base == "function" { self.expect_func_name = true; }
                let is_wrap = is_command_wrapper(&base);
                self.at_cmd_start = is_wrap; self.after_cmd_wrapper = is_wrap;
                self.wrapper_expect_opt_arg = false;
                self.wrapper_expect_pos = matches!(base.as_str(), "timeout" | "gtimeout" | "flock" | "taskset" | "script" | "chrt");
                self.active_wrapper = is_wrap.then(|| base.clone());
            }
            self.cur_cmd_base = Some(base);
        }
        if !is_cmd_pos && !is_redir_target && self.cur_cmd_base.as_deref() == Some("alias")
            && let Some((lhs, rhs)) = assembled.split_once('=') && !lhs.is_empty() && !lhs.starts_with('-')
        {
            self.record_shadowed(lhs);
            if !rhs.trim().is_empty() { nested_cmds.push(rhs.to_string()); }
        }
        let is_find_exec = !is_cmd_pos && !is_redir_target && self.cur_cmd_base.as_deref() == Some("find")
            && matches!(assembled.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
        let in_proc_subst = !self.proc_subst_stack.is_empty();
        self.push_word(ShellWord {
            assembled, raw, is_cmd_pos, is_redir_target, is_herestring_operand, is_fd_dup,
            is_env_assign, has_unquoted_brace, has_unquoted_glob, has_expandable_dollar,
            has_unquoted_dollar_or_subst, cmd_idx: self.cmd_idx,
            pipe_group: self.pipe_group, nested_cmds, had_cmd_subst, in_proc_subst,
            has_proc_subst_arg,
        });
        if let Some(kind) = compound_close {
            self.close_group(kind, false);
        } else if is_find_exec {
            self.start_next_cmd(true);
        }
    }

    fn consume_heredocs(&mut self, chars: &[char], i: &mut usize) {
        while let Some((hd_idx, delim, strip_tabs, delim_quoted)) = self.pending_heredocs.pop_front() {
            let (body, terminated) = read_heredoc_body(chars, i, &delim, strip_tabs);
            if !terminated {
                self.unclosed_quote = true;
            }
            self.heredoc_bodies.push(HeredocBody { cmd_idx: hd_idx, body, delim_quoted });
        }
    }

    fn push_span(&mut self, chars: &[char], start: usize, end: usize) {
        for &c in &chars[start..end] { self.assembled.push(c); self.raw.push(c); }
    }

    fn scan_arith(&mut self, chars: &[char], i: &mut usize, in_dq: bool) {
        let (nested, next_i, closed) = extract_arith_subst(chars, *i);
        if !closed { self.unclosed_quote = true; }
        self.in_word = true; self.env_eq_valid = false;
        self.has_expandable_dollar = true;
        if !in_dq { self.has_unquoted_dollar_or_subst = true; }
        if !nested.is_empty() { self.had_cmd_subst = true; self.nested_cmds.extend(nested); }
        self.push_span(chars, *i, next_i); *i = next_i;
    }

    fn scan_cmd_subst(&mut self, chars: &[char], i: &mut usize, backtick: bool, in_dq: bool) {
        let (inner, next_i, closed) = if backtick { extract_backtick(chars, *i, in_dq) } else { extract_dollar_paren(chars, *i) };
        if !closed { self.unclosed_quote = true; }
        self.in_word = true; self.env_eq_valid = false; self.had_cmd_subst = true;
        self.has_expandable_dollar = true;
        if !in_dq { self.has_unquoted_dollar_or_subst = true; }
        if !inner.trim().is_empty() { self.nested_cmds.push(inner); }
        self.push_span(chars, *i, next_i); *i = next_i;
    }

    fn scan_double_quote(&mut self, chars: &[char], i: &mut usize) {
        self.in_word = true; self.word_had_quotes = true; self.env_eq_valid = false; *i += 1;
        while *i < chars.len() {
            let c = chars[*i];
            if c == '"' { *i += 1; return; }
            if c == '\\' && *i + 1 < chars.len() {
                let next = chars[*i + 1];
                if next != '\n' {
                    if !matches!(next, '"' | '\\' | '$' | '`') { self.assembled.push('\\'); self.raw.push('\\'); }
                    self.assembled.push(next); self.raw.push(next);
                }
                *i += 2;
            } else if c == '$' && chars.get(*i + 1) == Some(&'(') && chars.get(*i + 2) == Some(&'(') { self.scan_arith(chars, i, true); }
            else if (c == '$' && chars.get(*i + 1) == Some(&'(')) || c == '`' { self.scan_cmd_subst(chars, i, c == '`', true); }
            else {
                if c == '$' { self.has_expandable_dollar = true; }
                self.assembled.push(c); self.raw.push(c); *i += 1;
            }
        }
        self.unclosed_quote = true;
    }

    fn scan_redir_op(&mut self, chars: &[char], i: &mut usize) {
        let ch = chars[*i];
        if self.in_word && !self.word_had_quotes && !self.assembled.is_empty() && self.assembled == self.raw
            && self.assembled.bytes().all(|b| b.is_ascii_digit())
        {
            self.assembled.clear(); self.raw.clear(); self.nested_cmds.clear();
            self.had_cmd_subst = false; self.has_expandable_dollar = false;
            self.has_unquoted_dollar_or_subst = false;
            self.in_word = false; self.env_eq_valid = true;
            self.has_unquoted_env_assign = false;
        } else { self.flush(); }
        let (next, next2) = (chars.get(*i + 1).copied(), chars.get(*i + 2).copied());
        if ch == '<' && next == Some('<') && next2 == Some('<') {
            self.next_is_redir = true; self.next_is_herestring = true; *i += 3;
        } else if ch == '<' && next == Some('<') {
            let strip_tabs = next2 == Some('-');
            self.expect_heredoc_delim = Some((self.cmd_idx, strip_tabs));
            *i += if strip_tabs { 3 } else { 2 };
        } else if matches!((ch, next), ('>', Some('&')) | ('<', Some('&'))) {
            self.next_is_redir = true; self.next_is_fd_dup_cand = true; *i += 2;
        } else {
            self.next_is_redir = true;
            *i += if matches!((ch, next), ('>', Some('>')) | ('<', Some('>')) | ('>', Some('|'))) { 2 } else { 1 };
        }
    }

    fn lex_pipe(&mut self, chars: &[char], i: &mut usize) {
        self.flush();
        let is_or = chars.get(*i + 1) == Some(&'|');
        *i += if is_or || chars.get(*i + 1) == Some(&'&') { 2 } else { 1 };
        self.start_next_cmd(is_or);
        if is_or {
            self.last_closed_groups.clear();
            self.after_pipe = false;
        } else {
            for idx in self.last_closed_groups.drain(..) {
                self.group_edges[idx].piped_to_pipe_group = Some(self.pipe_group);
            }
            self.after_pipe = true;
        }
    }

    fn lex_group_open_or_func_def(&mut self, chars: &[char], i: &mut usize) {
        let ch = chars[*i];
        self.flush();
        if ch == '(' {
            let mut j = *i + 1;
            while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                j += 1;
            }
            if chars.get(j) == Some(&')') {
                if let Some(last) = self.last_emitted_word()
                    && last.is_cmd_pos
                    && last.cmd_idx == self.cmd_idx
                {
                    let name = last.assembled.clone();
                    self.record_shadowed(&name);
                }
                *i = j + 1;
                self.break_chain();
                return;
            }
        }
        let piped_from = self.after_pipe.then_some(self.pipe_group);
        self.break_chain();
        let kind = if ch == '(' { GroupKind::Paren } else { GroupKind::Brace };
        self.group_stack.push((kind, self.cmd_idx, piped_from));
        *i += 1;
    }

    fn lex_single_quote(&mut self, chars: &[char], i: &mut usize) {
        self.in_word = true;
        self.word_had_quotes = true;
        self.env_eq_valid = false;
        *i += 1;
        let mut closed = false;
        while *i < chars.len() {
            if chars[*i] == '\'' {
                *i += 1;
                closed = true;
                break;
            }
            self.assembled.push(chars[*i]);
            self.raw.push(chars[*i]);
            *i += 1;
        }
        if !closed {
            self.unclosed_quote = true;
        }
    }

    fn lex_backslash(&mut self, chars: &[char], i: &mut usize) {
        self.in_word = true;
        self.word_had_quotes = true;
        self.env_eq_valid = false;
        if *i + 1 < chars.len() {
            if chars[*i + 1] != '\n' {
                self.assembled.push(chars[*i + 1]);
                self.raw.push('\\');
                self.raw.push(chars[*i + 1]);
            }
            *i += 2;
        } else {
            self.assembled.push('\\');
            self.raw.push('\\');
            *i += 1;
        }
    }

    fn lex_plain_word_char(&mut self, chars: &[char], i: &mut usize) {
        let ch = chars[*i];
        self.in_word = true;
        if ch == '{' && (*i == 0 || chars[*i - 1] != '$') {
            self.has_unquoted_brace = true;
        }
        if matches!(ch, '*' | '?' | '[') {
            self.has_unquoted_glob = true;
        }
        if ch == '$' {
            self.has_expandable_dollar = true;
            self.has_unquoted_dollar_or_subst = true;
        }
        if ch == '=' {
            if self.env_eq_valid && !self.assembled.is_empty() && self.at_cmd_start && !self.next_is_redir {
                self.has_unquoted_env_assign = true;
            }
            self.env_eq_valid = false;
        } else if self.env_eq_valid {
            let ok = if self.assembled.is_empty() {
                ch.is_ascii_alphabetic() || ch == '_'
            } else {
                ch.is_ascii_alphanumeric() || ch == '_'
            };
            if !ok {
                self.env_eq_valid = false;
            }
        }
        self.assembled.push(ch);
        self.raw.push(ch);
        *i += 1;
    }

    fn lex(mut self, cmd_str: &str) -> ParsedShell {
        let (chars, mut i) = (cmd_str.chars().collect::<Vec<_>>(), 0usize);
        while i < chars.len() {
            let ch = chars[i];
            if ch == '\n' {
                self.flush();
                i += 1;
                if !self.pending_heredocs.is_empty() {
                    self.consume_heredocs(&chars, &mut i);
                }
                self.break_chain();
            } else if ch == '#' && !self.in_word {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            } else if matches!(ch, ' ' | '\t') {
                self.flush();
                i += 1;
            } else if ch == '|' {
                self.lex_pipe(&chars, &mut i);
            } else if ch == ';' {
                self.flush();
                i += if chars.get(i + 1) == Some(&';') { 2 } else { 1 };
                self.break_chain();
            } else if ch == '('
                || (ch == '{'
                    && !self.in_word
                    && chars.get(i + 1).is_none_or(|n| {
                        matches!(n, ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' | '{' | '}')
                    }))
            {
                self.lex_group_open_or_func_def(&chars, &mut i);
            } else if ch == ')'
                || (ch == '}'
                    && !self.in_word
                    && chars.get(i + 1).is_none_or(|n| {
                        matches!(n, ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '}')
                    }))
            {
                self.flush();
                if ch == ')' && self.close_proc_subst() {
                    i += 1;
                    continue;
                }
                let kind = if ch == ')' { GroupKind::Paren } else { GroupKind::Brace };
                self.close_group(kind, true);
                i += 1;
            } else if ch == '&' {
                self.flush();
                if chars.get(i + 1) == Some(&'>') {
                    self.next_is_redir = true;
                    i += if chars.get(i + 2) == Some(&'>') { 3 } else { 2 };
                } else {
                    i += if chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
                    self.break_chain();
                }
            } else if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
                self.enter_proc_subst(ch == '>');
                i += 2;
            } else if matches!(ch, '<' | '>') {
                self.scan_redir_op(&chars, &mut i);
            } else if ch == '$' && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
                self.scan_arith(&chars, &mut i, false);
            } else if (ch == '$' && chars.get(i + 1) == Some(&'(')) || ch == '`' {
                self.scan_cmd_subst(&chars, &mut i, ch == '`', false);
            } else if ch == '$' && chars.get(i + 1) == Some(&'\'') {
                self.in_word = true;
                self.word_had_quotes = true;
                self.env_eq_valid = false;
                decode_ansi_c_quote(
                    &chars,
                    &mut i,
                    &mut self.assembled,
                    &mut self.raw,
                    &mut self.unclosed_quote,
                    &mut self.undecodable_ansi_c,
                );
            } else if ch == '$' && chars.get(i + 1) == Some(&'"') {
                i += 1;
                self.scan_double_quote(&chars, &mut i);
            } else if ch == '\'' {
                self.lex_single_quote(&chars, &mut i);
            } else if ch == '"' {
                self.scan_double_quote(&chars, &mut i);
            } else if ch == '\\' {
                self.lex_backslash(&chars, &mut i);
            } else {
                self.lex_plain_word_char(&chars, &mut i);
            }
        }
        self.flush();
        if !self.proc_subst_stack.is_empty() {
            self.unclosed_quote = true;
            while let Some(frame) = self.proc_subst_stack.pop() {
                self.proc_subst_edges.push(ProcSubstEdge {
                    start_cmd_idx: frame.start_cmd_idx,
                    end_cmd_idx: self.max_cmd_idx,
                    outer_cmd_idx: frame.outer_cmd_idx,
                    is_output: frame.is_output,
                });
                self.deferred_words.extend(frame.buffered_words);
            }
        }
        self.out.extend(self.deferred_words);
        if !self.pending_heredocs.is_empty() || self.expect_heredoc_delim.is_some() {
            self.unclosed_quote = true;
        }
        ParsedShell {
            words: self.out,
            heredoc_bodies: self.heredoc_bodies,
            shadowed_cmds: self.shadowed_cmds,
            group_edges: self.group_edges,
            proc_subst_edges: self.proc_subst_edges,
            unclosed_quote: self.unclosed_quote,
            undecodable_ansi_c: self.undecodable_ansi_c,
        }
    }
}

pub(crate) fn parse_shell_command(cmd_str: &str) -> ParsedShell { ShellLexer::new().lex(cmd_str) }

/// Parse host-language inline script text without recording POSIX `foo()` / `function` / `alias`
/// command shadowing (`ADR-0014` §4), preventing benign multi-line scripts from tripping
/// `MAX_SHELL_SCAN_DEPTH` while preserving shell deobfuscation and nested-command checks.
pub(super) fn parse_shell_command_no_shadow(cmd_str: &str) -> ParsedShell {
    ShellLexer::new_no_shadow().lex(cmd_str)
}