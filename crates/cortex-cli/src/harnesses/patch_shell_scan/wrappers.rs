//! Core command-wrapper unwrapping (`env`, `sudo`, `doas`, `command`, `nohup`, `exec`, `time`,
//! `nice`, `builtin`, `xargs`, `timeout`) and workspace-root recursive secret-sweep re-export
//! (`ADR-20261228-A1E4E5`).

#![forbid(unsafe_code)]

use super::cmd_classifier::cmd_base_lower;
use super::shell_lexer::ShellWord;
use super::shell_quotes::{
    is_command_wrapper, is_shell_reserved_cmd_prefix, wrapper_flag_takes_arg,
};

pub(super) use super::search_wrappers::check_workspace_root_sweep;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct UnwrapResult {
    pub(super) cmd_pos: usize,
    pub(super) saw_xargs: bool,
}

/// Unwrap POSIX reserved prefixes and core transparent command wrappers (`env`, `sudo`, `doas`,
/// `command`, `nohup`, `exec`, `time`, `nice`, `builtin`, `xargs`, `timeout`, `gtimeout`),
/// skipping known wrapper flag/value pairs and reporting `KEY=VAL` assignments via `on_env`.
pub(super) fn unwrap_command_wrappers(
    words: &[&ShellWord],
    mut on_env: impl FnMut(&str),
) -> UnwrapResult {
    let mut pos = 0usize;
    let mut saw_xargs = false;

    while pos < words.len() {
        let base = cmd_base_lower(&words[pos].assembled);
        if is_shell_reserved_cmd_prefix(&base) {
            pos += 1;
            continue;
        }
        if !is_command_wrapper(&base) {
            break;
        }
        if base == "xargs" {
            saw_xargs = true;
        }
        let accepts_env_assigns = matches!(base.as_str(), "env" | "sudo" | "doas");
        let mut expect_pos = matches!(base.as_str(), "timeout" | "gtimeout");
        let mut expect_opt_arg = false;
        let mut flags_done = false;
        pos += 1;

        while pos < words.len() {
            let tok = words[pos].assembled.as_str();
            if expect_opt_arg {
                expect_opt_arg = false;
                pos += 1;
                continue;
            }
            if !flags_done && tok == "--" {
                flags_done = true;
                pos += 1;
                continue;
            }
            if !flags_done && tok.starts_with('-') && tok.len() >= 2 {
                if wrapper_flag_takes_arg(Some(&base), tok) {
                    expect_opt_arg = true;
                }
                pos += 1;
                continue;
            }
            if accepts_env_assigns && !expect_pos && tok.contains('=') && !tok.starts_with('=') {
                on_env(tok);
                pos += 1;
                continue;
            }
            if expect_pos {
                expect_pos = false;
                pos += 1;
                continue;
            }
            break;
        }
    }

    UnwrapResult { cmd_pos: pos, saw_xargs }
}
