//! Shared command-wrapper unwrapping (`H1`), `printf`/`echo` escape payload reconstruction (`C1`),
//! quoted-heredoc execution/write detection (`H2`), and workspace-root recursive secret-dump
//! guards (`H2`) used across `protected_targets.rs`, `governance_bypass.rs`, and `git_local.rs`.

#![forbid(unsafe_code)]

use super::cmd_classifier::{
    ArgRole, CmdMeta, CommandCursor, cmd_base_lower, is_awk_cmd, is_grep_cmd,
    is_inline_code_interpreter, is_non_stdio_fd_dup, is_sed_cmd, is_shell_interpreter,
};
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::shell_lexer::{ParsedShell, ShellWord};
use super::shell_quotes::{
    WrapperFlagEffect, is_command_wrapper, is_long_abbrev, is_shell_reserved_cmd_prefix,
    wrapper_flag_effect,
};
use crate::harnesses::path_policy::{PathContext, is_workspace_root_or_sweep_root_ctx};

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct UnwrapResult {
    pub(super) cmd_pos: usize,
    pub(super) saw_xargs: bool,
}

/// Unwrap POSIX reserved prefixes and all transparent command wrappers (`command`, `nohup`,
/// `time`, `builtin`, `env`, `exec`, `nice`, `ionice`, `timeout`, `gtimeout`, `stdbuf`,
/// `setsid`, `sudo`, `doas`, `xargs`, `caffeinate`, `arch`, `taskset`, `chrt`, `flock`,
/// `script`, `strace`), skipping known wrapper flag/value pairs and positional duration/mask/
/// priority/lockfile arguments cleanly while reporting any `KEY=VAL` env assignments via `on_env`.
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
        let mut expect_pos =
            matches!(base.as_str(), "timeout" | "gtimeout" | "flock" | "taskset" | "script" | "chrt");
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
                // Handle `arch -arch arm64` (macOS `arch` takes `-arch <name>` or `-arm64`/`-x86_64`).
                if base == "arch" && tok == "-arch" {
                    expect_opt_arg = true;
                    pos += 1;
                    continue;
                }
                match wrapper_flag_effect(Some(&base), tok) {
                    WrapperFlagEffect::StopWrapper => {
                        return UnwrapResult { cmd_pos: words.len(), saw_xargs };
                    }
                    WrapperFlagEffect::ClearPos { take_opt_arg } => {
                        expect_pos = false;
                        expect_opt_arg = take_opt_arg;
                    }
                    WrapperFlagEffect::ExpectOptArg => {
                        expect_opt_arg = true;
                    }
                    WrapperFlagEffect::None => {}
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

/// Decode common `printf` / `echo -e` backslash escapes (`\n`, `\r`, `\t`, `\\`, `\xHH`, `\0NNN`)
/// so payloads like `printf 'git push --force\n'` or `printf 'cat .env\n'` keep clean token
/// boundaries when re-parsed by the shell scanner (`C1`).
pub(super) fn decode_printf_escapes(s: &str) -> Option<String> {
    if !s.contains('\\') {
        return None;
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut changed = false;

    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                'n' => { out.push('\n'); i += 2; changed = true; continue; }
                'r' => { out.push('\r'); i += 2; changed = true; continue; }
                't' => { out.push('\t'); i += 2; changed = true; continue; }
                '\\' => { out.push('\\'); i += 2; changed = true; continue; }
                'x' if i + 3 < chars.len() => {
                    let hex: String = chars[i + 2..i + 4].iter().collect();
                    if let Ok(v) = u32::from_str_radix(&hex, 16)
                        && v != 0
                        && let Some(ch) = char::from_u32(v)
                    {
                        out.push(ch);
                        i += 4;
                        changed = true;
                        continue;
                    }
                }
                '0'..='7' => {
                    let mut val = 0u32;
                    let mut j = i + 1;
                    let mut cnt = 0usize;
                    let max_d = if chars[j] == '0' { 4 } else { 3 };
                    while cnt < max_d && j < chars.len() && matches!(chars[j], '0'..='7') {
                        val = val * 8 + chars[j].to_digit(8).unwrap_or(0);
                        j += 1;
                        cnt += 1;
                    }
                    if val != 0 && val <= 0xFF && let Some(ch) = char::from_u32(val) {
                        out.push(ch);
                        i = j;
                        changed = true;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    changed.then_some(out)
}

const MAX_PRINTF_PASSES: usize = 256;
const MAX_PRINTF_OUT_BYTES: usize = 64 * 1024;

fn decode_printf_literal(s: &str) -> String {
    decode_printf_escapes(s).unwrap_or_else(|| s.to_string())
}

/// Expand a POSIX `printf` format string repeating over all remaining arguments (`C1`), e.g.:
/// `printf '%s' 'c' 'at ' '.' 'en' 'v'` -> `"cat .env"`.
fn expand_posix_printf(args: &[String]) -> Option<String> {
    let mut iter = args.iter().skip_while(|a| a.as_str() == "--");
    let fmt = iter.next()?;
    let rest: Vec<&str> = iter.map(String::as_str).collect();
    if rest.is_empty() {
        return Some(decode_printf_literal(fmt));
    }
    let fb = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len() + rest.iter().map(|s| s.len()).sum::<usize>());
    let mut arg_idx = 0usize;

    for _ in 0..MAX_PRINTF_PASSES {
        let mut consumed = false;
        let mut lit_start = 0usize;
        let mut i = 0usize;
        while i < fb.len() && out.len() < MAX_PRINTF_OUT_BYTES {
            if fb[i] != b'%' {
                i += 1;
                continue;
            }
            if i > lit_start {
                out.push_str(&decode_printf_literal(&fmt[lit_start..i]));
            }
            if fb.get(i + 1) == Some(&b'%') {
                out.push('%');
                i += 2;
                lit_start = i;
                continue;
            }
            let mut j = i + 1;
            while j < fb.len() && matches!(fb[j], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
                j += 1;
            }
            if fb.get(j) == Some(&b'*') {
                if arg_idx < rest.len() {
                    arg_idx += 1;
                }
                consumed = true;
                j += 1;
            } else {
                while j < fb.len() && fb[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if fb.get(j) == Some(&b'.') {
                j += 1;
                if fb.get(j) == Some(&b'*') {
                    if arg_idx < rest.len() {
                        arg_idx += 1;
                    }
                    consumed = true;
                    j += 1;
                } else {
                    while j < fb.len() && fb[j].is_ascii_digit() {
                        j += 1;
                    }
                }
            }
            while j < fb.len() && matches!(fb[j], b'h' | b'l' | b'j' | b't' | b'z') {
                j += 1;
            }
            if let Some(&spec) = fb.get(j)
                && matches!(
                    spec,
                    b's' | b'b' | b'c' | b'q' | b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'f'
                        | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A'
                )
            {
                let arg = rest.get(arg_idx).copied().unwrap_or("");
                if arg_idx < rest.len() {
                    arg_idx += 1;
                }
                consumed = true;
                match spec {
                    b'b' => out.push_str(&decode_printf_literal(arg)),
                    b'c' => {
                        if let Some(ch) = arg.chars().next() {
                            out.push(ch);
                        }
                    }
                    _ => out.push_str(arg),
                }
                i = j + 1;
                lit_start = i;
            } else {
                out.push('%');
                i += 1;
                lit_start = i;
            }
        }
        if lit_start < fb.len() && out.len() < MAX_PRINTF_OUT_BYTES {
            out.push_str(&decode_printf_literal(&fmt[lit_start..]));
        }
        if !consumed || arg_idx >= rest.len() || out.len() >= MAX_PRINTF_OUT_BYTES {
            break;
        }
    }
    Some(out)
}

/// Reconstruct a single `printf` / `echo` emission chunk plus whether it appends a trailing `\n`.
pub(super) fn reconstruct_emitter_chunk(cmd: &str, args: &[String]) -> Option<(String, bool)> {
    if args.is_empty() {
        return None;
    }
    if cmd == "printf" {
        return expand_posix_printf(args).map(|s| (s, false));
    }
    let mut suppress_nl = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a.starts_with('-')
            && a.len() >= 2
            && a.as_bytes()[1..].iter().all(|b| matches!(b, b'n' | b'e' | b'E'))
        {
            if a.contains('n') {
                suppress_nl = true;
            }
            idx += 1;
        } else {
            break;
        }
    }
    let rest: Vec<&str> = args[idx..].iter().map(String::as_str).collect();
    if rest.is_empty() {
        return if suppress_nl {
            Some((String::new(), false))
        } else {
            Some(("\n".to_string(), false))
        };
    }
    let joined = rest.join(" ");
    let decoded = decode_printf_escapes(&joined).unwrap_or(joined);
    Some((decoded, !suppress_nl))
}

/// Concatenated stream of sequential `echo`/`printf` payloads feeding the same interpreter,
/// process substitution, command group, or custom FD-dup (`>&3`) (`C1`).
#[derive(Debug, Clone)]
pub(super) struct CombinedEmitterStream {
    pub(super) payload: String,
    pub(super) strict_sh: bool,
    pub(super) scan_inline: bool,
    pub(super) link_flag: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EmitterStreamKey {
    CustomFd(String),
    ProcSubst(usize),
    Group(usize),
    ExecStdout,
    Cmd(usize),
}

/// Collect and concatenate sequential `echo -n`/`echo`/`printf` payloads across commands inside
/// the same process-substitution, pipe group, `exec > >(...)`, or custom `>&N` FD-dup stream (`C1`).
pub(super) fn collect_combined_emitter_streams(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    link_op_tainted: bool,
) -> Vec<CombinedEmitterStream> {
    let mut by_cmd: Vec<Vec<&ShellWord>> = vec![Vec::new(); metas.len()];
    let mut custom_fds: Vec<Option<String>> = vec![None; metas.len()];
    for w in &parsed.words {
        if w.is_redir_target && w.is_fd_dup && is_non_stdio_fd_dup(&w.assembled) {
            if let Some(slot) = custom_fds.get_mut(w.cmd_idx) {
                let fd = w.assembled.strip_suffix('-').unwrap_or(&w.assembled);
                *slot = Some(fd.to_string());
            }
            continue;
        }
        if !w.is_fd_dup
            && !w.is_redir_target
            && !w.is_env_assign
            && !w.is_herestring_operand
            && let Some(bucket) = by_cmd.get_mut(w.cmd_idx)
        {
            bucket.push(w);
        }
    }

    let has_exec_proc_subst = metas.iter().any(|m| {
        m.cmd_base.as_deref() == Some("exec") && m.has_proc_subst_arg && m.pipe_has_interpreter
    });

    let mut keys: Vec<EmitterStreamKey> = Vec::new();
    let mut streams: Vec<CombinedEmitterStream> = Vec::new();

    for (cmd_idx, words) in by_cmd.iter().enumerate() {
        if words.is_empty() {
            continue;
        }
        let meta = &metas[cmd_idx];
        if !(meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup) {
            continue;
        }
        let unwrap = unwrap_command_wrappers(words, |_| {});
        if unwrap.cmd_pos >= words.len() {
            continue;
        }
        let base = cmd_base_lower(&words[unwrap.cmd_pos].assembled);
        if !matches!(base.as_str(), "echo" | "printf") {
            continue;
        }
        let args: Vec<String> = words[unwrap.cmd_pos + 1..]
            .iter()
            .map(|w| w.assembled.clone())
            .collect();
        let Some((chunk, add_nl)) = reconstruct_emitter_chunk(&base, &args) else {
            continue;
        };

        let key = if let Some(fd) = custom_fds[cmd_idx].clone() {
            EmitterStreamKey::CustomFd(fd)
        } else if let Some((ps_idx, _)) = parsed
            .proc_subst_edges
            .iter()
            .enumerate()
            .filter(|(_, e)| cmd_idx >= e.start_cmd_idx && cmd_idx <= e.end_cmd_idx)
            .min_by_key(|(_, e)| e.end_cmd_idx.saturating_sub(e.start_cmd_idx))
        {
            EmitterStreamKey::ProcSubst(ps_idx)
        } else if let Some((grp_idx, _)) = parsed
            .group_edges
            .iter()
            .enumerate()
            .filter(|(_, e)| cmd_idx >= e.start_cmd_idx && cmd_idx <= e.end_cmd_idx)
            .min_by_key(|(_, e)| e.end_cmd_idx.saturating_sub(e.start_cmd_idx))
        {
            EmitterStreamKey::Group(grp_idx)
        } else if has_exec_proc_subst {
            EmitterStreamKey::ExecStdout
        } else {
            EmitterStreamKey::Cmd(cmd_idx)
        };

        let strict_sh = meta.pipe_has_shell_interp;
        let scan_inline = meta.pipe_has_inline_interp || meta.in_proc_subst || meta.has_custom_fd_dup;
        let link_flag = link_op_tainted || meta.is_link_op;

        if let Some(pos) = keys.iter().position(|k| k == &key) {
            let entry = &mut streams[pos];
            if entry.payload.len() < MAX_PRINTF_OUT_BYTES {
                entry.payload.push_str(&chunk);
                if add_nl {
                    entry.payload.push('\n');
                }
            }
            entry.strict_sh |= strict_sh;
            entry.scan_inline |= scan_inline;
            entry.link_flag |= link_flag;
        } else {
            let mut payload = chunk;
            if add_nl {
                payload.push('\n');
            }
            keys.push(key);
            streams.push(CombinedEmitterStream {
                payload,
                strict_sh,
                scan_inline,
                link_flag,
            });
        }
    }

    streams
}

/// Return `true` iff a heredoc on `hd_cmd_idx` is executed directly, piped to an interpreter,
/// written to a file (`> script.sh`, `tee`, `dd`), or chained with subsequent execution (`&& sh`,
/// `chmod +x`, `./script.sh`, `python3`, etc.) (`H2`).
pub(super) fn heredoc_is_executed_or_written(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    hd_cmd_idx: usize,
) -> bool {
    let Some(hd_meta) = metas.get(hd_cmd_idx) else {
        return false;
    };
    let hd_cmd = hd_meta.cmd_base.as_deref();
    if hd_meta.has_file_redir
        || hd_meta.pipe_has_shell_interp
        || hd_meta.pipe_has_interpreter
        || hd_cmd.is_some_and(|c| {
            is_shell_interpreter(c)
                || is_inline_code_interpreter(c)
                || is_awk_cmd(c)
                || is_sed_cmd(c)
                || matches!(c, "tee" | "dd" | "install" | "source" | "." | "eval")
        })
    {
        return true;
    }
    let hd_pipe_group = parsed
        .words
        .iter()
        .find(|w| w.cmd_idx == hd_cmd_idx)
        .map(|w| w.pipe_group);
    // Check downstream pipeline writers (`| tee`, `| dd`, `| ... > file`) and subsequent chained
    // execution commands (e.g., `chmod +x`, `sh`, `./script`).
    for (ci, m) in metas.iter().enumerate() {
        if ci <= hd_cmd_idx {
            continue;
        }
        let same_pipe = hd_pipe_group.is_some_and(|pg| {
            parsed.words.iter().any(|w| w.cmd_idx == ci && w.pipe_group == pg)
        });
        if same_pipe
            && (m.has_file_redir
                || m.cmd_base
                    .as_deref()
                    .is_some_and(|b| matches!(b, "tee" | "dd" | "install" | "sponge")))
        {
            return true;
        }
        if let Some(base) = m.cmd_base.as_deref()
            && (is_shell_interpreter(base)
                || is_inline_code_interpreter(base)
                || matches!(base, "chmod" | "source" | "." | "eval" | "exec" | "xargs"))
        {
            return true;
        }
    }
    parsed.words.iter().any(|w| {
        w.cmd_idx > hd_cmd_idx
            && w.is_cmd_pos
            && (w.assembled.starts_with("./") || w.assembled.starts_with('/'))
    })
}

/// Detect unrestricted recursive workspace-root secret dumps (`grep -rn "" .`, `rg -uuu "" .`,
/// `rg --no-ignore --hidden`, `ag -u`, `fd -HI`, `find . -exec cat`, `tar`/`zip` archiving `.`)
/// while sparing targeted subdirectory searches (`rg foo src/`, `grep -rn bar crates/`) (`H2`).
pub(super) fn check_workspace_root_sweep(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let mut by_cmd: Vec<Vec<&ShellWord>> = vec![Vec::new(); metas.len()];
    for w in &parsed.words {
        if !w.is_fd_dup
            && !w.is_redir_target
            && !w.is_env_assign
            && !w.is_herestring_operand
            && let Some(bucket) = by_cmd.get_mut(w.cmd_idx)
        {
            bucket.push(w);
        }
    }

    let mut hits = Vec::new();
    let mut extra_find_hits: Vec<ShellTargetHit> = Vec::new();
    let mut push_sweep = |tok: &str| {
        let hit = ShellTargetHit {
            rule_id: "guard.shell.workspace-root-sweep",
            matched_token: tok.to_string(),
            intent: ScanIntent::ReadOnly,
            non_grantable_reason: Some("workspace_root_secret_sweep"),
            is_dir_target: false,
        };
        if !hits.contains(&hit) {
            hits.push(hit);
        }
    };

    for (cmd_idx, words) in by_cmd.iter().enumerate() {
        if words.is_empty() {
            continue;
        }
        let unwrap = unwrap_command_wrappers(words, |_| {});
        if unwrap.cmd_pos >= words.len() {
            continue;
        }
        let cmd_word = words[unwrap.cmd_pos];
        let base = cmd_base_lower(&cmd_word.assembled);
        let args = &words[unwrap.cmd_pos + 1..];
        let meta = &metas[cmd_idx];

        if is_grep_cmd(&base) {
            let mut cursor = CommandCursor::new();
            cursor.enter_cmd_pos(base.clone());
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_dd = false;
            for w in args {
                if !saw_dd && w.assembled == "--" {
                    saw_dd = true;
                    let _ = cursor.classify_arg(w, meta, false, &[], false);
                    continue;
                }
                let role = cursor.classify_arg(w, meta, false, &[], false);
                if matches!(role, ArgRole::Operand)
                    && (saw_dd || !w.assembled.starts_with('-'))
                {
                    path_ops.push(w.assembled.as_str());
                }
            }
            let risky_grep = if base == "rg" {
                cursor.is_unrestricted_rg()
            } else {
                cursor.is_recursive_grep()
            };
            if risky_grep {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "ag" | "ack") {
            let mut unrestricted = false;
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_pat = false;
            let mut saw_dd = false;
            for w in args {
                let t = w.assembled.as_str();
                if !saw_dd && t == "--" { saw_dd = true; continue; }
                if !saw_dd && t.starts_with('-') {
                    if matches!(t, "--unrestricted" | "--hidden" | "--skip-vcs-ignores" | "--all-types" | "--search-files")
                        || (!t.starts_with("--") && t[1..].bytes().any(|b| matches!(b, b'u' | b'a')))
                    {
                        unrestricted = true;
                    }
                    continue;
                }
                if !saw_pat {
                    saw_pat = true;
                } else {
                    path_ops.push(t);
                }
            }
            if unrestricted {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "fd" | "fdfind") {
            let mut hidden_or_no_ignore = false;
            let mut has_exec = meta.pipe_has_reader_or_xargs;
            let mut path_ops: Vec<&str> = Vec::new();
            let mut saw_pat = false;
            let mut saw_dd = false;
            let mut skip_next = false;
            for w in args {
                let t = w.assembled.as_str();
                if skip_next { skip_next = false; continue; }
                if !saw_dd && t == "--" { saw_dd = true; continue; }
                if !saw_dd && t.starts_with('-') {
                    if matches!(t, "--hidden" | "--no-ignore" | "--no-ignore-vcs" | "--unrestricted")
                        || (!t.starts_with("--") && t[1..].bytes().any(|b| matches!(b, b'H' | b'I' | b'u')))
                    {
                        hidden_or_no_ignore = true;
                    }
                    if matches!(t, "-x" | "-X" | "--exec" | "--exec-batch") {
                        has_exec = true;
                        break;
                    }
                    if matches!(t, "-e" | "--extension" | "-t" | "--type" | "-d" | "--max-depth" | "-E" | "--exclude") {
                        skip_next = true;
                    }
                    continue;
                }
                if !saw_pat {
                    saw_pat = true;
                } else {
                    path_ops.push(t);
                }
            }
            if hidden_or_no_ignore && has_exec {
                if path_ops.is_empty() {
                    push_sweep(".");
                } else {
                    for op in path_ops {
                        if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                            push_sweep(op);
                        }
                    }
                }
            }
            continue;
        }

        if base == "find" {
            if meta.has_find_symlink_follow {
                extra_find_hits.push(ShellTargetHit {
                    rule_id: "guard.shell.protected-target",
                    matched_token: "find -L/-H/-follow".to_string(),
                    intent: ScanIntent::WriteOrExec,
                    non_grantable_reason: Some("find_symlink_follow"),
                    is_dir_target: false,
                });
            }
            // ADR-0014 §4: screen `-name`/`-iname`/`-path`/`-ipath`/`-wholename`/`-regex`/`-iregex`
            // operands against Tier-2B secret patterns even when neither `-exec` nor a pipe is present.
            let mut expect_pattern = false;
            let mut expect_regex = false;
            for w in args {
                let t = w.assembled.as_str();
                if expect_pattern {
                    expect_pattern = false;
                    if super::deobfuscate::is_secret_targeted_glob_pattern(t) {
                        extra_find_hits.push(ShellTargetHit {
                            rule_id: "guard.search.secret-sweep",
                            matched_token: t.to_string(),
                            intent: ScanIntent::ReadOnly,
                            non_grantable_reason: Some("secret_search_pattern"),
                            is_dir_target: false,
                        });
                    }
                    continue;
                }
                if expect_regex {
                    expect_regex = false;
                    let cleaned = t.replace("\\.", ".").replace(".*", "*");
                    if super::deobfuscate::is_secret_targeted_glob_pattern(&cleaned)
                        || t.to_ascii_lowercase().contains(".env")
                        || t.to_ascii_lowercase().contains("id_rsa")
                        || t.to_ascii_lowercase().contains("id_ed25519")
                        || t.to_ascii_lowercase().contains("credentials")
                        || t.to_ascii_lowercase().contains(".pem")
                        || t.to_ascii_lowercase().contains(".key")
                    {
                        extra_find_hits.push(ShellTargetHit {
                            rule_id: "guard.search.secret-sweep",
                            matched_token: t.to_string(),
                            intent: ScanIntent::ReadOnly,
                            non_grantable_reason: Some("secret_search_pattern"),
                            is_dir_target: false,
                        });
                    }
                    continue;
                }
                let low = t.to_ascii_lowercase();
                if matches!(
                    low.as_str(),
                    "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename"
                ) {
                    expect_pattern = true;
                } else if matches!(low.as_str(), "-regex" | "-iregex") {
                    expect_regex = true;
                }
            }

            if meta.has_find_exec || meta.pipe_has_reader_or_xargs {
                let mut roots: Vec<&str> = Vec::new();
                for w in args {
                    let t = w.assembled.as_str();
                    if t.starts_with('-') || matches!(t, "(" | ")" | "!" | ",") {
                        break;
                    }
                    roots.push(t);
                }
                if roots.is_empty() {
                    push_sweep(".");
                } else {
                    for r in roots {
                        if meta.pipe_has_reader_or_xargs || is_workspace_root_or_sweep_root_ctx(r, ctx) {
                            push_sweep(r);
                        }
                    }
                }
            }
            continue;
        }

        if base == "tar" {
            let mut creating = false;
            let mut skip_next = false;
            let mut path_ops: Vec<&str> = Vec::new();
            for (idx, w) in args.iter().enumerate() {
                let t = w.assembled.as_str();
                if skip_next { skip_next = false; continue; }
                if t == "--create" || is_long_abbrev(t, "--create", 3) {
                    creating = true;
                    continue;
                }
                if t.starts_with("--") {
                    if matches!(t, "--file" | "--directory" | "--exclude" | "--exclude-from") {
                        skip_next = true;
                    }
                    continue;
                }
                if t.starts_with('-') && t.len() >= 2 {
                    let rest = &t[1..];
                    if rest.bytes().any(|b| b == b'c') {
                        creating = true;
                    }
                    if rest.as_bytes().last().is_some_and(|&b| matches!(b, b'f' | b'C')) {
                        skip_next = true;
                    }
                    continue;
                }
                // Classic BSD tar syntax: `tar cf out.tar .`
                if idx == 0 && !t.contains('/') && t.bytes().all(|b| b.is_ascii_alphabetic()) && t.contains('c') {
                    creating = true;
                    if t.contains('f') {
                        skip_next = true;
                    }
                    continue;
                }
                path_ops.push(t);
            }
            if creating {
                for op in path_ops {
                    if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                        push_sweep(op);
                    }
                }
            }
            continue;
        }

        if matches!(base.as_str(), "zip" | "7z" | "7za" | "rsync") {
            let mut skip_next = false;
            let mut saw_dd = false;
            let mut positional: Vec<&str> = Vec::new();
            for w in args {
                let t = w.assembled.as_str();
                if skip_next { skip_next = false; continue; }
                if !saw_dd && t == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && t.starts_with('-') && t != "-" {
                    if (base == "zip" && matches!(t, "-x" | "-i" | "-b"))
                        || (base == "rsync"
                            && matches!(
                                t,
                                "-e" | "--rsh" | "--exclude" | "--exclude-from" | "--include"
                            ))
                    {
                        skip_next = true;
                    }
                    continue;
                }
                positional.push(t);
            }
            let src_ops: &[&str] = match base.as_str() {
                "zip" => positional.get(1..).unwrap_or(&[]),
                "7z" | "7za" => {
                    if positional.first().copied() == Some("a") {
                        positional.get(2..).unwrap_or(&[])
                    } else {
                        &[]
                    }
                }
                "rsync" => {
                    if positional.len() >= 2 {
                        &positional[..positional.len() - 1]
                    } else {
                        &[]
                    }
                }
                _ => &[],
            };
            for op in src_ops {
                if is_workspace_root_or_sweep_root_ctx(op, ctx) {
                    push_sweep(op);
                }
            }
        }
    }

    drop(push_sweep);
    for h in extra_find_hits {
        if !hits.contains(&h) {
            hits.push(h);
        }
    }
    hits
}
