//! Host-language inline-script verification and `ADR-0020` read-only workspace path confinement
//! for verified `ReadOnlySafe` `cortex` CLI invocations (`ADR-0022` §2.2 & §2.4).

#![forbid(unsafe_code)]

use super::cmd_classifier::{CmdMeta, cmd_base_lower};
use super::cortex_cli_policy::{
    CortexCliClass, classify_cortex_cli_tokens, find_unwrapped_cmd_word_idx,
    word_has_dynamic_cortex_expansion,
};
use super::cortex_cli_policy_table::is_cli_flag;
use super::governance_bypass_rules::{GovBypassHit, mutating_cortex_hit};
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::shell_cwd::{ShellCwdState, SingleHit, check_single};
use super::shell_lexer::{ParsedShell, ShellWord};
use crate::harnesses::path_namei::resolve_kernel_abs_preserving_tail;
use crate::harnesses::path_policy::{PathContext, extract_ws_rel_segments_ctx, is_secret_segments};
use cortex_core::grants::{eq_path_ci, strip_file_uri_prefix, strip_path_prefix_ci};

fn is_inline_workspace_confined_rel_path(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(['/', '\\', '~', '$', '%'])
        || trimmed.contains(['\\', '\0', '$', '`', '%', '*', '?', '[', '{'])
        || trimmed.contains("://")
        || trimmed.starts_with("file:")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        return false;
    }
    let segs: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    !segs.is_empty() && !segs.contains(&"..") && !is_secret_segments(&segs)
}

/// Verify that a quoted `'cortex'` argv tail in host-language code consists EXCLUSIVELY of static
/// quoted string literals separated by `,`, `[`, `]`, `)`, and whitespace matching `expected_tail`
/// 1-to-1 (rejecting bare variables like `status`/`p`, `(`, `{`, `+`, `*`, `.`, `%`, `f'...'`, `;`).
fn inline_argv_tail_matches_strict_literals(after: &str, expected_tail: &[&str]) -> bool {
    let bytes = after.as_bytes();
    let (mut i, mut lits) = (0usize, Vec::with_capacity(expected_tail.len()));
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b')' => i += 1,
            q @ (b'\'' | b'"') => {
                let start = i + 1;
                i = start;
                while i < bytes.len() && bytes[i] != q {
                    if matches!(bytes[i], b'\\' | b'$' | b'`' | b'{' | b'(') {
                        return false;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return false;
                }
                lits.push(&after[start..i]);
                i += 1;
            }
            _ => return false,
        }
    }
    lits.len() == expected_tail.len() && lits.iter().zip(expected_tail.iter()).all(|(a, b)| a == b)
}

fn verify_inline_cortex_raw_context(raw: &str, tok: &str, tail: &[&str]) -> bool {
    let raw_low = raw.to_ascii_lowercase();
    for bad in [
        "chdir",
        "cwd",
        "environ",
        "putenv",
        "setenv",
        "process.env",
        "lambda",
        "function",
        "=>",
        "getattr",
        "setattr",
        "importlib",
        "eval(",
        "exec(",
        "compile(",
        "def ",
        "def\t",
        "def\n",
    ] {
        if raw_low.contains(bad) {
            return false;
        }
    }
    let tok_low = tok.to_ascii_lowercase();
    let Some(pos) = raw_low.find(&tok_low) else {
        return false;
    };
    let end = pos + tok_low.len();
    let prev = pos
        .checked_sub(1)
        .and_then(|p| raw.as_bytes().get(p))
        .copied();
    let next = raw.as_bytes().get(end).copied();
    if let Some(q @ (b'\'' | b'"')) = prev {
        // Reject f-strings / template prefixes (`f'...'`, `rf'...'`, `fr'...'`).
        let mut prefix_idx = pos - 1;
        while prefix_idx > 0 && raw.as_bytes()[prefix_idx - 1].is_ascii_alphabetic() {
            prefix_idx -= 1;
            if matches!(raw.as_bytes()[prefix_idx], b'f' | b'F') {
                return false;
            }
        }
        if next == Some(q) {
            return inline_argv_tail_matches_strict_literals(&raw[end + 1..], tail);
        }
        if next.is_some_and(|b| b.is_ascii_whitespace()) {
            let rest = &raw[end..];
            let Some(close_rel) = rest.bytes().position(|b| b == q) else {
                return false;
            };
            let inside = &rest[..close_rel];
            let after_close = &rest[close_rel + 1..];
            if inside.contains(['\\', '$', '`', '(', '{', ';', '|', '&', '<', '>']) {
                return false;
            }
            return after_close
                .bytes()
                .all(|b| b.is_ascii_whitespace() || b == b')');
        }
        return false;
    }
    // Unquoted `cortex` (e.g. heredoc / herestring / piped raw shell text).
    if raw[..pos].contains(['(', ')']) {
        return false;
    }
    !raw[end..].contains(['(', '{', ';', '+', '<', '>', '$', '`', '|', '&'])
}

/// Validate a non-file-API `cortex` occurrence inside host-language inline code or nested scripts
/// (`force_interp == true`). Fails closed on empty/truncated tails, host expression delimiters,
/// unquoted host variables, context mutation, and out-of-workspace/secret operands.
pub(super) fn check_cortex_inline_subtokens(
    subtokens: &[(String, bool)],
    idx: usize,
    raw_code_opt: Option<&str>,
) -> Option<GovBypassHit> {
    let tail: Vec<&str> = subtokens[idx + 1..]
        .iter()
        .take_while(|(_, next_is_cmd)| !*next_is_cmd)
        .map(|(t, _)| t.as_str())
        .collect();
    if tail.is_empty()
        || idx + 1 + tail.len() < subtokens.len()
        || subtokens
            .iter()
            .filter(|(t, _)| matches!(cmd_base_lower(t).as_str(), "cortex" | "cortex.exe"))
            .count()
            > 1
        || subtokens[..idx]
            .iter()
            .any(|(t, is_cmd)| *is_cmd && matches!(cmd_base_lower(t).as_str(), "cd" | "pushd"))
    {
        return Some(mutating_cortex_hit("inline-script"));
    }
    if let Some(raw) = raw_code_opt
        && !verify_inline_cortex_raw_context(raw, &subtokens[idx].0, &tail)
    {
        return Some(mutating_cortex_hit("inline-script"));
    }
    let (workspace_confined, pos_token_idx) = match classify_cortex_cli_tokens(&tail) {
        CortexCliClass::ReadOnlySafe {
            workspace_confined,
            pos_token_idx,
        } => (workspace_confined, pos_token_idx),
        CortexCliClass::MutatingForbidden(label) | CortexCliClass::UnknownOrAmbiguous(label) => {
            return Some(mutating_cortex_hit(&label));
        }
    };
    if workspace_confined
        && let Some(pi) = pos_token_idx
        && !is_inline_workspace_confined_rel_path(tail[pi])
    {
        return Some(mutating_cortex_hit(&format!("{} ({})", tail[0], tail[pi])));
    }
    let is_critic_cmd = tail
        .iter()
        .find(|t| !is_cli_flag(t))
        .is_some_and(|t| *t == "critic");
    if is_critic_cmd {
        for (j, &t) in tail.iter().enumerate() {
            if let Some(val) = t
                .strip_prefix("--files=")
                .or_else(|| (t == "--files").then(|| tail.get(j + 1).copied()).flatten())
            {
                if val.split(',').any(|item| {
                    !item.trim().is_empty() && !is_inline_workspace_confined_rel_path(item)
                }) {
                    return Some(mutating_cortex_hit("critic --files"));
                }
            } else if let Some(val) = t
                .strip_prefix("--diff=")
                .or_else(|| (t == "--diff").then(|| tail.get(j + 1).copied()).flatten())
            {
                if !is_inline_workspace_confined_rel_path(val) {
                    return Some(mutating_cortex_hit("critic --diff"));
                }
            } else if let Some(val) = t.strip_prefix("--candidates-json=").or_else(|| {
                (t == "--candidates-json")
                    .then(|| tail.get(j + 1).copied())
                    .flatten()
            }) {
                let trimmed = val.trim();
                if !trimmed.starts_with(['[', '{'])
                    && !is_inline_workspace_confined_rel_path(trimmed)
                {
                    return Some(mutating_cortex_hit("critic --candidates-json"));
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CortexArgCheck {
    WorkspaceConfinedPos,
    CriticFiles,
    CriticDiff,
    CriticCandidatesJson,
}

/// Read-only scan mode for verified `ReadOnlySafe` `cortex` shell commands inside
/// `protected_targets.rs` (`ADR-0022` §2.4, `ADR-0020` read-only confinement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CortexRoScanMode {
    cortex_word_idx: usize,
    checks: Vec<(usize, CortexArgCheck)>,
}

impl CortexRoScanMode {
    pub(super) fn is_ro_operand(
        &self,
        word_idx: usize,
        eff_cwd: &ShellCwdState,
        eval_tainted: bool,
    ) -> bool {
        word_idx > self.cortex_word_idx
            && !eval_tainted
            && !eff_cwd.cwd_home
            && !eff_cwd.cwd_tainted
    }
}

/// Classify `cmd_idx` for read-only `cortex` operand scanning in `protected_targets.rs`.
pub(super) fn classify_cortex_cmd_for_scan(
    parsed: &ParsedShell,
    meta: &CmdMeta,
    cmd_idx: usize,
) -> Option<CortexRoScanMode> {
    if meta.has_file_redir || meta.has_heredoc || meta.has_proc_subst_arg {
        return None;
    }
    let cortex_word_idx = find_unwrapped_cmd_word_idx(&parsed.words, cmd_idx)
        .and_then(|(gi, _)| (cmd_base_lower(&parsed.words[gi].assembled) == "cortex").then_some(gi))
        .or_else(|| {
            parsed.words.iter().position(|w| {
                w.cmd_idx == cmd_idx && w.is_cmd_pos && cmd_base_lower(&w.assembled) == "cortex"
            })
        })?;
    if word_has_dynamic_cortex_expansion(&parsed.words[cortex_word_idx])
        || parsed
            .words
            .iter()
            .any(|w| w.cmd_idx == cmd_idx && w.is_herestring_operand)
    {
        return None;
    }
    let (mut arg_tokens, mut arg_word_indices) = (Vec::new(), Vec::new());
    for (offset, w) in parsed.words[cortex_word_idx + 1..].iter().enumerate() {
        if w.is_cmd_pos || w.cmd_idx != cmd_idx {
            break;
        }
        if w.is_redir_target || w.is_fd_dup {
            continue;
        }
        if word_has_dynamic_cortex_expansion(w) {
            return None;
        }
        arg_tokens.push(w.assembled.as_str());
        arg_word_indices.push(cortex_word_idx + 1 + offset);
    }
    match classify_cortex_cli_tokens(&arg_tokens) {
        CortexCliClass::ReadOnlySafe {
            workspace_confined,
            pos_token_idx,
        } => {
            let mut checks = Vec::new();
            if workspace_confined
                && let Some(ti) = pos_token_idx
                && let Some(&wi) = arg_word_indices.get(ti)
            {
                checks.push((wi, CortexArgCheck::WorkspaceConfinedPos));
            }
            if let Some(ti) = arg_tokens.iter().position(|t| !is_cli_flag(t))
                && arg_tokens[ti] == "critic"
            {
                let mut k = ti + 1;
                while k < arg_tokens.len() {
                    let arg_tok = arg_tokens[k];
                    let mapped = [
                        ("--files", CortexArgCheck::CriticFiles),
                        ("--diff", CortexArgCheck::CriticDiff),
                        ("--candidates-json", CortexArgCheck::CriticCandidatesJson),
                    ];
                    for (flag, kind) in mapped {
                        if arg_tok.starts_with(flag)
                            && arg_tok.as_bytes().get(flag.len()) == Some(&b'=')
                        {
                            checks.push((arg_word_indices[k], kind));
                        } else if arg_tok == flag && k + 1 < arg_tokens.len() {
                            checks.push((arg_word_indices[k + 1], kind));
                            k += 1;
                        }
                    }
                    k += 1;
                }
            }
            Some(CortexRoScanMode {
                cortex_word_idx,
                checks,
            })
        }
        CortexCliClass::MutatingForbidden(_) | CortexCliClass::UnknownOrAmbiguous(_) => None,
    }
}

fn is_workspace_confined_path(raw: &str, eff_cwd: &ShellCwdState, ctx: &PathContext<'_>) -> bool {
    if eff_cwd.cwd_home || eff_cwd.cwd_tainted {
        return false;
    }
    let cand = eff_cwd.rebase_rel(raw).unwrap_or_else(|| raw.to_string());
    if extract_ws_rel_segments_ctx(&cand, ctx).is_none() {
        return false;
    }
    let norm = strip_file_uri_prefix(cand.trim()).replace('\\', "/");
    let ws_res = ctx.ws_resolved();
    let abs_input = if norm.starts_with('/') {
        norm
    } else {
        format!(
            "{}/{}",
            ws_res.trim_end_matches('/'),
            norm.trim_start_matches('/')
        )
    };
    let Some(abs_canon) = resolve_kernel_abs_preserving_tail(&abs_input) else {
        return false;
    };
    eq_path_ci(&abs_canon, &ws_res) || strip_path_prefix_ci(&abs_canon, &ws_res).is_some()
}

fn confined_path_hit(tok: String) -> ShellTargetHit {
    ShellTargetHit {
        rule_id: "guard.shell.protected-target",
        matched_token: tok,
        intent: ScanIntent::ReadOnly,
        non_grantable_reason: Some("workspace_confined_cli_path"),
        is_dir_target: false,
    }
}

fn check_ro_single_confined(
    val: &str,
    has_unquoted_glob: bool,
    eff_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<ShellTargetHit> {
    if let Some(SingleHit::Protected(tok)) = check_single(
        val,
        false,
        ScanIntent::ReadOnly,
        has_unquoted_glob,
        false,
        eff_cwd,
        ctx,
    ) {
        return Some(ShellTargetHit {
            rule_id: "guard.shell.protected-target",
            matched_token: tok,
            intent: ScanIntent::ReadOnly,
            non_grantable_reason: None,
            is_dir_target: false,
        });
    }
    (!is_workspace_confined_path(val, eff_cwd, ctx)).then(|| confined_path_hit(val.to_string()))
}

/// Enforce workspace confinement and comma-delimited secret checking on positional path operands
/// of `adr lint` / `rules pack verify` and file-reading flags of `critic` (`--files`, `--diff`,
/// `--candidates-json`), denying external paths, symlink escapes, and secrets even under `hands_off`.
pub(super) fn check_cortex_ro_confined_arg(
    mode: &CortexRoScanMode,
    word_idx: usize,
    word: &ShellWord,
    eff_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<ShellTargetHit> {
    let (_, kind) = mode.checks.iter().find(|(wi, _)| *wi == word_idx)?;
    match kind {
        CortexArgCheck::WorkspaceConfinedPos => {
            (!is_workspace_confined_path(&word.assembled, eff_cwd, ctx))
                .then(|| confined_path_hit(word.assembled.clone()))
        }
        CortexArgCheck::CriticFiles => {
            let raw = word
                .assembled
                .strip_prefix("--files=")
                .unwrap_or(&word.assembled);
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .find_map(|item| {
                    check_ro_single_confined(item, word.has_unquoted_glob, eff_cwd, ctx)
                })
        }
        CortexArgCheck::CriticDiff => {
            let val = word
                .assembled
                .strip_prefix("--diff=")
                .unwrap_or(&word.assembled)
                .trim();
            check_ro_single_confined(val, word.has_unquoted_glob, eff_cwd, ctx)
        }
        CortexArgCheck::CriticCandidatesJson => {
            let val = word
                .assembled
                .strip_prefix("--candidates-json=")
                .unwrap_or(&word.assembled)
                .trim();
            if val.starts_with(['[', '{']) {
                return None;
            }
            check_ro_single_confined(val, word.has_unquoted_glob, eff_cwd, ctx)
        }
    }
}
