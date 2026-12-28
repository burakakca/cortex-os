//! `ADR-0020` / `ADR-0022` read-only workspace path confinement for verified `ReadOnlySafe`
//! `cortex` CLI invocations in direct shell commands.

#![forbid(unsafe_code)]

use super::cmd_classifier::{CmdMeta, cmd_base_lower};
use super::cortex_cli_policy::{
    CortexCliClass, classify_cortex_cli_tokens, find_unwrapped_cmd_word_idx,
    word_has_dynamic_cortex_expansion,
};
use super::cortex_cli_policy_table::is_cli_flag;
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::shell_cwd::{ShellCwdState, SingleHit, check_single};
use super::shell_lexer::{ParsedShell, ShellWord};
use crate::harnesses::path_namei::resolve_kernel_abs_preserving_tail;
use crate::harnesses::path_policy::{PathContext, extract_ws_rel_segments_ctx};
use cortex_core::grants::{eq_path_ci, strip_file_uri_prefix, strip_path_prefix_ci};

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
    pub(super) fn is_ro_operand(&self, word_idx: usize, eff_cwd: &ShellCwdState) -> bool {
        word_idx > self.cortex_word_idx && !eff_cwd.cwd_home && !eff_cwd.cwd_tainted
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
        .and_then(|(gi, _)| {
            matches!(cmd_base_lower(&parsed.words[gi].assembled).as_str(), "cortex" | "cortex.exe")
                .then_some(gi)
        })
        .or_else(|| {
            parsed.words.iter().position(|w| {
                w.cmd_idx == cmd_idx
                    && w.is_cmd_pos
                    && matches!(cmd_base_lower(&w.assembled).as_str(), "cortex" | "cortex.exe")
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
        allow_glob_guidance: false,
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
            allow_glob_guidance: false,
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
