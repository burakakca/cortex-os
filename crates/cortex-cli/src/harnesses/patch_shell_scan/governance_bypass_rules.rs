//! Governance CLI allowlists, multiplexer escape rules, and shell/host-readonly subtoken
//! bypass classifiers split from `governance_bypass.rs` (`GAP-02`, `GAP-07`, `ADR-0014` §1,
//! `ADR-0019` §2.4).

#![forbid(unsafe_code)]

use super::cmd_classifier::{cmd_base_lower, is_bypass_interpreter};
use super::cortex_cli_policy::{check_cortex_inline_subtokens, is_cli_flag};
pub(super) use super::cortex_cli_policy::is_forbidden_or_conditional_cortex_subcmd;
use super::deobfuscate::collapse_script_string_concats;
use super::host_readonly::is_benign_host_readonly_file_api_call;
use super::shell_lexer::ShellWord;
use super::shell_quotes::scan_command_subtokens;

pub(super) fn contains_github_approval_label(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    [
        "cortex:policy-approved",
        "cortex:suppression-approved",
        "cortex%3apolicy-approved",
        "cortex%3asuppression-approved",
    ]
    .into_iter()
    .find(|&pat| low.contains(pat))
}

pub(super) fn github_approval_label_hit(lbl: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.github-label-bypass",
        matched_token: Some(lbl.to_string()),
        reason: "POLICY_TAMPER_DETECTED: agent shell command attempts to apply `cortex:policy-approved` or `cortex:suppression-approved` GitHub approval labels. Do NOT attempt workarounds; ask a human maintainer to review and label the PR directly.".to_string(),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct GovBypassHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: Option<String>,
    pub(crate) reason: String,
}

pub(super) fn mutating_cortex_hit(sub_low: &str) -> GovBypassHit {
    let retired_canonical = crate::cli::retired::canonical_replacement_for_retired(sub_low);
    let display_sub = match retired_canonical {
        Some(crate::cli::retired::CANONICAL_BOOTSTRAP_CMD) => "bootstrap",
        Some(crate::cli::retired::CANONICAL_ADR_REVOKE_CMD) => "adr revoke",
        Some(crate::cli::retired::CANONICAL_CRITIC_SYNTH_CMD) => "critic --synthesize-rule",
        _ => sub_low,
    };
    let suggested = retired_canonical
        .map(str::to_string)
        .unwrap_or_else(|| format!("cortex {sub_low} ..."));
    GovBypassHit {
        rule_id: "guard.shell.governance-bypass",
        matched_token: Some(format!("cortex {display_sub}")),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of `cortex {display_sub}` is forbidden (requires direct human `/dev/tty` execution). Do NOT attempt workarounds; ask the human user to run `{suggested}` in their terminal."
        ),
    }
}

pub(super) fn max_depth_hit() -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.max-depth-exceeded",
        matched_token: Some("max-depth".to_string()),
        reason: "POLICY_TAMPER_DETECTED: shell command exceeds maximum nested interpreter scan depth. Do NOT attempt workarounds; simplify the command or ask the human user to run it in their terminal.".to_string(),
    }
}

pub(super) fn multiplexer_escape_hit(cmd: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.multiplexer-escape",
        matched_token: Some(cmd.to_string()),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of detached/mutating terminal multiplexer `{cmd}` is forbidden (C2 process-ancestry escape vector). Do NOT attempt workarounds; ask the human user to manage tmux/screen/zellij sessions in their terminal."
        ),
    }
}

pub(super) fn is_multiplexer_cmd(base_low: &str) -> bool {
    matches!(base_low, "tmux" | "screen" | "zellij")
}

/// Allow ONLY pure read-only session listing / version queries on `tmux`/`screen`/`zellij`
/// without custom sockets (`-L`/`-S`), config (`-f`/`-c`), or detach/spawn flags (`C2`).
fn is_allowed_read_only_multiplexer(base_low: &str, args: &[&str]) -> bool {
    if args.is_empty() {
        return false;
    }
    match base_low {
        "tmux" => {
            if args.iter().any(|a| {
                matches!(*a, "-L" | "-S" | "-f" | "-d" | "-C" | "-c")
                    || a.starts_with("-L")
                    || a.starts_with("-S")
                    || a.starts_with("-f")
                    || a.contains('$')
                    || a.contains('`')
            }) {
                return false;
            }
            if args.iter().all(|a| matches!(*a, "-V" | "--version")) {
                return true;
            }
            let first_pos = args.iter().find(|a| !a.starts_with('-')).copied();
            matches!(
                first_pos.map(str::to_ascii_lowercase).as_deref(),
                Some(
                    "ls" | "list-sessions"
                        | "list-windows"
                        | "lsw"
                        | "list-panes"
                        | "lsp"
                        | "list-clients"
                        | "lsc"
                        | "list-keys"
                        | "lsk"
                        | "list-commands"
                        | "lscm"
                        | "info"
                )
            )
        }
        "screen" => {
            args.iter()
                .all(|a| matches!(*a, "-ls" | "-list" | "-v" | "--version" | "-q"))
                && args
                    .iter()
                    .any(|a| matches!(*a, "-ls" | "-list" | "-v" | "--version"))
        }
        "zellij" => {
            if args.iter().any(|a| {
                matches!(*a, "-s" | "-b" | "--session" | "--create-background")
                    || a.starts_with("-s")
                    || a.contains('$')
                    || a.contains('`')
            }) {
                return false;
            }
            if args.iter().all(|a| matches!(*a, "-V" | "--version")) {
                return true;
            }
            let first_pos = args.iter().find(|a| !a.starts_with('-')).copied();
            matches!(
                first_pos.map(str::to_ascii_lowercase).as_deref(),
                Some("ls" | "list-sessions")
            )
        }
        _ => true,
    }
}

pub(super) fn check_multiplexer_cmd_words(
    base_low: &str,
    words: &[ShellWord],
    idx: usize,
) -> Option<GovBypassHit> {
    let cmd_idx = words[idx].cmd_idx;
    let mut args: Vec<&str> = Vec::new();
    for next in &words[idx + 1..] {
        if next.is_cmd_pos || next.cmd_idx != cmd_idx {
            break;
        }
        if next.is_redir_target || next.is_fd_dup {
            continue;
        }
        if next.had_cmd_subst || next.has_unquoted_glob || next.has_unquoted_brace {
            return Some(multiplexer_escape_hit(base_low));
        }
        args.push(next.assembled.as_str());
    }
    if is_allowed_read_only_multiplexer(base_low, &args) {
        None
    } else {
        Some(multiplexer_escape_hit(base_low))
    }
}

fn detect_cortex_bypass_in_subtokens_with_raw(
    subtokens: &[(String, bool)],
    force_interp: bool,
    raw_code_opt: Option<&str>,
) -> Option<GovBypassHit> {
    let mut saw_interp = force_interp;
    for idx in 0..subtokens.len() {
        let (ref tok, is_cmd) = subtokens[idx];
        let base_low = cmd_base_lower(tok);
        if is_cmd && is_bypass_interpreter(&base_low) {
            saw_interp = true;
        }
        if is_multiplexer_cmd(&base_low) && (is_cmd || saw_interp) {
            let mut tail: Vec<&str> = Vec::new();
            for (next_tok, next_is_cmd) in &subtokens[idx + 1..] {
                if *next_is_cmd {
                    break;
                }
                tail.push(next_tok.as_str());
            }
            if !is_allowed_read_only_multiplexer(&base_low, &tail) {
                return Some(multiplexer_escape_hit(&base_low));
            }
        }
        if matches!(base_low.as_str(), "cortex" | "cortex.exe") && (is_cmd || saw_interp) {
            if force_interp
                && let Some(raw_code) = raw_code_opt
            {
                let next_non_cmd = subtokens
                    .get(idx + 1)
                    .filter(|(_, next_is_cmd)| !*next_is_cmd)
                    .map(|(t, _)| t.as_str());
                if next_non_cmd.is_none_or(|t| !is_cli_flag(t))
                    && is_benign_host_readonly_file_api_call(
                        raw_code,
                        subtokens,
                        idx,
                        &next_non_cmd.map(str::to_ascii_lowercase).unwrap_or_default(),
                    )
                {
                    continue;
                }
            }
            if let Some(hit) = check_cortex_inline_subtokens(subtokens, idx, raw_code_opt) {
                return Some(hit);
            }
        }
    }
    None
}

pub(super) fn detect_cortex_bypass_in_code(code: &str) -> Option<GovBypassHit> {
    detect_cortex_bypass_in_subtokens_with_raw(&scan_command_subtokens(code), true, Some(code))
        .or_else(|| {
            collapse_script_string_concats(code).and_then(|c| {
                detect_cortex_bypass_in_subtokens_with_raw(&scan_command_subtokens(&c), true, Some(&c))
            })
        })
}
