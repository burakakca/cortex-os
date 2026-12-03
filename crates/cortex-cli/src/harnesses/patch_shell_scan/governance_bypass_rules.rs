//! Governance CLI allowlists, multiplexer escape rules, and subtoken/delegation bypass
//! classifiers split from `governance_bypass.rs` (`GAP-02`, `GAP-07`, `ADR-0014` §1).

#![forbid(unsafe_code)]

use super::cmd_classifier::{cmd_base_lower, is_bypass_interpreter};
use super::deobfuscate::collapse_script_string_concats;
use super::host_readonly::is_benign_host_readonly_file_api_call;
use super::shell_lexer::ShellWord;
use super::shell_quotes::scan_command_subtokens;

/// Strict read-only allowlist of `cortex` subcommands permitted from agent shells (`#3`, `#34`).
pub(crate) const READ_ONLY_CORTEX_SUBCOMMANDS: &[&str] = &[
    "status", "doctor", "recall", "ci-check", "stats", "eval", "critic", "help",
];

/// Complete list of single-token privileged/mutating `cortex` subcommands blocked in delegation
/// prompt scans (`ADR-0017` §4.2, dynamically cross-checked against `cli::Commands` in unit tests).
pub(crate) const FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS: &[&str] = &[
    "approve",
    "reject",
    "decide",
    "adr",
    "grant",
    "policy",
    "init",
    "bootstrap",
    "upgrade",
    "service",
    "calibrate",
    "synthesize-rule",
    "export-rule",
    "outbox",
    "feedback",
    "ui",
    "rules",
    "sync",
    "gc",
    "toolchain",
    "ingest-hook",
    "consolidate",
    "serve",
    "relay",
    "orchestrate",
    "tui",
    "devcontainer",
    "mcp-stdio",
    "hook-agy",
    "hook-gemini",
    "hook-claude",
    "hook-cursor",
    "hook-opencode",
    "hook-pi",
];

/// Conditional `cortex` subcommands handled by targeted argument/sub-action inspection in
/// delegation prompts (`ADR-0017` §4.2 & §4.3).
#[cfg(test)]
pub(crate) const CONDITIONAL_DELEGATION_CORTEX_SUBCOMMANDS: &[&str] = &[
    "scip", "critic", "spec", "audit",
];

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

pub(super) fn is_read_only_cortex_subcmd(sub_low: &str) -> bool {
    READ_ONLY_CORTEX_SUBCOMMANDS.contains(&sub_low)
}

pub(super) fn is_critic_synthesize_flag(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low == "--synthesize-rule"
        || low.starts_with("--synthesize-rule=")
        || low.starts_with("--syn")
        || tok.contains('$')
        || tok.contains('`')
}

/// Strict literal allowlist for safe brokered `cortex scip` invocations from agent shells.
pub(super) fn is_allowed_safe_brokered_scip(args: &[&str]) -> bool {
    let flags = match args.first().copied() {
        Some("index") => &args[1..],
        _ => args,
    };
    flags
        .iter()
        .all(|tok| matches!(*tok, "--offline" | "--force" | "--json"))
}

#[derive(Debug, Clone)]
pub(crate) struct GovBypassHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: Option<String>,
    pub(crate) reason: String,
}

pub(super) fn mutating_cortex_hit(sub_low: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.governance-bypass",
        matched_token: Some(format!("cortex {sub_low}")),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of `cortex {sub_low}` is forbidden (requires direct human `/dev/tty` execution). Do NOT attempt workarounds; ask the human user to run `cortex {sub_low} ...` in their terminal."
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

pub(super) fn is_forbidden_or_conditional_cortex_subcmd(sub_low: &str) -> bool {
    FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS.contains(&sub_low)
        || matches!(sub_low, "scip" | "critic" | "spec" | "audit")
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
        if base_low == "cortex" && (is_cmd || saw_interp) {
            let mut saw_flag_before_sub = false;
            for (offset, (next_tok, next_is_cmd)) in subtokens[idx + 1..].iter().enumerate() {
                if *next_is_cmd {
                    break;
                }
                if next_tok.starts_with('-') {
                    saw_flag_before_sub = true;
                    continue;
                }
                let sub_low = next_tok.to_ascii_lowercase();
                if force_interp
                    && !saw_flag_before_sub
                    && let Some(raw_code) = raw_code_opt
                    && is_benign_host_readonly_file_api_call(raw_code, subtokens, idx, &sub_low)
                {
                    break;
                }
                if sub_low == "scip" {
                    let mut tail: Vec<&str> = Vec::new();
                    for (arg_tok, arg_is_cmd) in &subtokens[idx + 1 + offset + 1..] {
                        if *arg_is_cmd {
                            break;
                        }
                        tail.push(arg_tok.as_str());
                    }
                    if saw_flag_before_sub
                        || tail.iter().any(|t| t.contains('$') || t.contains('`'))
                        || !is_allowed_safe_brokered_scip(&tail)
                    {
                        return Some(mutating_cortex_hit("scip"));
                    }
                    break;
                }
                if !is_read_only_cortex_subcmd(&sub_low) {
                    return Some(mutating_cortex_hit(&sub_low));
                }
                if sub_low == "critic" {
                    for (flag_tok, flag_is_cmd) in &subtokens[idx + 1 + offset + 1..] {
                        if *flag_is_cmd {
                            break;
                        }
                        if is_critic_synthesize_flag(flag_tok) {
                            return Some(mutating_cortex_hit("critic --synthesize-rule"));
                        }
                    }
                }
                break;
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

/// Detect forbidden mutating `cortex` governance CLI commands and GitHub approval labels inside
/// delegation/scheduling prompt text (`ADR-0014` §1, amended by `ADR-0017` §4) without false-firing
/// on ordinary English prose words like `"screen"` or `"cortex codebase"`.
pub(crate) fn detect_delegation_prompt_governance_bypass(text: &str) -> Option<GovBypassHit> {
    fn is_boolean_global_flag(flag_low: &str) -> bool {
        flag_low.contains('=')
            || matches!(
                flag_low,
                "-v" | "--version" | "-h" | "--help" | "--ast-grep" | "--json" | "-q" | "--quiet" | "--verbose"
            )
    }

    fn matches_conditional_subaction(tail: &[(String, bool)], target: &str) -> bool {
        let mut expecting_flag_val = false;
        for (tok, is_cmd) in tail {
            if *is_cmd {
                break;
            }
            if tok.starts_with('-') {
                let flag_low = tok.to_ascii_lowercase();
                expecting_flag_val = !is_boolean_global_flag(&flag_low);
                continue;
            }
            if tok.eq_ignore_ascii_case(target) {
                return true;
            }
            if expecting_flag_val {
                expecting_flag_val = false;
                continue;
            }
            break;
        }
        false
    }

    fn check_subtokens(subtokens: &[(String, bool)]) -> Option<GovBypassHit> {
        for idx in 0..subtokens.len() {
            let base_low = cmd_base_lower(&subtokens[idx].0);
            if base_low != "cortex" {
                continue;
            }
            let mut saw_flag_before_sub = false;
            let mut expecting_flag_val = false;
            for (offset, (next_tok, next_is_cmd)) in subtokens[idx + 1..].iter().enumerate() {
                if *next_is_cmd {
                    break;
                }
                if next_tok.starts_with('-') {
                    saw_flag_before_sub = true;
                    let flag_low = next_tok.to_ascii_lowercase();
                    expecting_flag_val = !is_boolean_global_flag(&flag_low);
                    continue;
                }
                let sub_low = next_tok.to_ascii_lowercase();
                let after = &subtokens[idx + 1 + offset + 1..];

                // `ADR-0017` §4.3: Evaluate full subcommand dispatcher BEFORE consuming a token
                // as an intervening flag value (closes `cortex --json approve|scip|critic|spec|audit`).
                if sub_low == "scip" {
                    let mut tail: Vec<&str> = Vec::new();
                    for (arg_tok, arg_is_cmd) in after {
                        if *arg_is_cmd {
                            break;
                        }
                        tail.push(arg_tok.as_str());
                    }
                    if saw_flag_before_sub
                        || tail.iter().any(|t| t.contains('$') || t.contains('`'))
                        || !is_allowed_safe_brokered_scip(&tail)
                    {
                        return Some(mutating_cortex_hit("scip"));
                    }
                    break;
                }
                if FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
                    return Some(mutating_cortex_hit(&sub_low));
                }
                if sub_low == "critic" {
                    for (flag_tok, flag_is_cmd) in after {
                        if *flag_is_cmd {
                            break;
                        }
                        if is_critic_synthesize_flag(flag_tok) {
                            return Some(mutating_cortex_hit("critic --synthesize-rule"));
                        }
                    }
                    break;
                }
                if sub_low == "spec" {
                    if matches_conditional_subaction(after, "to-adr") {
                        return Some(mutating_cortex_hit("spec to-adr"));
                    }
                    if !expecting_flag_val {
                        break;
                    }
                    expecting_flag_val = false;
                    continue;
                }
                if sub_low == "audit" {
                    if matches_conditional_subaction(after, "export") {
                        return Some(mutating_cortex_hit("audit export"));
                    }
                    if !expecting_flag_val {
                        break;
                    }
                    expecting_flag_val = false;
                    continue;
                }
                if is_read_only_cortex_subcmd(&sub_low) && !expecting_flag_val {
                    break;
                }
                if expecting_flag_val {
                    expecting_flag_val = false;
                    continue;
                }
                break;
            }
        }
        None
    }

    if let Some(lbl) = contains_github_approval_label(text) {
        return Some(github_approval_label_hit(lbl));
    }
    if let Some(hit) = check_subtokens(&scan_command_subtokens(text)) {
        return Some(hit);
    }
    if let Some(collapsed) = collapse_script_string_concats(text) {
        if let Some(lbl) = contains_github_approval_label(&collapsed) {
            return Some(github_approval_label_hit(lbl));
        }
        if let Some(hit) = check_subtokens(&scan_command_subtokens(&collapsed)) {
            return Some(hit);
        }
    }
    None
}
