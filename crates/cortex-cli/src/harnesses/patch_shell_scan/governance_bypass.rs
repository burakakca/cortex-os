//! Governance shell bypass detector (`GAP-02` & `GAP-07`): mutating `cortex` subcommands
//! (`approve`, `decide`, `adr`, `init`, `bootstrap`), GitHub approval labels, here-strings,
//! heredoc bodies, piped interpreter stdin, and fail-closed max recursion depth.

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, is_awk_cmd, is_bypass_interpreter,
    is_inline_code_interpreter, is_python_cmd, is_sed_cmd, is_shell_interpreter,
    summarize_commands,
};
use super::home_env::deobfuscate_variants;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};

const MUTATING_CORTEX_SUBCOMMANDS: &[&str] = &["approve", "decide", "adr", "init", "bootstrap"];

#[derive(Debug, Clone)]
pub(crate) struct GovBypassHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: Option<String>,
    pub(crate) reason: String,
}

fn mutating_cortex_hit(sub_low: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.governance-bypass",
        matched_token: Some(format!("cortex {sub_low}")),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of `cortex {sub_low}` is forbidden (requires direct human `/dev/tty` execution). Do NOT attempt workarounds; ask the human user to run `cortex {sub_low} ...` in their terminal."
        ),
    }
}

fn max_depth_hit() -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.max-depth-exceeded",
        matched_token: Some("max-depth".to_string()),
        reason: "POLICY_TAMPER_DETECTED: shell command exceeds maximum nested interpreter scan depth. Do NOT attempt workarounds; simplify the command or ask the human user to run it in their terminal.".to_string(),
    }
}

fn detect_cortex_bypass_in_subtokens(subtokens: &[(String, bool)], force_interp: bool) -> Option<GovBypassHit> {
    let mut saw_interp = force_interp;
    for idx in 0..subtokens.len() {
        let (ref tok, is_cmd) = subtokens[idx];
        let base_low = cmd_base_lower(tok);
        if is_cmd && is_bypass_interpreter(&base_low) {
            saw_interp = true;
        }
        if base_low == "cortex" && (is_cmd || saw_interp) {
            for (next_tok, next_is_cmd) in &subtokens[idx + 1..] {
                if *next_is_cmd { break; }
                if next_tok.starts_with('-') { continue; }
                let sub_low = next_tok.to_ascii_lowercase();
                if MUTATING_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
                    return Some(mutating_cortex_hit(&sub_low));
                }
                break;
            }
        }
    }
    None
}

fn contains_github_approval_label(text: &str) -> Option<&'static str> {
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

fn is_net_or_script_tool(base_low: &str) -> bool {
    is_python_cmd(base_low)
        || is_inline_code_interpreter(base_low)
        || matches!(base_low, "gh" | "curl" | "wget" | "http")
}

fn resolve_simple_echo_subst_word(raw_word: &str) -> Option<String> {
    let (start, end) = (raw_word.find("$(")?, raw_word.rfind(')')?);
    if end <= start + 2 {
        return None;
    }
    let mut parts = raw_word[start + 2..end].split_whitespace();
    if !matches!(parts.next()?, "echo" | "printf") {
        return None;
    }
    let lit = parts.next()?.trim_matches('\'').trim_matches('"');
    Some(format!("{}{}{}", &raw_word[..start], lit, &raw_word[end + 1..]))
}

pub(super) fn outer_cmd_subst_span(assembled: &str) -> Option<&str> {
    let (start, end) = (assembled.find("$(")?, assembled.rfind(')')?);
    (end > start + 2).then_some(&assembled[start + 2..end])
}

fn scan_nested_shell(code: &str, depth: usize) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH {
        return Some(max_depth_hit());
    }
    detect_governance_bypass_inner(&parse_shell_command(code), code, depth + 1)
}

fn check_cortex_subcmd(words: &[ShellWord], idx: usize) -> Option<GovBypassHit> {
    let word = &words[idx];
    for next in &words[idx + 1..] {
        if next.is_cmd_pos || next.cmd_idx != word.cmd_idx { break; }
        if next.is_redir_target || next.assembled.starts_with('-') { continue; }
        let sub_low = next.assembled.to_ascii_lowercase();
        if MUTATING_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
            return Some(mutating_cortex_hit(&sub_low));
        }
        break;
    }
    None
}

fn detect_governance_bypass_inner(parsed: &ParsedShell, raw_cmd: &str, depth: usize) -> Option<GovBypassHit> {
    let metas = summarize_commands(parsed);
    let mut cursor = CommandCursor::new();
    let mut cmd_has_interp = false;

    for idx in 0..parsed.words.len() {
        let word = &parsed.words[idx];
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                if let Some(hit) = scan_nested_shell(&joined, depth) { return Some(hit); }
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            cmd_has_interp = false;
        }
        for nested in &word.nested_cmds {
            if let Some(hit) = scan_nested_shell(nested, depth) { return Some(hit); }
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
            && let Some(hit) = scan_nested_shell(span, depth)
        {
            return Some(hit);
        }

        let base_low = cmd_base_lower(&word.assembled);
        if word.is_cmd_pos {
            cmd_has_interp |= is_bypass_interpreter(&base_low);
            cursor.enter_cmd_pos(base_low.clone());
        }
        let is_cortex = base_low == "cortex"
            || (word.is_cmd_pos
                && ((word.had_cmd_subst
                    && resolve_simple_echo_subst_word(&word.assembled)
                        .is_some_and(|s| cmd_base_lower(&s) == "cortex"))
                    || deobfuscate_variants(&word.assembled)
                        .iter()
                        .any(|v| cmd_base_lower(v) == "cortex")));
        if is_cortex && (word.is_cmd_pos || cmd_has_interp)
            && let Some(hit) = check_cortex_subcmd(&parsed.words, idx)
        {
            return Some(hit);
        }

        if word.is_herestring_operand {
            if let Some(hit) = scan_nested_shell(&word.assembled, depth)
                .or_else(|| detect_cortex_bypass_in_subtokens(&scan_command_subtokens(&word.assembled), true))
            {
                return Some(hit);
            }
            continue;
        }
        if word.is_cmd_pos || word.is_redir_target || word.is_env_assign { continue; }

        let meta = &metas[word.cmd_idx];
        if meta.pipe_has_interpreter
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
            && let Some(hit) = scan_nested_shell(&word.assembled, depth)
                .or_else(|| detect_cortex_bypass_in_subtokens(&scan_command_subtokens(&word.assembled), true))
        {
            return Some(hit);
        }

        match cursor.classify_arg(word, meta, depth > 0) {
            ArgRole::ShellCommand(inner) => {
                if let Some(hit) = scan_nested_shell(inner, depth) { return Some(hit); }
            }
            ArgRole::InlineScript { code, recurse_shell, .. } => {
                if let Some(hit) = detect_cortex_bypass_in_subtokens(&scan_command_subtokens(code), true) {
                    return Some(hit);
                }
                if recurse_shell && let Some(hit) = scan_nested_shell(code, depth) {
                    return Some(hit);
                }
            }
            ArgRole::Operand if cmd_has_interp => {
                if let Some(hit) = scan_nested_shell(&word.assembled, depth)
                    .or_else(|| detect_cortex_bypass_in_subtokens(&scan_command_subtokens(&word.assembled), true))
                {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }

    if !cursor.eval_args.is_empty()
        && let Some(hit) = scan_nested_shell(&cursor.eval_args.join(" "), depth)
    {
        return Some(hit);
    }
    for hd in &parsed.heredoc_bodies {
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                if let Some(hit) = scan_nested_shell(s, depth) { return Some(hit); }
            }
            if let Some(span) = outer_cmd_subst_span(&hd.body)
                && !substs.iter().any(|s| s == span)
                && let Some(hit) = scan_nested_shell(span, depth)
            {
                return Some(hit);
            }
        }
        if let Some(hit) = scan_nested_shell(&hd.body, depth)
            .or_else(|| detect_cortex_bypass_in_subtokens(&scan_command_subtokens(&hd.body), true))
        {
            return Some(hit);
        }
    }

    let assembled = parsed.words.iter().map(|w| w.assembled.as_str()).collect::<Vec<_>>().join(" ");
    let label = contains_github_approval_label(raw_cmd)
        .or_else(|| contains_github_approval_label(&assembled))
        .or_else(|| parsed.heredoc_bodies.iter().find_map(|h| contains_github_approval_label(&h.body)));
    if let Some(lbl) = label {
        let net_or_script = parsed.words.iter().any(|w| {
            let b = cmd_base_lower(&w.assembled);
            is_net_or_script_tool(&b) || is_shell_interpreter(&b) || b == "eval"
        }) || scan_command_subtokens(raw_cmd).iter().any(|(t, _)| is_net_or_script_tool(&cmd_base_lower(t)));
        if net_or_script {
            return Some(GovBypassHit {
                rule_id: "guard.shell.github-label-bypass",
                matched_token: Some(lbl.to_string()),
                reason: "POLICY_TAMPER_DETECTED: agent shell command attempts to apply `cortex:policy-approved` or `cortex:suppression-approved` GitHub approval labels. Do NOT attempt workarounds; ask a human maintainer to review and label the PR directly.".to_string(),
            });
        }
    }
    None
}

pub(crate) fn detect_governance_bypass_parsed(parsed: &ParsedShell, raw_cmd: &str) -> Option<GovBypassHit> {
    detect_governance_bypass_inner(parsed, raw_cmd, 0)
}

/// `GAP-02` & `GAP-07`: Reject agent shell invocations of mutating `cortex` governance
/// subcommands (`approve`, `decide`, `adr`, `init`, `bootstrap`) AND GitHub label bypasses.
pub fn detect_forbidden_governance_shell_bypass(cmd_str: &str) -> Option<String> {
    detect_governance_bypass_parsed(&parse_shell_command(cmd_str), cmd_str).map(|h| h.reason)
}
