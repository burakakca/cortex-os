//! Governance shell bypass detector (`GAP-02` & `GAP-07`): mutating `cortex` subcommands
//! (`approve`, `decide`, `adr`, `init`, `bootstrap`, `calibrate`, `synthesize-rule`, `critic`,
//! `export-rule`, `outbox`, `feedback`, `ui`), GitHub approval labels, here-strings, heredoc
//! bodies, piped interpreter stdin, and fail-closed max recursion depth.

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, is_awk_cmd, is_bypass_interpreter,
    is_inline_code_interpreter, is_python_cmd, is_sed_cmd, is_shell_interpreter,
    summarize_commands,
};
use super::deobfuscate::{
    collapse_script_string_concats, deobfuscate_variants, glob_matches_cortex, is_exec_env_var,
};
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};

const MUTATING_CORTEX_SUBCOMMANDS: &[&str] = &[
    "approve", "decide", "adr", "init", "bootstrap", "calibrate",
    "synthesize-rule", "export-rule", "outbox", "feedback", "ui",
];

fn is_critic_synthesize_flag(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low == "--synthesize-rule" || low.starts_with("--synthesize-rule=")
}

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
        if is_cmd && is_bypass_interpreter(&base_low) { saw_interp = true; }
        if base_low == "cortex" && (is_cmd || saw_interp) {
            for (offset, (next_tok, next_is_cmd)) in subtokens[idx + 1..].iter().enumerate() {
                if *next_is_cmd { break; }
                if next_tok.starts_with('-') { continue; }
                let sub_low = next_tok.to_ascii_lowercase();
                if MUTATING_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
                    return Some(mutating_cortex_hit(&sub_low));
                }
                if sub_low == "critic" {
                    for (flag_tok, flag_is_cmd) in &subtokens[idx + 1 + offset + 1..] {
                        if *flag_is_cmd { break; }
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

fn detect_cortex_bypass_in_code(code: &str) -> Option<GovBypassHit> {
    detect_cortex_bypass_in_subtokens(&scan_command_subtokens(code), true).or_else(|| {
        collapse_script_string_concats(code)
            .and_then(|c| detect_cortex_bypass_in_subtokens(&scan_command_subtokens(&c), true))
    })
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
    let (prefix, inner, suffix) = if let (Some(s), Some(e)) = (raw_word.find("$("), raw_word.rfind(')')) && e > s + 2 {
        (&raw_word[..s], &raw_word[s + 2..e], &raw_word[e + 1..])
    } else if let (Some(s), Some(e)) = (raw_word.find('`'), raw_word.rfind('`')) && e > s + 1 {
        (&raw_word[..s], &raw_word[s + 1..e], &raw_word[e + 1..])
    } else {
        return None;
    };
    let mut parts = inner.split_whitespace();
    let head = cmd_base_lower(parts.next()?);
    fn trim_q(s: &str) -> &str { s.trim_matches('\'').trim_matches('"') }
    let lit = match head.as_str() {
        "which" | "command" | "type" => parts.find(|p| !p.starts_with('-')).map(trim_q)?.to_string(),
        "echo" => {
            let args: Vec<&str> = parts.skip_while(|p| matches!(*p, "-n" | "-e" | "-E")).map(trim_q).collect();
            if args.is_empty() { return None; }
            args.join("")
        }
        "printf" => {
            let mut rem: Vec<&str> = parts.skip_while(|p| *p == "--").map(trim_q).collect();
            if rem.is_empty() { return None; }
            let fmt = rem.remove(0);
            if rem.is_empty() {
                fmt.to_string()
            } else if fmt == "%s" {
                rem.concat()
            } else {
                let mut out = fmt.to_string();
                for a in rem { out = out.replacen("%s", a, 1); }
                out
            }
        }
        _ => return None,
    };
    Some(format!("{prefix}{lit}{suffix}"))
}

pub(super) fn outer_cmd_subst_span(assembled: &str) -> Option<&str> {
    let (start, end) = (assembled.find("$(")?, assembled.rfind(')')?);
    (end > start + 2).then_some(&assembled[start + 2..end])
}

fn scan_nested_shell(code: &str, depth: usize) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH { return Some(max_depth_hit()); }
    detect_governance_bypass_inner(&parse_shell_command(code), code, depth + 1)
}

fn check_cortex_subcmd(words: &[ShellWord], idx: usize) -> Option<GovBypassHit> {
    let word = &words[idx];
    for (offset, next) in words[idx + 1..].iter().enumerate() {
        if next.is_cmd_pos || next.cmd_idx != word.cmd_idx { break; }
        if next.is_redir_target || next.assembled.starts_with('-') { continue; }
        let sub_low = next.assembled.to_ascii_lowercase();
        if MUTATING_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
            return Some(mutating_cortex_hit(&sub_low));
        }
        let mut is_critic = sub_low == "critic";
        for v in deobfuscate_variants(&next.assembled).variants {
            let v_low = v.to_ascii_lowercase();
            if MUTATING_CORTEX_SUBCOMMANDS.contains(&v_low.as_str()) {
                return Some(mutating_cortex_hit(&v_low));
            }
            if v_low == "critic" {
                is_critic = true;
            }
        }
        if is_critic {
            for arg in &words[idx + 1 + offset + 1..] {
                if arg.is_cmd_pos || arg.cmd_idx != word.cmd_idx { break; }
                if arg.is_redir_target { continue; }
                if is_critic_synthesize_flag(&arg.assembled)
                    || is_critic_synthesize_flag(&arg.raw)
                    || deobfuscate_variants(&arg.assembled)
                        .variants
                        .iter()
                        .any(|v| is_critic_synthesize_flag(v))
                {
                    return Some(mutating_cortex_hit("critic --synthesize-rule"));
                }
            }
        }
        break;
    }
    None
}

fn detect_governance_bypass_inner(parsed: &ParsedShell, raw_cmd: &str, depth: usize) -> Option<GovBypassHit> {
    let metas = summarize_commands(parsed);
    let has_config_env = parsed.words.iter().any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new(&parsed.shadowed_cmds);
    let (mut cmd_has_interp, mut cmd_has_xargs) = (false, false);

    let scan_env_rhs = |tok: &str| -> Option<GovBypassHit> {
        let (key, rhs) = tok.split_once('=')?;
        if !rhs.is_empty() && (is_exec_env_var(key) || has_config_env || rhs.chars().any(char::is_whitespace)) {
            return scan_nested_shell(rhs, depth);
        }
        None
    };

    for idx in 0..parsed.words.len() {
        let word = &parsed.words[idx];
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                if let Some(hit) = scan_nested_shell(&joined, depth) { return Some(hit); }
            }
            if !cursor.shadow_args.is_empty() {
                let joined = cursor.shadow_args.join(" ");
                cursor.shadow_args.clear();
                if let Some(hit) = scan_nested_shell(&joined, depth) { return Some(hit); }
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            cmd_has_interp = false;
            cmd_has_xargs = false;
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
            cmd_has_xargs |= base_low == "xargs";
            cursor.enter_cmd_pos(base_low.clone());
        }
        let is_cortex = base_low == "cortex"
            || (word.is_cmd_pos
                && ((word.had_cmd_subst
                    && (word.nested_cmds.iter().any(|n| n.to_ascii_lowercase().contains("cortex"))
                        || resolve_simple_echo_subst_word(&word.assembled)
                            .is_some_and(|s| cmd_base_lower(&s) == "cortex")
                        || check_cortex_subcmd(&parsed.words, idx).is_some()))
                    || (word.has_unquoted_glob && glob_matches_cortex(&word.assembled))
                    || deobfuscate_variants(&word.assembled).variants.iter().any(|v| {
                        cmd_base_lower(v) == "cortex" || (word.has_unquoted_glob && glob_matches_cortex(v))
                    })));
        if is_cortex && (word.is_cmd_pos || cmd_has_interp) {
            if let Some(hit) = check_cortex_subcmd(&parsed.words, idx) { return Some(hit); }
            let meta = &metas[word.cmd_idx];
            if word.is_cmd_pos && cmd_has_xargs && (meta.is_piped || meta.has_heredoc || meta.has_file_redir) {
                return Some(mutating_cortex_hit("xargs"));
            }
        }

        if word.is_herestring_operand {
            if let Some(hit) = scan_nested_shell(&word.assembled, depth).or_else(|| detect_cortex_bypass_in_code(&word.assembled)) {
                return Some(hit);
            }
            continue;
        }
        if word.is_env_assign {
            if let Some(hit) = scan_env_rhs(&word.assembled) { return Some(hit); }
            continue;
        }
        if word.is_cmd_pos || word.is_redir_target { continue; }

        let meta = &metas[word.cmd_idx];
        if meta.pipe_has_interpreter
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
            && let Some(hit) = scan_nested_shell(&word.assembled, depth).or_else(|| detect_cortex_bypass_in_code(&word.assembled))
        {
            return Some(hit);
        }

        match cursor.classify_arg(word, meta, depth > 0) {
            ArgRole::ShellCommand(inner) => {
                if let Some(hit) = scan_nested_shell(inner, depth) { return Some(hit); }
            }
            ArgRole::InlineScript { code, recurse_shell, .. } => {
                if let Some(hit) = detect_cortex_bypass_in_code(code) { return Some(hit); }
                if recurse_shell && let Some(hit) = scan_nested_shell(code, depth) { return Some(hit); }
            }
            ArgRole::Operand => {
                if cursor.active_cmd() == Some("export") && let Some(hit) = scan_env_rhs(&word.assembled) {
                    return Some(hit);
                }
                if cursor.is_active_shadowed() {
                    cursor.shadow_args.push(word.assembled.clone());
                    if let Some(hit) = scan_nested_shell(&word.assembled, depth)
                        .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
                    {
                        return Some(hit);
                    }
                } else if cmd_has_interp
                    && let Some(hit) = scan_nested_shell(&word.assembled, depth)
                        .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
                {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }

    if !cursor.eval_args.is_empty() && let Some(hit) = scan_nested_shell(&cursor.eval_args.join(" "), depth) {
        return Some(hit);
    }
    if !cursor.shadow_args.is_empty() && let Some(hit) = scan_nested_shell(&cursor.shadow_args.join(" "), depth) {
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
        if let Some(hit) = scan_nested_shell(&hd.body, depth).or_else(|| detect_cortex_bypass_in_code(&hd.body)) {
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
/// subcommands AND GitHub label bypasses.
pub fn detect_forbidden_governance_shell_bypass(cmd_str: &str) -> Option<String> {
    detect_governance_bypass_parsed(&parse_shell_command(cmd_str), cmd_str).map(|h| h.reason)
}