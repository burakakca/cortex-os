//! Direct governance shell bypass detector (`ADR-0022`, `ADR-20261228-A1E4E5`): blocks direct
//! mutating `cortex` CLI subcommands, `gh pr edit` approval-label tampering, and direct nested
//! `sh -c`/`bash -c`/`zsh -c`/`eval`/`pwsh -Command` shells up to `MAX_SHELL_SCAN_DEPTH = 2`.

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CmdMeta, CommandCursor, cmd_base_lower, is_ps_dispatch_cmd, is_shell_dispatch_cmd,
    is_shell_interpreter, summarize_commands,
};
use super::cortex_cli_policy::{
    check_cortex_shell_words, cortex_args_look_mutating, find_unwrapped_cmd_word_idx,
};
#[cfg(test)]
use super::cortex_cli_policy::{
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS, MUTATING_FORBIDDEN_CLI_PATHS, READ_ONLY_SAFE_SPECS,
};
pub(crate) use super::governance_bypass_rules::GovBypassHit;
use super::governance_bypass_rules::{
    contains_github_approval_label, github_approval_label_hit, mutating_cortex_hit,
};
use super::record_var_assign;
use super::secret_globs::{expand_known_vars, is_exec_env_var};
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command, parse_shell_command_ps};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use std::collections::HashMap;

fn is_net_or_script_tool(base_low: &str) -> bool {
    matches!(
        base_low,
        "gh" | "gh.exe"
            | "curl"
            | "curl.exe"
            | "wget"
            | "wget.exe"
            | "http"
            | "irm"
            | "invoke-restmethod"
            | "iwr"
            | "invoke-webrequest"
    )
}

pub(super) fn resolve_simple_echo_subst_word(raw_word: &str) -> Option<String> {
    let (prefix, inner, suffix) =
        if let (Some(s), Some(e)) = (raw_word.find("$("), raw_word.rfind(')')) && e > s + 2 {
            (&raw_word[..s], &raw_word[s + 2..e], &raw_word[e + 1..])
        } else if let (Some(s), Some(e)) = (raw_word.find('`'), raw_word.rfind('`')) && e > s + 1 {
            (&raw_word[..s], &raw_word[s + 1..e], &raw_word[e + 1..])
        } else {
            return None;
        };
    if inner.contains("$(") || inner.contains('`') || inner.contains(')') {
        return None;
    }
    let parsed_inner = parse_shell_command(inner);
    let toks: Vec<&str> = parsed_inner
        .words
        .iter()
        .filter(|w| !w.is_redir_target && !w.is_fd_dup && !w.is_env_assign)
        .map(|w| w.assembled.as_str())
        .collect();
    let head = cmd_base_lower(toks.first()?);
    let args = &toks[1..];
    let lit = match head.as_str() {
        "which" | "command" | "type" => args.iter().find(|p| !p.starts_with('-'))?.to_string(),
        "echo" => {
            let rem: Vec<&str> = args
                .iter()
                .copied()
                .skip_while(|p| matches!(*p, "-n" | "-e" | "-E" | "-ne" | "-en"))
                .collect();
            if rem.is_empty() {
                return None;
            }
            rem.join("")
        }
        _ => return None,
    };
    Some(format!("{prefix}{lit}{suffix}"))
}

pub(super) fn outer_cmd_subst_span(assembled: &str) -> Option<&str> {
    let (start, end) = (assembled.find("$(")?, assembled.rfind(')')?);
    (end > start + 2).then_some(&assembled[start + 2..end])
}

fn scan_nested_shell_child_mode(
    code: &str,
    ps_mode: bool,
    depth: usize,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH {
        return None;
    }
    let mut vs = vars.clone();
    let parsed = if ps_mode { parse_shell_command_ps(code) } else { parse_shell_command(code) };
    detect_governance_bypass_inner(&parsed, code, depth + 1, &mut vs)
}

fn scan_nested_shell_in_place(
    code: &str,
    ps_mode: bool,
    depth: usize,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH {
        return None;
    }
    let parsed = if ps_mode { parse_shell_command_ps(code) } else { parse_shell_command(code) };
    detect_governance_bypass_inner(&parsed, code, depth + 1, vars)
}

fn is_cortex_bin_name(base_low: &str) -> bool {
    matches!(base_low, "cortex" | "cortex.exe")
}

struct GovCmdFlags {
    effective_cmd_pos: bool,
    cmd_has_dispatch: bool,
    cmd_has_xargs: bool,
    exec_redir_tainted: bool,
}

fn scan_gov_env_rhs(
    tok: &str,
    has_config_env: bool,
    ps_mode: bool,
    depth: usize,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    let (key, rhs) = tok.split_once('=')?;
    if !rhs.is_empty() && (is_exec_env_var(key) || has_config_env) {
        let effective = if key.starts_with("GIT_CONFIG_") {
            rhs.strip_prefix('!').unwrap_or(rhs)
        } else {
            rhs
        };
        if let Some(hit) = scan_nested_shell_child_mode(effective, ps_mode, depth, vars) {
            return Some(hit);
        }
        if key == "GIT_CONFIG_PARAMETERS" {
            for part in rhs.split(['\'', '"']) {
                if let Some((_, v)) = part.split_once('=')
                    && !v.is_empty()
                {
                    let inner = v.strip_prefix('!').unwrap_or(v);
                    if let Some(hit) = scan_nested_shell_child_mode(inner, ps_mode, depth, vars) {
                        return Some(hit);
                    }
                }
            }
        }
    }
    None
}

fn flush_gov_cursor_pending(
    cursor: &mut CommandCursor,
    metas: &[CmdMeta],
    ps_mode: bool,
    depth: usize,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if !cursor.eval_args.is_empty() {
        let joined = std::mem::take(&mut cursor.eval_args).join(" ");
        if let Some(hit) = scan_nested_shell_in_place(&joined, ps_mode, depth, vars) {
            return Some(hit);
        }
    }
    if !cursor.pwsh_cmd_args.is_empty() {
        let joined = std::mem::take(&mut cursor.pwsh_cmd_args).join(" ");
        if let Some(hit) = scan_nested_shell_child_mode(&joined, true, depth, vars) {
            return Some(hit);
        }
    }
    if let Some(joined) = cursor.take_joined_pipe_shell_args() {
        let child_ps = metas.get(cursor.current_cmd_idx).is_some_and(|m| m.uses_ps_mode(ps_mode));
        if let Some(hit) = scan_nested_shell_child_mode(&joined, child_ps, depth, vars) {
            return Some(hit);
        }
    }
    None
}

fn check_word_cortex(
    parsed: &ParsedShell,
    idx: usize,
    base_low: &str,
    meta: &super::cmd_classifier::CmdMeta,
    cursor: &CommandCursor,
    flags: GovCmdFlags,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    let word = &parsed.words[idx];
    let var_expanded_cortex = flags.effective_cmd_pos
        && expand_known_vars(&word.assembled, vars)
            .is_some_and(|exp| is_cortex_bin_name(&cmd_base_lower(&exp)));
    let subst_resolved = word
        .had_cmd_subst
        .then(|| resolve_simple_echo_subst_word(&word.assembled))
        .flatten();
    let subst_is_known_other = subst_resolved.as_deref().is_some_and(|s| {
        !is_cortex_bin_name(&cmd_base_lower(s)) && !s.contains(['$', '`', '\'', '"', '\\'])
    });
    let is_cortex = is_cortex_bin_name(base_low)
        || var_expanded_cortex
        || (flags.effective_cmd_pos
            && word.had_cmd_subst
            && (word
                .nested_cmds
                .iter()
                .any(|n| n.to_ascii_lowercase().contains("cortex"))
                || subst_resolved
                    .as_deref()
                    .is_some_and(|s| is_cortex_bin_name(&cmd_base_lower(s)))
                || (!subst_is_known_other && cortex_args_look_mutating(&parsed.words, idx))));
    if is_cortex && (flags.effective_cmd_pos || flags.cmd_has_dispatch) {
        if let Some(hit) =
            check_cortex_shell_words(&parsed.words, idx, meta, flags.exec_redir_tainted)
        {
            return Some(hit);
        }
        if flags.effective_cmd_pos && flags.cmd_has_xargs {
            return Some(mutating_cortex_hit("xargs"));
        }
        if matches!(cursor.active_cmd(), Some("start-process" | "saps" | "start"))
            && parsed.words[..idx].iter().any(|w| {
                w.cmd_idx == word.cmd_idx
                    && !w.is_cmd_pos
                    && !w.is_env_assign
                    && !w.is_redir_target
                    && !w.is_fd_dup
            })
        {
            return Some(mutating_cortex_hit("Start-Process"));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_gov_word_arg(
    word: &ShellWord,
    meta: &CmdMeta,
    cursor: &mut CommandCursor,
    has_config_env: bool,
    cmd_has_dispatch: bool,
    ps_mode: bool,
    depth: usize,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if meta.feeds_shell_pipe(cursor.active_cmd()) {
        cursor.record_pipe_shell_arg(&word.assembled);
        let child_ps = meta.uses_ps_mode(ps_mode);
        if let Some(hit) = scan_nested_shell_child_mode(&word.assembled, child_ps, depth, vars) {
            return Some(hit);
        }
    }

    match cursor.classify_arg(word, meta, depth > 0) {
        ArgRole::ShellCommand(inner) => scan_nested_shell_child_mode(inner, ps_mode, depth, vars),
        ArgRole::Operand => {
            if matches!(
                cursor.active_cmd(),
                Some("export" | "local" | "declare" | "typeset" | "readonly")
            ) {
                record_var_assign(&word.assembled, vars);
                if cursor.active_cmd() == Some("export")
                    && let Some(hit) = scan_gov_env_rhs(&word.assembled, has_config_env, ps_mode, depth, vars)
                {
                    return Some(hit);
                }
            }
            if cmd_has_dispatch {
                let child_ps = ps_mode || cursor.active_cmd().is_some_and(is_ps_dispatch_cmd);
                scan_nested_shell_child_mode(&word.assembled, child_ps, depth, vars)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn detect_governance_bypass_inner(
    parsed: &ParsedShell,
    raw_cmd: &str,
    depth: usize,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    let ps_mode = parsed.ps_mode;
    let metas = summarize_commands(parsed);
    let has_config_env = parsed
        .words
        .iter()
        .any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new();
    let (mut cmd_has_dispatch, mut cmd_has_xargs) = (false, false);
    let mut unwrapped_cmd_idx: Option<usize> = None;
    let mut exec_redir_tainted = false;

    for idx in 0..parsed.words.len() {
        let word = &parsed.words[idx];
        if word.cmd_idx != cursor.current_cmd_idx {
            if let Some(hit) = flush_gov_cursor_pending(&mut cursor, &metas, ps_mode, depth, vars) {
                return Some(hit);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            cmd_has_dispatch = false;
            let unwrapped = find_unwrapped_cmd_word_idx(&parsed.words, word.cmd_idx);
            unwrapped_cmd_idx = unwrapped.map(|(gi, _)| gi);
            cmd_has_xargs = unwrapped.is_some_and(|(_, saw_xargs)| saw_xargs);
            let cur_meta = &metas[word.cmd_idx];
            let is_exec_cmd = cur_meta.cmd_base.as_deref() == Some("exec")
                || unwrapped_cmd_idx
                    .is_some_and(|gi| cmd_base_lower(&parsed.words[gi].assembled) == "exec");
            if is_exec_cmd
                && (cur_meta.has_file_redir
                    || cur_meta.has_heredoc
                    || cur_meta.has_proc_subst_arg
                    || cur_meta.has_custom_fd_dup)
            {
                exec_redir_tainted = true;
            }
        }
        for nested in &word.nested_cmds {
            if let Some(hit) = scan_nested_shell_child_mode(nested, ps_mode, depth, vars) {
                return Some(hit);
            }
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
            && let Some(hit) = scan_nested_shell_child_mode(span, ps_mode, depth, vars)
        {
            return Some(hit);
        }

        let base_low = cmd_base_lower(&word.assembled);
        if word.is_cmd_pos {
            cmd_has_dispatch |= is_shell_dispatch_cmd(&base_low);
            cmd_has_xargs |= base_low == "xargs";
            cursor.enter_cmd_pos(base_low.clone());
        }
        let flags = GovCmdFlags {
            effective_cmd_pos: word.is_cmd_pos || unwrapped_cmd_idx == Some(idx),
            cmd_has_dispatch,
            cmd_has_xargs,
            exec_redir_tainted,
        };
        if let Some(hit) =
            check_word_cortex(parsed, idx, &base_low, &metas[word.cmd_idx], &cursor, flags, vars)
        {
            return Some(hit);
        }

        if word.is_herestring_operand {
            if let Some(m) = metas.get(word.cmd_idx).filter(|m| m.is_shell_exec_target())
                && let Some(hit) =
                    scan_nested_shell_child_mode(&word.assembled, m.uses_ps_mode(ps_mode), depth, vars)
            {
                return Some(hit);
            }
            continue;
        }
        if word.is_env_assign {
            record_var_assign(&word.assembled, vars);
            if let Some(hit) = scan_gov_env_rhs(&word.assembled, has_config_env, ps_mode, depth, vars) {
                return Some(hit);
            }
            continue;
        }
        if word.is_cmd_pos || word.is_redir_target {
            continue;
        }

        if let Some(hit) = scan_gov_word_arg(
            word,
            &metas[word.cmd_idx],
            &mut cursor,
            has_config_env,
            cmd_has_dispatch,
            ps_mode,
            depth,
            vars,
        ) {
            return Some(hit);
        }
    }

    if let Some(hit) = flush_gov_cursor_pending(&mut cursor, &metas, ps_mode, depth, vars) {
        return Some(hit);
    }
    scan_gov_heredocs_and_github_labels(parsed, &metas, raw_cmd, depth, vars)
}

fn scan_gov_heredocs_and_github_labels(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    raw_cmd: &str,
    depth: usize,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    let ps_mode = parsed.ps_mode;
    for hd in &parsed.heredoc_bodies {
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                if let Some(hit) = scan_nested_shell_child_mode(s, ps_mode, depth, vars) {
                    return Some(hit);
                }
            }
            if let Some(span) = outer_cmd_subst_span(&hd.body)
                && !substs.iter().any(|s| s == span)
                && let Some(hit) = scan_nested_shell_child_mode(span, ps_mode, depth, vars)
            {
                return Some(hit);
            }
        }
        if let Some(m) = metas.get(hd.cmd_idx).filter(|m| m.is_shell_exec_target())
            && let Some(hit) =
                scan_nested_shell_child_mode(&hd.body, m.uses_ps_mode(ps_mode), depth, vars)
        {
            return Some(hit);
        }
    }

    let assembled = parsed
        .words
        .iter()
        .map(|w| w.assembled.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let label = contains_github_approval_label(raw_cmd)
        .or_else(|| contains_github_approval_label(&assembled))
        .or_else(|| {
            parsed
                .heredoc_bodies
                .iter()
                .find_map(|h| contains_github_approval_label(&h.body))
        });
    if let Some(lbl) = label {
        let net_or_script = parsed.words.iter().any(|w| {
            let b = cmd_base_lower(&w.assembled);
            is_net_or_script_tool(&b) || is_shell_interpreter(&b) || b == "eval"
        }) || scan_command_subtokens(raw_cmd)
            .iter()
            .any(|(t, _)| is_net_or_script_tool(&cmd_base_lower(t)));
        if net_or_script {
            return Some(github_approval_label_hit(lbl));
        }
    }
    None
}

pub(crate) fn detect_governance_bypass_parsed(
    parsed: &ParsedShell,
    raw_cmd: &str,
) -> Option<GovBypassHit> {
    let mut vars = HashMap::new();
    detect_governance_bypass_inner(parsed, raw_cmd, 0, &mut vars)
}

/// Reject agent shell invocations of mutating `cortex` governance subcommands AND GitHub label
/// bypasses (`ADR-0022`, `ADR-20261228-A1E4E5`).
pub fn detect_forbidden_governance_shell_bypass(cmd_str: &str) -> Option<String> {
    detect_governance_bypass_parsed(&parse_shell_command(cmd_str), cmd_str).map(|h| h.reason)
}

#[cfg(test)]
mod policy_isolation_tests {
    use super::*;

    #[test]
    fn cortex_policy_subcommands_are_strictly_excluded_and_blocked_in_agent_shells() {
        assert!(!READ_ONLY_SAFE_SPECS.iter().any(|s| s.path[0] == "policy"));
        for cmd in [
            "cortex policy show",
            "cortex policy verify",
            "cortex policy reseal",
            "cortex policy sign --signer alice --sign-key ~/.ssh/id_ed25519",
            "cortex policy protect add --tier1 billing/**",
            "cortex policy protect remove --tier2a scripts/**",
            "cortex policy relax-default add .github/workflows/ci.yml",
            "cortex policy ci-block-tier2a off",
        ] {
            let hit = detect_forbidden_governance_shell_bypass(cmd);
            assert!(
                hit.as_deref()
                    .is_some_and(|m| m.contains("POLICY_TAMPER_DETECTED") && m.contains("cortex policy")),
                "expected Tier-1 governance bypass denial for `{cmd}`, got {hit:?}"
            );
        }
        assert!(detect_forbidden_governance_shell_bypass("cortex status").is_none());
        assert!(detect_forbidden_governance_shell_bypass("cortex doctor --json").is_none());
    }

    #[test]
    fn cortex_scip_allows_only_safe_brokered_literals_and_blocks_all_overrides_and_ingest() {
        assert!(CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS.contains(&"scip"));
        assert!(MUTATING_FORBIDDEN_CLI_PATHS.contains(&&["scip", "ingest"][..]));
        for allowed in [
            "cortex scip",
            "cortex scip index",
            "cortex scip --offline",
            "cortex scip --force",
            "cortex scip --json",
            "cortex scip index --force --json",
            "cortex scip index --offline --force --json",
            "cortex scip --json 2>&1",
        ] {
            let hit = detect_forbidden_governance_shell_bypass(allowed);
            assert!(hit.is_none(), "expected safe brokered `{allowed}` allowed, got {hit:?}");
        }

        for blocked in [
            "cortex scip ingest --scip-file a.scip",
            "cortex scip ingest",
            "cortex scip index --direct",
            "cortex scip --direct",
            "cortex scip --cmd 'echo pwn'",
            "cortex scip --cmd=evil",
            "cortex scip --sensitivity public",
            "cortex scip --timeout 600",
            "cortex scip --socket /tmp/x.sock",
            "cortex scip --cortex-home /tmp/x",
            "cortex scip --code-db /tmp/x.sqlite",
            "cortex scip --profile /tmp/x.sb",
            "cortex scip --linux-sandbox-script /tmp/x.sh",
            "cortex scip --scip-file a.scip",
            "cortex scip --ci-ephemeral",
            "cortex scip --workspace /tmp",
            "cortex scip --force$(id)",
            "cortex scip --force=true",
            "cortex scip index index",
            "cortex scip $FLAG",
            "cortex scip --force*",
            "cortex --direct scip",
            "bash -c 'cortex scip --direct'",
        ] {
            let hit = detect_forbidden_governance_shell_bypass(blocked);
            assert!(
                hit.as_deref()
                    .is_some_and(|m| m.contains("POLICY_TAMPER_DETECTED") && m.contains("cortex scip")),
                "expected governance bypass denial for `{blocked}`, got {hit:?}"
            );
        }
    }
}
