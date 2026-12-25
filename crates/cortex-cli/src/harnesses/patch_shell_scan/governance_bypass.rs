//! Governance shell bypass detector (`GAP-02` & `GAP-07`): mutating `cortex` subcommands
//! (`approve`, `decide`, `adr`, `init`, `bootstrap`, `calibrate`, `synthesize-rule`, `critic`,
//! `export-rule`, `outbox`, `feedback`, `ui`), GitHub approval labels, here-strings, heredoc
//! bodies, piped interpreter stdin, and fail-closed max recursion depth.

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, extract_sed_exec_commands, is_awk_cmd,
    is_bypass_interpreter, is_inline_code_interpreter, is_python_cmd, is_sed_cmd,
    is_shell_interpreter, summarize_commands,
};
use super::deobfuscate::{
    collapse_script_string_concats, deobfuscate_variants, expand_ifs_splits, expand_known_vars,
    glob_matches_cortex, is_exec_env_var,
};
use super::shell_lexer::{
    ParsedShell, ShellWord, parse_shell_command, parse_shell_command_no_shadow,
};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use super::wrappers::{collect_combined_emitter_streams, decode_printf_escapes};
use std::collections::HashMap;

use super::cortex_cli_policy::{
    check_cortex_shell_words, cortex_args_look_mutating, find_unwrapped_cmd_word_idx,
};
use super::governance_bypass_rules::{
    check_multiplexer_cmd_words, contains_github_approval_label, detect_cortex_bypass_in_code,
    github_approval_label_hit, is_multiplexer_cmd, max_depth_hit, multiplexer_escape_hit,
    mutating_cortex_hit,
};
use super::powershell::has_powershell_encoded_command;
#[cfg(test)]
use super::cortex_cli_policy::{
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS, MUTATING_FORBIDDEN_CLI_PATHS, READ_ONLY_SAFE_SPECS,
};
pub(crate) use super::governance_bypass_rules::GovBypassHit;

/// Extract quoted string literals (`'...'`, `"..."`, triple-quoted, and `` `...` ``) from
/// host-language inline scripts (`python`, `node`, `ruby`, `perl`, etc.), capped at 256 literals.
fn extract_host_string_literals(code: &str) -> Vec<String> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() && out.len() < 256 {
        let q = chars[i];
        if !matches!(q, '\'' | '"' | '`') {
            i += 1;
            continue;
        }
        let is_triple = matches!(q, '\'' | '"')
            && chars.get(i + 1) == Some(&q)
            && chars.get(i + 2) == Some(&q);
        i += if is_triple { 3 } else { 1 };
        let mut buf = String::new();
        while i < chars.len() {
            if is_triple {
                if chars[i] == q && chars.get(i + 1) == Some(&q) && chars.get(i + 2) == Some(&q) {
                    i += 3;
                    break;
                }
            } else if chars[i] == q {
                i += 1;
                break;
            }
            if chars[i] == '\\' && i + 1 < chars.len() {
                let nxt = chars[i + 1];
                match nxt {
                    'n' => buf.push('\n'),
                    'r' => buf.push('\r'),
                    't' => buf.push('\t'),
                    '\\' | '\'' | '"' | '`' => buf.push(nxt),
                    _ => {
                        buf.push('\\');
                        buf.push(nxt);
                    }
                }
                i += 2;
            } else {
                buf.push(chars[i]);
                i += 1;
            }
        }
        let trimmed = buf.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn literal_may_contain_shell_bypass(lit: &str) -> bool {
    let low = lit.to_ascii_lowercase();
    lit.contains(['$', '`', ';', '|', '&', '\n'])
        || low.contains("cortex")
        || low.contains("tmux")
        || low.contains("screen")
        || low.contains("zellij")
        || low.contains("eval")
        || low.contains("base64")
        || low.contains("printf")
        || low.contains("gh ")
        || low.contains("sh ")
        || low.contains("bash")
        || low.contains("zsh")
        || low.contains("policy-approved")
        || low.contains("suppression-approved")
        || (lit.contains(['*', '?', '[', '{']) && lit.contains(char::is_whitespace))
}

fn scan_nested_shell_host_inline(
    code: &str,
    depth: usize,
    shadowed: &[String],
    eval_tainted: bool,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    if let Some(hit) = detect_cortex_bypass_in_code(code) {
        return Some(hit);
    }
    if depth >= MAX_SHELL_SCAN_DEPTH {
        return Some(max_depth_hit());
    }
    let collapsed = collapse_script_string_concats(code);
    for text in std::iter::once(code).chain(collapsed.as_deref()) {
        // 1. Parse host-language text without POSIX `foo()` function-shadowing recursion so
        //    benign multi-line scripts never trip `MAX_SHELL_SCAN_DEPTH` (`ADR-0014` §4).
        let parsed = parse_shell_command_no_shadow(text);
        let mut sh = shadowed.to_vec();
        let mut et = eval_tainted;
        let mut vs = vars.clone();
        if let Some(hit) =
            detect_governance_bypass_inner(&parsed, text, depth + 1, &mut sh, &mut et, &mut vs)
        {
            return Some(hit);
        }
        // 2. Scan extracted string literals through full POSIX shell deobfuscation
        //    (`expand_known_vars`, `glob_matches_cortex`, `deobfuscate_variants`,
        //    `expand_ifs_splits`, `decode_printf_escapes`) to catch `os.system("c=cortex; $c ...")`.
        for lit in extract_host_string_literals(text) {
            if !literal_may_contain_shell_bypass(&lit) {
                continue;
            }
            let lit_is_compound = lit.contains(char::is_whitespace)
                || lit.contains([';', '|', '&', '$', '`', '(', '{', '<', '>', '\n']);
            if let Some(hit) = scan_nested_shell_child(&lit, depth, shadowed, eval_tainted, vars)
                .or_else(|| lit_is_compound.then(|| detect_cortex_bypass_in_code(&lit)).flatten())
            {
                return Some(hit);
            }
        }
    }
    None
}

/// Public crate entry point for scanning host-language inline workflow scripts (`run_workflow`,
/// `ADR-0014` §1 & §4) with full shell deobfuscation and zero POSIX function-shadowing false positives.
pub(crate) fn scan_host_inline_script_governance(code: &str) -> Option<GovBypassHit> {
    scan_nested_shell_host_inline(code, 0, &[], false, &HashMap::new())
}

fn is_net_or_script_tool(base_low: &str) -> bool {
    is_python_cmd(base_low)
        || is_inline_code_interpreter(base_low)
        || matches!(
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
    let (prefix, inner, suffix) = if let (Some(s), Some(e)) = (raw_word.find("$("), raw_word.rfind(')')) && e > s + 2 {
        (&raw_word[..s], &raw_word[s + 2..e], &raw_word[e + 1..])
    } else if let (Some(s), Some(e)) = (raw_word.find('`'), raw_word.rfind('`')) && e > s + 1 {
        (&raw_word[..s], &raw_word[s + 1..e], &raw_word[e + 1..])
    } else {
        return None;
    };
    if inner.contains("$(") || inner.contains('`') || inner.contains(')') {
        return None;
    }
    let parsed_inner = parse_shell_command_no_shadow(inner);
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
            if rem.is_empty() { return None; }
            let joined = rem.join("");
            decode_printf_escapes(&joined).unwrap_or(joined)
        }
        "printf" => {
            let rem: Vec<&str> = args.iter().copied().skip_while(|p| *p == "--").collect();
            let (&fmt, vals) = rem.split_first()?;
            let expanded = if vals.is_empty() {
                fmt.to_string()
            } else if matches!(fmt, "%s" | "%b") {
                vals.concat()
            } else {
                let mut out = fmt.to_string();
                for a in vals {
                    if out.contains("%s") { out = out.replacen("%s", a, 1); }
                    else if out.contains("%b") { out = out.replacen("%b", a, 1); }
                }
                out
            };
            decode_printf_escapes(&expanded).unwrap_or(expanded)
        }
        _ => return None,
    };
    Some(format!("{prefix}{lit}{suffix}"))
}

pub(super) fn outer_cmd_subst_span(assembled: &str) -> Option<&str> {
    let (start, end) = (assembled.find("$(")?, assembled.rfind(')')?);
    (end > start + 2).then_some(&assembled[start + 2..end])
}

use super::{merge_shadowed, record_var_assign};

fn scan_nested_shell_child(
    code: &str,
    depth: usize,
    shadowed: &[String],
    eval_tainted: bool,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH { return Some(max_depth_hit()); }
    let mut sh = shadowed.to_vec();
    let mut et = eval_tainted;
    let mut vs = vars.clone();
    if let Some(hit) = detect_governance_bypass_inner(&parse_shell_command(code), code, depth + 1, &mut sh, &mut et, &mut vs) {
        return Some(hit);
    }
    for norm in [
        super::powershell_norm::normalize_powershell_command(code),
        super::powershell_norm::expand_powershell_whitespace_escapes(code),
    ]
    .into_iter()
    .flatten()
    {
        let mut sh2 = shadowed.to_vec();
        let mut et2 = eval_tainted;
        let mut vs2 = vars.clone();
        if let Some(hit) = detect_governance_bypass_inner(&parse_shell_command(&norm), &norm, depth + 1, &mut sh2, &mut et2, &mut vs2) {
            return Some(hit);
        }
    }
    None
}

fn scan_nested_shell_in_place(
    code: &str,
    depth: usize,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if depth >= MAX_SHELL_SCAN_DEPTH { return Some(max_depth_hit()); }
    detect_governance_bypass_inner(&parse_shell_command(code), code, depth + 1, shadowed, eval_tainted, vars)
}

fn check_cortex_subcmd(
    words: &[ShellWord],
    idx: usize,
    meta: &super::cmd_classifier::CmdMeta,
    exec_redir_tainted: bool,
) -> Option<GovBypassHit> {
    check_cortex_shell_words(words, idx, meta, exec_redir_tainted)
}

fn is_cortex_bin_name(base_low: &str) -> bool {
    matches!(base_low, "cortex" | "cortex.exe")
}

struct GovCmdFlags {
    effective_cmd_pos: bool,
    cmd_has_interp: bool,
    cmd_has_xargs: bool,
    exec_redir_tainted: bool,
}

fn scan_gov_env_rhs(
    tok: &str,
    has_config_env: bool,
    depth: usize,
    shadowed: &[String],
    eval_tainted: bool,
    vars: &HashMap<String, String>,
) -> Option<GovBypassHit> {
    let (key, rhs) = tok.split_once('=')?;
    if !rhs.is_empty() && (is_exec_env_var(key) || has_config_env || rhs.chars().any(char::is_whitespace)) {
        let effective = if key.starts_with("GIT_CONFIG_") {
            rhs.strip_prefix('!').unwrap_or(rhs)
        } else {
            rhs
        };
        if let Some(hit) = scan_nested_shell_child(effective, depth, shadowed, eval_tainted, vars) {
            return Some(hit);
        }
        if key == "GIT_CONFIG_PARAMETERS" {
            for part in rhs.split(['\'', '"']) {
                if let Some((_, v)) = part.split_once('=')
                    && !v.is_empty()
                {
                    let inner = v.strip_prefix('!').unwrap_or(v);
                    if let Some(hit) = scan_nested_shell_child(inner, depth, shadowed, eval_tainted, vars) {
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
    depth: usize,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if !cursor.eval_args.is_empty() {
        let joined = cursor.eval_args.join(" ");
        cursor.eval_args.clear();
        *eval_tainted = true;
        if let Some(hit) = scan_nested_shell_in_place(&joined, depth, shadowed, eval_tainted, vars) {
            return Some(hit);
        }
    }
    if !cursor.pwsh_cmd_args.is_empty() {
        let joined = std::mem::take(&mut cursor.pwsh_cmd_args).join(" ");
        if let Some(hit) = scan_nested_shell_child(&joined, depth, shadowed, *eval_tainted, vars) {
            return Some(hit);
        }
    }
    if !cursor.shadow_args.is_empty() {
        let joined = cursor.shadow_args.join(" ");
        cursor.shadow_args.clear();
        if let Some(hit) = scan_nested_shell_in_place(&joined, depth, shadowed, eval_tainted, vars) {
            return Some(hit);
        }
    }
    None
}

fn check_word_cortex_or_mux(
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
    let subst_is_known_other = subst_resolved
        .as_deref()
        .is_some_and(|s| !is_cortex_bin_name(&cmd_base_lower(s)) && !s.contains(['$', '`', '\'', '"', '\\']));
    let is_cortex = is_cortex_bin_name(base_low)
        || var_expanded_cortex
        || (flags.effective_cmd_pos
            && ((word.had_cmd_subst
                && (word.nested_cmds.iter().any(|n| n.to_ascii_lowercase().contains("cortex"))
                    || subst_resolved.as_deref().is_some_and(|s| is_cortex_bin_name(&cmd_base_lower(s)))
                    || (!subst_is_known_other && cortex_args_look_mutating(&parsed.words, idx))))
                || (word.has_unquoted_glob && glob_matches_cortex(&word.assembled))
                || deobfuscate_variants(&word.assembled).variants.iter().any(|v| {
                    is_cortex_bin_name(&cmd_base_lower(v)) || (word.has_unquoted_glob && glob_matches_cortex(v))
                })));
    if is_cortex && (flags.effective_cmd_pos || flags.cmd_has_interp) {
        if let Some(hit) = check_cortex_subcmd(&parsed.words, idx, meta, flags.exec_redir_tainted) {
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

    let resolved_mux = if is_multiplexer_cmd(base_low) {
        Some(base_low.to_string())
    } else if flags.effective_cmd_pos {
        expand_known_vars(&word.assembled, vars)
            .map(|e| cmd_base_lower(&e))
            .filter(|b| is_multiplexer_cmd(b))
            .or_else(|| {
                deobfuscate_variants(&word.assembled)
                    .variants
                    .into_iter()
                    .map(|v| cmd_base_lower(&v))
                    .find(|b| is_multiplexer_cmd(b))
            })
    } else {
        None
    };
    if let Some(mux_base) = resolved_mux
        && (flags.effective_cmd_pos || flags.cmd_has_interp)
    {
        if flags.effective_cmd_pos && flags.cmd_has_xargs {
            return Some(multiplexer_escape_hit(&mux_base));
        }
        if let Some(hit) = check_multiplexer_cmd_words(&mux_base, &parsed.words, idx) {
            return Some(hit);
        }
    }
    None
}

struct GovWordScanEnv<'a> {
    has_config_env: bool,
    cmd_has_interp: bool,
    depth: usize,
    shadowed: &'a [String],
    eval_tainted: bool,
    vars: &'a mut HashMap<String, String>,
}

fn scan_gov_word_arg(
    word: &ShellWord,
    meta: &super::cmd_classifier::CmdMeta,
    cursor: &mut CommandCursor,
    env: &mut GovWordScanEnv<'_>,
) -> Option<GovBypassHit> {
    if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
        && cursor
            .active_cmd()
            .is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
    {
        if let Some(hit) = scan_nested_shell_child(&word.assembled, env.depth, env.shadowed, env.eval_tainted, env.vars)
            .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
        {
            return Some(hit);
        }
        if let Some(decoded) = decode_printf_escapes(&word.assembled)
            && let Some(hit) = scan_nested_shell_child(&decoded, env.depth, env.shadowed, env.eval_tainted, env.vars)
                .or_else(|| detect_cortex_bypass_in_code(&decoded))
        {
            return Some(hit);
        }
    }

    match cursor.classify_arg(word, meta, env.depth > 0, env.shadowed, env.eval_tainted) {
        ArgRole::ShellCommand(inner) => {
            scan_nested_shell_child(inner, env.depth, env.shadowed, env.eval_tainted, env.vars)
        }
        ArgRole::InlineScript { code, recurse_shell, is_sed, .. } => {
            if let Some(hit) = detect_cortex_bypass_in_code(code) {
                return Some(hit);
            }
            if recurse_shell
                && let Some(hit) = scan_nested_shell_host_inline(code, env.depth, env.shadowed, env.eval_tainted, env.vars)
            {
                return Some(hit);
            }
            if is_sed {
                for sed_cmd in extract_sed_exec_commands(code) {
                    if let Some(hit) = scan_nested_shell_child(&sed_cmd, env.depth, env.shadowed, env.eval_tainted, env.vars)
                        .or_else(|| detect_cortex_bypass_in_code(&sed_cmd))
                    {
                        return Some(hit);
                    }
                }
            }
            None
        }
        ArgRole::Operand => {
            if let Some(ifs) = expand_ifs_splits(&word.assembled)
                && let Some(hit) = scan_nested_shell_child(&ifs, env.depth, env.shadowed, env.eval_tainted, env.vars)
            {
                return Some(hit);
            }
            if matches!(cursor.active_cmd(), Some("export" | "local" | "declare" | "typeset" | "readonly")) {
                record_var_assign(&word.assembled, env.vars);
                if cursor.active_cmd() == Some("export")
                    && let Some(hit) = scan_gov_env_rhs(
                        &word.assembled,
                        env.has_config_env,
                        env.depth,
                        env.shadowed,
                        env.eval_tainted,
                        env.vars,
                    )
                {
                    return Some(hit);
                }
            }
            if cursor.is_active_shadowed(env.shadowed, env.eval_tainted) {
                cursor.shadow_args.push(word.assembled.clone());
                scan_nested_shell_child(&word.assembled, env.depth, env.shadowed, env.eval_tainted, env.vars)
                    .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
            } else if env.cmd_has_interp {
                scan_nested_shell_child(&word.assembled, env.depth, env.shadowed, env.eval_tainted, env.vars)
                    .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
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
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    if has_powershell_encoded_command(parsed) {
        return Some(GovBypassHit {
            rule_id: "guard.governance.powershell-encoded",
            matched_token: Some("-EncodedCommand".to_string()),
            reason: "POLICY_TAMPER_DETECTED: encoded PowerShell command execution (`-EncodedCommand` / `-enc`) is forbidden. Run explicit plain commands or ask the human user.".to_string(),
        });
    }
    merge_shadowed(shadowed, &parsed.shadowed_cmds);
    let metas = summarize_commands(parsed);
    let has_config_env = parsed.words.iter().any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new();
    let (mut cmd_has_interp, mut cmd_has_xargs) = (false, false);
    let mut unwrapped_cmd_idx: Option<usize> = None;
    let mut exec_redir_tainted = false;

    for idx in 0..parsed.words.len() {
        let word = &parsed.words[idx];
        if word.cmd_idx != cursor.current_cmd_idx {
            if let Some(hit) = flush_gov_cursor_pending(&mut cursor, depth, shadowed, eval_tainted, vars) {
                return Some(hit);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            cmd_has_interp = false;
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
            if let Some(hit) = scan_nested_shell_child(nested, depth, shadowed, *eval_tainted, vars) { return Some(hit); }
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
            && let Some(hit) = scan_nested_shell_child(span, depth, shadowed, *eval_tainted, vars)
        {
            return Some(hit);
        }

        let base_low = cmd_base_lower(&word.assembled);
        if word.is_cmd_pos {
            if let Some(ifs) = expand_ifs_splits(&word.assembled)
                && let Some(hit) = scan_nested_shell_child(&ifs, depth, shadowed, *eval_tainted, vars)
            {
                return Some(hit);
            }
            if matches!(base_low.as_str(), "eval" | "source" | ".") {
                *eval_tainted = true;
            }
            cmd_has_interp |= is_bypass_interpreter(&base_low);
            cmd_has_xargs |= base_low == "xargs";
            cursor.enter_cmd_pos(base_low.clone());
        }
        let flags = GovCmdFlags {
            effective_cmd_pos: word.is_cmd_pos || unwrapped_cmd_idx == Some(idx),
            cmd_has_interp,
            cmd_has_xargs,
            exec_redir_tainted,
        };
        if let Some(hit) = check_word_cortex_or_mux(parsed, idx, &base_low, &metas[word.cmd_idx], &cursor, flags, vars) {
            return Some(hit);
        }

        if word.is_herestring_operand {
            if let Some(hit) = scan_nested_shell_child(&word.assembled, depth, shadowed, *eval_tainted, vars)
                .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
            {
                return Some(hit);
            }
            continue;
        }
        if word.is_env_assign {
            record_var_assign(&word.assembled, vars);
            if let Some(hit) = scan_gov_env_rhs(&word.assembled, has_config_env, depth, shadowed, *eval_tainted, vars) {
                return Some(hit);
            }
            continue;
        }
        if word.is_cmd_pos || word.is_redir_target { continue; }

        let mut env = GovWordScanEnv {
            has_config_env,
            cmd_has_interp,
            depth,
            shadowed,
            eval_tainted: *eval_tainted,
            vars,
        };
        if let Some(hit) = scan_gov_word_arg(word, &metas[word.cmd_idx], &mut cursor, &mut env) {
            return Some(hit);
        }
    }

    if let Some(hit) = flush_gov_cursor_pending(&mut cursor, depth, shadowed, eval_tainted, vars) {
        return Some(hit);
    }
    for stream in collect_combined_emitter_streams(parsed, &metas, false) {
        if let Some(hit) = scan_nested_shell_child(&stream.payload, depth, shadowed, *eval_tainted, vars)
            .or_else(|| detect_cortex_bypass_in_code(&stream.payload))
        {
            return Some(hit);
        }
    }
    for hd in &parsed.heredoc_bodies {
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                if let Some(hit) = scan_nested_shell_child(s, depth, shadowed, *eval_tainted, vars) { return Some(hit); }
            }
            if let Some(span) = outer_cmd_subst_span(&hd.body)
                && !substs.iter().any(|s| s == span)
                && let Some(hit) = scan_nested_shell_child(span, depth, shadowed, *eval_tainted, vars)
            {
                return Some(hit);
            }
        }
        if let Some(hit) = scan_nested_shell_child(&hd.body, depth, shadowed, *eval_tainted, vars)
            .or_else(|| detect_cortex_bypass_in_code(&hd.body))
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
            return Some(github_approval_label_hit(lbl));
        }
    }
    None
}

pub(crate) fn detect_governance_bypass_parsed(parsed: &ParsedShell, raw_cmd: &str) -> Option<GovBypassHit> {
    let (mut shadowed, mut eval_tainted, mut vars) = (Vec::new(), false, HashMap::new());
    detect_governance_bypass_inner(parsed, raw_cmd, 0, &mut shadowed, &mut eval_tainted, &mut vars)
}

/// `GAP-02` & `GAP-07`: Reject agent shell invocations of mutating `cortex` governance
/// subcommands AND GitHub label bypasses.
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
            "python3 -c \"import os; os.system('cortex scip --cmd evil')\"",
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
