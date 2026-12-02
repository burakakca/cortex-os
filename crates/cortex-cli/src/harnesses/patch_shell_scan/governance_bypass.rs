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

/// Strict read-only allowlist of `cortex` subcommands permitted from agent shells (`#3`, `#34`).
/// Any other subcommand (`approve`, `reject`, `decide`, `adr`, `grant`, `policy`, `init`,
/// `bootstrap`, `upgrade`, `service`, `calibrate`, `synthesize-rule`, `export-rule`, `outbox`,
/// `feedback`, `ui`, `rules`, `sync`, `gc`, `toolchain`, `ingest-hook`, `consolidate`, or dynamic
/// expansions) fails closed.
const READ_ONLY_CORTEX_SUBCOMMANDS: &[&str] = &[
    "status", "doctor", "recall", "ci-check", "stats", "eval", "critic", "help",
];

fn is_read_only_cortex_subcmd(sub_low: &str) -> bool {
    READ_ONLY_CORTEX_SUBCOMMANDS.contains(&sub_low)
}

fn is_critic_synthesize_flag(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low == "--synthesize-rule"
        || low.starts_with("--synthesize-rule=")
        || low.starts_with("--syn")
        || tok.contains('$')
        || tok.contains('`')
}

/// Strict literal allowlist for safe brokered `cortex scip` invocations from agent shells:
/// permits ONLY `cortex scip` or `cortex scip index` followed by zero or more exact literal flags
/// from `["--offline", "--force", "--json"]`. Rejects `ingest`, `--cmd`, `--direct`, `--profile`,
/// `--linux-sandbox-script`, `--sensitivity`, `--timeout`, `--code-db`, `--cortex-home`, `--socket`,
/// `--scip-file`, `--ci-ephemeral`, `--workspace`, variables/substitutions, or any other token.
fn is_allowed_safe_brokered_scip(args: &[&str]) -> bool {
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

fn multiplexer_escape_hit(cmd: &str) -> GovBypassHit {
    GovBypassHit {
        rule_id: "guard.shell.multiplexer-escape",
        matched_token: Some(cmd.to_string()),
        reason: format!(
            "POLICY_TAMPER_DETECTED: agent shell invocation of detached/mutating terminal multiplexer `{cmd}` is forbidden (C2 process-ancestry escape vector). Do NOT attempt workarounds; ask the human user to manage tmux/screen/zellij sessions in their terminal."
        ),
    }
}

fn is_multiplexer_cmd(base_low: &str) -> bool {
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

fn check_multiplexer_cmd_words(base_low: &str, words: &[ShellWord], idx: usize) -> Option<GovBypassHit> {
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

fn detect_cortex_bypass_in_subtokens(subtokens: &[(String, bool)], force_interp: bool) -> Option<GovBypassHit> {
    let mut saw_interp = force_interp;
    for idx in 0..subtokens.len() {
        let (ref tok, is_cmd) = subtokens[idx];
        let base_low = cmd_base_lower(tok);
        if is_cmd && is_bypass_interpreter(&base_low) { saw_interp = true; }
        if is_multiplexer_cmd(&base_low) && (is_cmd || saw_interp) {
            let mut tail: Vec<&str> = Vec::new();
            for (next_tok, next_is_cmd) in &subtokens[idx + 1..] {
                if *next_is_cmd { break; }
                tail.push(next_tok.as_str());
            }
            if !is_allowed_read_only_multiplexer(&base_low, &tail) {
                return Some(multiplexer_escape_hit(&base_low));
            }
        }
        if base_low == "cortex" && (is_cmd || saw_interp) {
            let mut saw_flag_before_sub = false;
            for (offset, (next_tok, next_is_cmd)) in subtokens[idx + 1..].iter().enumerate() {
                if *next_is_cmd { break; }
                if next_tok.starts_with('-') {
                    saw_flag_before_sub = true;
                    continue;
                }
                let sub_low = next_tok.to_ascii_lowercase();
                if sub_low == "scip" {
                    let mut tail: Vec<&str> = Vec::new();
                    for (arg_tok, arg_is_cmd) in &subtokens[idx + 1 + offset + 1..] {
                        if *arg_is_cmd { break; }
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

/// Detect forbidden mutating `cortex` governance CLI commands inside delegation/scheduling prompt
/// text (`ADR-0014` §1) without false-firing on ordinary English prose words like `"screen"`.
pub(crate) fn detect_delegation_prompt_governance_bypass(text: &str) -> Option<GovBypassHit> {
    fn check_subtokens(subtokens: &[(String, bool)]) -> Option<GovBypassHit> {
        for idx in 0..subtokens.len() {
            let base_low = cmd_base_lower(&subtokens[idx].0);
            if base_low != "cortex" {
                continue;
            }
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
                // Strictly catch known mutating governance CLI subcommands (not arbitrary prose
                // like "cortex codebase" or "cortex memory").
                if matches!(
                    sub_low.as_str(),
                    "approve"
                        | "reject"
                        | "decide"
                        | "adr"
                        | "grant"
                        | "policy"
                        | "init"
                        | "bootstrap"
                        | "upgrade"
                        | "service"
                        | "calibrate"
                        | "synthesize-rule"
                        | "export-rule"
                        | "outbox"
                        | "feedback"
                        | "ui"
                        | "rules"
                        | "sync"
                        | "gc"
                        | "toolchain"
                        | "ingest-hook"
                        | "consolidate"
                ) {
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
        None
    }

    check_subtokens(&scan_command_subtokens(text)).or_else(|| {
        collapse_script_string_concats(text)
            .and_then(|c| check_subtokens(&scan_command_subtokens(&c)))
    })
}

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
            if let Some(hit) = scan_nested_shell_child(&lit, depth, shadowed, eval_tainted, vars)
                .or_else(|| detect_cortex_bypass_in_code(&lit))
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

pub(super) fn resolve_simple_echo_subst_word(raw_word: &str) -> Option<String> {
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
    detect_governance_bypass_inner(&parse_shell_command(code), code, depth + 1, &mut sh, &mut et, &mut vs)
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

fn check_cortex_subcmd(words: &[ShellWord], idx: usize) -> Option<GovBypassHit> {
    let word = &words[idx];
    let mut saw_flag_before_sub = false;
    for (offset, next) in words[idx + 1..].iter().enumerate() {
        if next.is_cmd_pos || next.cmd_idx != word.cmd_idx { break; }
        if next.is_redir_target || next.is_fd_dup { continue; }
        if next.assembled.starts_with('-') {
            saw_flag_before_sub = true;
            continue;
        }
        if next.had_cmd_subst
            || next.has_unquoted_glob
            || next.has_unquoted_brace
            || next.assembled.contains('$')
        {
            return Some(mutating_cortex_hit(&next.assembled));
        }
        let sub_low = next.assembled.to_ascii_lowercase();
        if sub_low == "scip" {
            let mut tail: Vec<&str> = Vec::new();
            for arg in &words[idx + 1 + offset + 1..] {
                if arg.is_cmd_pos || arg.cmd_idx != word.cmd_idx { break; }
                if arg.is_redir_target || arg.is_fd_dup { continue; }
                if arg.had_cmd_subst
                    || arg.has_proc_subst_arg
                    || arg.has_unquoted_glob
                    || arg.has_unquoted_brace
                    || arg.assembled.contains('$')
                    || arg.assembled.contains('`')
                    || arg.raw.contains('$')
                    || arg.raw.contains('`')
                {
                    return Some(mutating_cortex_hit("scip"));
                }
                tail.push(arg.assembled.as_str());
            }
            if saw_flag_before_sub
                || next.raw.contains('$')
                || next.raw.contains('`')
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

fn detect_governance_bypass_inner(
    parsed: &ParsedShell,
    raw_cmd: &str,
    depth: usize,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
) -> Option<GovBypassHit> {
    merge_shadowed(shadowed, &parsed.shadowed_cmds);
    let metas = summarize_commands(parsed);
    let has_config_env = parsed.words.iter().any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new();
    let (mut cmd_has_interp, mut cmd_has_xargs) = (false, false);

    fn scan_env_rhs(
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
                    if let Some((_, v)) = part.split_once('=') && !v.is_empty() {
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

    for idx in 0..parsed.words.len() {
        let word = &parsed.words[idx];
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                *eval_tainted = true;
                if let Some(hit) = scan_nested_shell_in_place(&joined, depth, shadowed, eval_tainted, vars) {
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
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            cmd_has_interp = false;
            cmd_has_xargs = false;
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
        let var_expanded_cortex = word.is_cmd_pos
            && expand_known_vars(&word.assembled, vars)
                .is_some_and(|exp| cmd_base_lower(&exp) == "cortex");
        let is_cortex = base_low == "cortex"
            || var_expanded_cortex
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
            if word.is_cmd_pos && cmd_has_xargs {
                return Some(mutating_cortex_hit("xargs"));
            }
        }

        let resolved_mux = if is_multiplexer_cmd(&base_low) {
            Some(base_low.clone())
        } else if word.is_cmd_pos {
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
        if let Some(mux_base) = resolved_mux && (word.is_cmd_pos || cmd_has_interp) {
            if word.is_cmd_pos && cmd_has_xargs {
                return Some(multiplexer_escape_hit(&mux_base));
            }
            if let Some(hit) = check_multiplexer_cmd_words(&mux_base, &parsed.words, idx) {
                return Some(hit);
            }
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
            if let Some(hit) = scan_env_rhs(&word.assembled, has_config_env, depth, shadowed, *eval_tainted, vars) {
                return Some(hit);
            }
            continue;
        }
        if word.is_cmd_pos || word.is_redir_target { continue; }

        let meta = &metas[word.cmd_idx];
        if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            if let Some(hit) = scan_nested_shell_child(&word.assembled, depth, shadowed, *eval_tainted, vars)
                .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
            {
                return Some(hit);
            }
            if let Some(decoded) = decode_printf_escapes(&word.assembled)
                && let Some(hit) = scan_nested_shell_child(&decoded, depth, shadowed, *eval_tainted, vars)
                    .or_else(|| detect_cortex_bypass_in_code(&decoded))
            {
                return Some(hit);
            }
        }

        match cursor.classify_arg(word, meta, depth > 0, shadowed, *eval_tainted) {
            ArgRole::ShellCommand(inner) => {
                if let Some(hit) = scan_nested_shell_child(inner, depth, shadowed, *eval_tainted, vars) { return Some(hit); }
            }
            ArgRole::InlineScript { code, recurse_shell, is_sed, .. } => {
                if let Some(hit) = detect_cortex_bypass_in_code(code) { return Some(hit); }
                if recurse_shell
                    && let Some(hit) = scan_nested_shell_host_inline(code, depth, shadowed, *eval_tainted, vars)
                {
                    return Some(hit);
                }
                if is_sed {
                    for sed_cmd in extract_sed_exec_commands(code) {
                        if let Some(hit) = scan_nested_shell_child(&sed_cmd, depth, shadowed, *eval_tainted, vars)
                            .or_else(|| detect_cortex_bypass_in_code(&sed_cmd))
                        {
                            return Some(hit);
                        }
                    }
                }
            }
            ArgRole::Operand => {
                if let Some(ifs) = expand_ifs_splits(&word.assembled)
                    && let Some(hit) = scan_nested_shell_child(&ifs, depth, shadowed, *eval_tainted, vars)
                {
                    return Some(hit);
                }
                if matches!(cursor.active_cmd(), Some("export" | "local" | "declare" | "typeset" | "readonly")) {
                    record_var_assign(&word.assembled, vars);
                    if cursor.active_cmd() == Some("export")
                        && let Some(hit) = scan_env_rhs(&word.assembled, has_config_env, depth, shadowed, *eval_tainted, vars)
                    {
                        return Some(hit);
                    }
                }
                if cursor.is_active_shadowed(shadowed, *eval_tainted) {
                    cursor.shadow_args.push(word.assembled.clone());
                    if let Some(hit) = scan_nested_shell_child(&word.assembled, depth, shadowed, *eval_tainted, vars)
                        .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
                    {
                        return Some(hit);
                    }
                } else if cmd_has_interp
                    && let Some(hit) = scan_nested_shell_child(&word.assembled, depth, shadowed, *eval_tainted, vars)
                        .or_else(|| detect_cortex_bypass_in_code(&word.assembled))
                {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }

    if !cursor.eval_args.is_empty() {
        *eval_tainted = true;
        if let Some(hit) = scan_nested_shell_in_place(&cursor.eval_args.join(" "), depth, shadowed, eval_tainted, vars) {
            return Some(hit);
        }
    }
    if !cursor.shadow_args.is_empty()
        && let Some(hit) = scan_nested_shell_in_place(&cursor.shadow_args.join(" "), depth, shadowed, eval_tainted, vars)
    {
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
        assert!(!READ_ONLY_CORTEX_SUBCOMMANDS.contains(&"policy"));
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
        assert!(!READ_ONLY_CORTEX_SUBCOMMANDS.contains(&"scip"));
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
