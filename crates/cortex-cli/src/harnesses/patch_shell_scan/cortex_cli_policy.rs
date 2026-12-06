//! Clap-derived multi-level `cortex` CLI governance classifier (`ADR-0022`, `ADR-0017` §4.2–4.3).
//!
//! Single source of truth shared across POSIX shell scanning (`governance_bypass.rs`),
//! host-language inline script subtoken scanning (`governance_bypass_rules.rs`),
//! `host_readonly/exec_and_tail.rs`, and `ADR-0020` read-only path confinement
//! (`protected_targets.rs`). Verified recursively against `Cli::command()` in CI.

#![forbid(unsafe_code)]

use super::cmd_classifier::{CmdMeta, cmd_base_lower};
use super::governance_bypass_rules::{GovBypassHit, mutating_cortex_hit};
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::shell_cwd::{ShellCwdState, SingleHit, check_single};
use super::shell_lexer::{ParsedShell, ShellWord};
use super::wrappers::unwrap_command_wrappers;
use crate::harnesses::path_namei::resolve_kernel_abs_preserving_tail;
use crate::harnesses::path_policy::{PathContext, extract_ws_rel_segments_ctx, is_secret_segments};
use cortex_core::grants::{eq_path_ci, strip_file_uri_prefix, strip_path_prefix_ci};

/// Exact top-level boolean flags declared on `cli::Cli` (plus built-in `-h`/`--help`).
/// Zero value-taking global flags exist on `Cli` (`ADR-0022` §2.1, locked by CI Clap parity).
pub(crate) const TOP_LEVEL_ALLOWED_BOOL_FLAGS: &[&str] = &["-V", "--version", "--ast-grep", "-h", "--help"];

/// Conditional top-level `cortex` command groups requiring multi-level subcommand / flag
/// classification (`ADR-0022` §2.5, synchronized with `host_readonly/exec_and_tail.rs`).
pub(crate) const CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS: &[&str] = &[
    "adr", "rules", "scip", "critic", "spec", "audit", "stats",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PositionalPolicy {
    None,
    MaxOne,
    MaxOneWorkspaceConfined,
    UnboundedIdent,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadOnlyCliSpec {
    pub(crate) path: &'static [&'static str],
    pub(crate) allowed_bool_flags: &'static [&'static str],
    pub(crate) allowed_value_flags: &'static [&'static str],
    pub(crate) positional: PositionalPolicy,
    pub(crate) disallow_pre_flags: bool,
}

const fn ro(
    path: &'static [&'static str],
    allowed_bool_flags: &'static [&'static str],
    allowed_value_flags: &'static [&'static str],
    positional: PositionalPolicy,
    disallow_pre_flags: bool,
) -> ReadOnlyCliSpec {
    ReadOnlyCliSpec { path, allowed_bool_flags, allowed_value_flags, positional, disallow_pre_flags }
}

const JSON_HELP: &[&str] = &["--json", "-h", "--help"];

/// Exhaustive allowlist of verified `ReadOnlySafe` `cortex` subcommands and their per-command
/// flag & positional contracts (`ADR-0022` §1–§2).
pub(crate) const READ_ONLY_SAFE_SPECS: &[ReadOnlyCliSpec] = &[
    ro(&["help"], &["-h", "--help"], &[], PositionalPolicy::UnboundedIdent, false),
    ro(&["doctor"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(&["status"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(&["recall"], JSON_HELP, &["--namespace", "--token-budget", "--active-path"], PositionalPolicy::MaxOne, false),
    ro(
        &["ci-check"],
        &["--no-ignore", "--offline", "--json", "-h", "--help"],
        &[
            "--tier", "--base", "--head", "--head-tree",
            "--max-fanout-files", "--min-ast-nodes", "--min-normalized-tokens",
        ],
        PositionalPolicy::None,
        false,
    ),
    ro(&["adr", "lint"], JSON_HELP, &[], PositionalPolicy::MaxOneWorkspaceConfined, false),
    ro(&["adr", "audit"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(&["rules", "lint"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(
        &["rules", "pack", "verify"],
        &["--require-signature", "--allow-unsigned", "--json", "-h", "--help"],
        &[],
        PositionalPolicy::MaxOneWorkspaceConfined,
        false,
    ),
    ro(&["stats", "quality"], JSON_HELP, &["--days"], PositionalPolicy::None, false),
    ro(&["eval"], JSON_HELP, &["--embedder", "--suite"], PositionalPolicy::None, false),
    ro(&["audit", "verify"], JSON_HELP, &[], PositionalPolicy::None, false),
    ro(&["audit", "revisions"], JSON_HELP, &["--entity-id", "--limit"], PositionalPolicy::None, false),
    ro(&["critic"], JSON_HELP, &["--files", "--diff", "--candidates-json"], PositionalPolicy::None, false),
    ro(&["scip", "index"], &["--offline", "--force", "--json"], &[], PositionalPolicy::None, true),
];

/// Exhaustive set of `MutatingForbidden` Clap DFS leaf paths unconditionally denied in agent
/// shells, workflows, inline scripts, and PTY input (`ADR-0022` §1).
pub(crate) const MUTATING_FORBIDDEN_CLI_PATHS: &[&[&str]] = &[
    // Unconditional mutating top-level leaves (24)
    &["serve"], &["upgrade"], &["hook-agy"], &["hook-gemini"], &["hook-claude"], &["hook-cursor"],
    &["hook-opencode"], &["hook-pi"], &["mcp-stdio"], &["init"], &["calibrate"], &["bootstrap"],
    &["decide"], &["approve"], &["reject"], &["tui"], &["ui"], &["gc"], &["consolidate"],
    &["export-rule"], &["feedback"], &["ingest-hook"], &["synthesize-rule"], &["orchestrate"],
    // All-forbidden nested subtrees (29)
    &["service", "install"], &["service", "uninstall"], &["service", "status"],
    &["service", "start"], &["service", "stop"], &["service", "restart"],
    &["grant", "approve"], &["grant", "add"], &["grant", "review"],
    &["grant", "list"], &["grant", "revoke"], &["grant", "prune"],
    &["policy", "show"], &["policy", "verify"], &["policy", "reseal"],
    &["policy", "protect"], &["policy", "relax-default"], &["policy", "ci-block-tier2a"],
    &["policy", "external-host"], &["policy", "git-local-write"], &["policy", "sign"],
    &["spec", "to-adr"], &["devcontainer", "init"], &["relay", "serve"],
    &["sync", "push"], &["sync", "pull"], &["sync", "shred"],
    &["outbox", "list"], &["outbox", "resolve"], &["toolchain", "install"],
    // Mutating leaves inside conditional parents (12)
    &["adr", "stamp"], &["adr", "adopt"], &["adr", "revoke"], &["adr", "add"],
    &["adr", "update"], &["adr", "site"], &["adr", "veto"], &["adr", "supersede"],
    &["rules", "pack", "install"], &["stats", "tokens"], &["audit", "export"], &["scip", "ingest"],
];

/// Strict CLI flag predicate (`ADR-0022` §2.1): rejects standalone `"-"` and `"--"`, requiring an
/// ASCII alphanumeric character immediately after `"-"` or `"--"`.
pub(crate) fn is_cli_flag(tok: &str) -> bool {
    if tok.len() < 2 || !tok.starts_with('-') || tok == "--" {
        return false;
    }
    let after = tok.strip_prefix("--").unwrap_or(&tok[1..]);
    after.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
}

/// Synchronized predicate used by `host_readonly/exec_and_tail.rs` (`ADR-0022` §2.5).
pub(crate) fn is_forbidden_or_conditional_cortex_subcmd(sub_low: &str) -> bool {
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS.contains(&sub_low)
        || MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| p[0] == sub_low)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CortexCliClass {
    ReadOnlySafe { workspace_confined: bool, pos_token_idx: Option<usize> },
    MutatingForbidden(String),
    UnknownOrAmbiguous(String),
}

fn first_subcmd_hint(tokens: &[&str]) -> Option<String> {
    tokens
        .iter()
        .find(|t| {
            !t.is_empty()
                && !t.starts_with('-')
                && !t.contains(['$', '`'])
                && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map(|t| t.to_ascii_lowercase())
}

fn find_ro_spec(path: &[&str]) -> Option<&'static ReadOnlyCliSpec> {
    READ_ONLY_SAFE_SPECS.iter().find(|s| s.path == path)
}

fn is_mutating_path_ci(parts: &[&str]) -> bool {
    MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| {
        p.len() == parts.len() && p.iter().zip(parts.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn validate_readonly_leaf_args(
    spec: &ReadOnlyCliSpec,
    saw_pre_flag: bool,
    tokens: &[&str],
    start_idx: usize,
) -> CortexCliClass {
    let label = || spec.path.join(" ");
    if spec.disallow_pre_flags && saw_pre_flag {
        return CortexCliClass::UnknownOrAmbiguous(label());
    }
    let allow_dd = matches!(spec.positional, PositionalPolicy::MaxOne | PositionalPolicy::MaxOneWorkspaceConfined);
    let (mut after_dd, mut pos_count, mut pos_token_idx, mut j) = (false, 0usize, None, start_idx);
    while j < tokens.len() {
        let tok = tokens[j];
        if !after_dd {
            // Standalone `"-"` terminates option scanning and fails closed (`ADR-0022` §2.1).
            if tok == "-" {
                return CortexCliClass::UnknownOrAmbiguous(label());
            }
            if tok == "--" {
                if !allow_dd {
                    return CortexCliClass::UnknownOrAmbiguous(label());
                }
                after_dd = true;
                j += 1;
                continue;
            }
            if is_cli_flag(tok) {
                if let Some((flag, val)) = tok.split_once('=') {
                    if spec.allowed_value_flags.contains(&flag) && !val.is_empty() && !val.starts_with('-') {
                        j += 1;
                        continue;
                    }
                    return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
                }
                if spec.allowed_bool_flags.contains(&tok) {
                    j += 1;
                    continue;
                }
                if spec.allowed_value_flags.contains(&tok) {
                    let Some(&val) = tokens.get(j + 1) else {
                        return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
                    };
                    if val.is_empty() || val.starts_with('-') {
                        return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
                    }
                    j += 2;
                    continue;
                }
                return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
            }
        }
        match spec.positional {
            PositionalPolicy::None => return CortexCliClass::UnknownOrAmbiguous(label()),
            PositionalPolicy::MaxOne | PositionalPolicy::MaxOneWorkspaceConfined => {
                if pos_count >= 1 || tok.is_empty() {
                    return CortexCliClass::UnknownOrAmbiguous(label());
                }
                pos_count += 1;
                pos_token_idx = Some(j);
                j += 1;
            }
            PositionalPolicy::UnboundedIdent => {
                let ok_ident = !tok.is_empty()
                    && !tok.starts_with('-')
                    && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !ok_ident {
                    return CortexCliClass::UnknownOrAmbiguous(label());
                }
                j += 1;
            }
        }
    }
    CortexCliClass::ReadOnlySafe {
        workspace_confined: spec.positional == PositionalPolicy::MaxOneWorkspaceConfined,
        pos_token_idx,
    }
}

/// Unified multi-level `cortex` CLI classifier over all post-`cortex` argument tokens (`ADR-0022`).
pub(crate) fn classify_cortex_cli_tokens(tokens: &[&str]) -> CortexCliClass {
    if let Some(&bad) = tokens.iter().find(|t| t.contains(['$', '`'])) {
        return CortexCliClass::UnknownOrAmbiguous(first_subcmd_hint(tokens).unwrap_or_else(|| bad.to_string()));
    }
    let (mut i, mut saw_pre_flag) = (0usize, false);
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" || tok == "-" {
            let hint = first_subcmd_hint(&tokens[i + 1..])
                .map_or_else(|| tok.to_string(), |sub| format!("{sub} ({tok})"));
            return CortexCliClass::UnknownOrAmbiguous(hint);
        }
        if is_cli_flag(tok) {
            if TOP_LEVEL_ALLOWED_BOOL_FLAGS.contains(&tok) {
                saw_pre_flag = true;
                i += 1;
                continue;
            }
            let hint = first_subcmd_hint(&tokens[i + 1..])
                .map_or_else(|| tok.to_string(), |sub| format!("{sub} ({tok})"));
            return CortexCliClass::UnknownOrAmbiguous(hint);
        }
        break;
    }
    if i == tokens.len() {
        return CortexCliClass::ReadOnlySafe { workspace_confined: false, pos_token_idx: None };
    }

    let top = tokens[i];
    let top_low = top.to_ascii_lowercase();
    if is_mutating_path_ci(&[top_low.as_str()]) {
        return CortexCliClass::MutatingForbidden(top_low);
    }
    let has_ro_prefix = READ_ONLY_SAFE_SPECS.iter().any(|s| s.path[0] == top_low);
    let has_mut_nested = MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| p.len() >= 2 && p[0] == top_low);
    if has_mut_nested && !has_ro_prefix {
        if let Some(&sub1) = tokens.get(i + 1)
            && is_mutating_path_ci(&[top_low.as_str(), sub1])
        {
            return CortexCliClass::MutatingForbidden(format!("{top_low} {}", sub1.to_ascii_lowercase()));
        }
        return CortexCliClass::MutatingForbidden(top_low);
    }
    if let Some(spec) = find_ro_spec(&[top]) {
        return validate_readonly_leaf_args(spec, saw_pre_flag, tokens, i + 1);
    }
    if top_low == "scip" {
        if let Some(&next) = tokens.get(i + 1)
            && next.eq_ignore_ascii_case("ingest")
        {
            return CortexCliClass::MutatingForbidden("scip ingest".to_string());
        }
        if top != "scip" {
            return CortexCliClass::UnknownOrAmbiguous("scip".to_string());
        }
        let spec = find_ro_spec(&["scip", "index"]).expect("scip index spec");
        let arg_start = if tokens.get(i + 1) == Some(&"index") { i + 2 } else { i + 1 };
        return validate_readonly_leaf_args(spec, saw_pre_flag, tokens, arg_start);
    }
    if has_ro_prefix {
        let Some(&sub1) = tokens.get(i + 1) else {
            return CortexCliClass::UnknownOrAmbiguous(top_low);
        };
        let sub1_low = sub1.to_ascii_lowercase();
        if is_mutating_path_ci(&[top_low.as_str(), sub1_low.as_str()]) {
            return CortexCliClass::MutatingForbidden(format!("{top_low} {sub1_low}"));
        }
        if let Some(spec) = find_ro_spec(&[top, sub1]) {
            return validate_readonly_leaf_args(spec, saw_pre_flag, tokens, i + 2);
        }
        let has_level3 = READ_ONLY_SAFE_SPECS
            .iter()
            .any(|s| s.path.len() == 3 && s.path[0] == top_low && s.path[1] == sub1_low)
            || MUTATING_FORBIDDEN_CLI_PATHS
                .iter()
                .any(|p| p.len() == 3 && p[0] == top_low && p[1] == sub1_low);
        if has_level3 {
            let Some(&sub2) = tokens.get(i + 2) else {
                return CortexCliClass::UnknownOrAmbiguous(format!("{top_low} {sub1_low}"));
            };
            let sub2_low = sub2.to_ascii_lowercase();
            if is_mutating_path_ci(&[top_low.as_str(), sub1_low.as_str(), sub2_low.as_str()]) {
                return CortexCliClass::MutatingForbidden(format!("{top_low} {sub1_low} {sub2_low}"));
            }
            if let Some(spec) = find_ro_spec(&[top, sub1, sub2]) {
                return validate_readonly_leaf_args(spec, saw_pre_flag, tokens, i + 3);
            }
            return CortexCliClass::UnknownOrAmbiguous(format!("{top_low} {sub1_low} {sub2_low}"));
        }
        return CortexCliClass::UnknownOrAmbiguous(format!("{top_low} {sub1_low}"));
    }
    CortexCliClass::UnknownOrAmbiguous(top_low)
}

fn word_has_dynamic_cortex_expansion(w: &ShellWord) -> bool {
    w.had_cmd_subst
        || w.has_proc_subst_arg
        || w.has_unquoted_glob
        || w.has_unquoted_brace
        || !w.nested_cmds.is_empty()
        || w.has_expandable_dollar
        || w.has_unquoted_dollar_or_subst
        || w.assembled.contains(['$', '`'])
        || w.raw.contains(['$', '`'])
}

/// Heuristic for unresolved `$(...)` command words catching both `MutatingForbidden` and
/// cortex-specific `UnknownOrAmbiguous` / workspace-confined / `critic` invocations while sparing
/// generic tools (`$(which git) status --short`, `$(which cargo) --version`, `$(which brew) doctor`).
pub(super) fn cortex_args_look_mutating(words: &[ShellWord], idx: usize) -> bool {
    let cmd_idx = words[idx].cmd_idx;
    let arg_tokens: Vec<&str> = words[idx + 1..]
        .iter()
        .take_while(|n| !n.is_cmd_pos && n.cmd_idx == cmd_idx)
        .filter(|n| !n.is_redir_target && !n.is_fd_dup && !n.is_herestring_operand)
        .map(|n| n.assembled.as_str())
        .collect();
    let top_pos = arg_tokens.iter().position(|t| !is_cli_flag(t));
    let top_low = top_pos.map(|p| arg_tokens[p].to_ascii_lowercase());
    let sub1_low = top_pos.and_then(|p| arg_tokens.get(p + 1)).map(|s| s.to_ascii_lowercase());
    match classify_cortex_cli_tokens(&arg_tokens) {
        CortexCliClass::MutatingForbidden(_) => true,
        CortexCliClass::UnknownOrAmbiguous(_) => match top_low.as_deref() {
            Some("ci-check" | "scip" | "critic" | "recall" | "adr" | "rules" | "eval" | "doctor") => true,
            Some("audit") => matches!(sub1_low.as_deref(), Some("verify" | "revisions")),
            Some("stats") => sub1_low.as_deref() == Some("quality"),
            _ => false,
        },
        CortexCliClass::ReadOnlySafe { workspace_confined, .. } => {
            workspace_confined || top_low.as_deref() == Some("critic")
        }
    }
}

/// Evaluate a POSIX shell `cortex` invocation (`words[idx]`) with full redirection (including
/// persistent `exec` redirection), herestring, heredoc, process-substitution, dynamic command/arg
/// expansion, and multi-level CLI allowlist enforcement.
pub(super) fn check_cortex_shell_words(
    words: &[ShellWord],
    idx: usize,
    meta: &CmdMeta,
    exec_redir_tainted: bool,
) -> Option<GovBypassHit> {
    let cmd_idx = words[idx].cmd_idx;
    let mut arg_tokens: Vec<&str> = Vec::new();
    let mut saw_dynamic = word_has_dynamic_cortex_expansion(&words[idx]);
    let mut saw_herestring = words.iter().any(|w| w.cmd_idx == cmd_idx && w.is_herestring_operand);

    for next in &words[idx + 1..] {
        if next.is_cmd_pos || next.cmd_idx != cmd_idx {
            break;
        }
        if next.is_redir_target || next.is_fd_dup {
            continue;
        }
        if next.is_herestring_operand {
            saw_herestring = true;
            continue;
        }
        if word_has_dynamic_cortex_expansion(next) {
            saw_dynamic = true;
        }
        arg_tokens.push(next.assembled.as_str());
    }

    if exec_redir_tainted || meta.has_file_redir || meta.has_heredoc || meta.has_proc_subst_arg || saw_herestring {
        let hint = first_subcmd_hint(&arg_tokens).unwrap_or_else(|| "redirection".to_string());
        return Some(mutating_cortex_hit(&hint));
    }
    if saw_dynamic {
        let hint = first_subcmd_hint(&arg_tokens).unwrap_or_else(|| "dynamic-arg".to_string());
        return Some(mutating_cortex_hit(&hint));
    }
    match classify_cortex_cli_tokens(&arg_tokens) {
        CortexCliClass::ReadOnlySafe { .. } => None,
        CortexCliClass::MutatingForbidden(label) | CortexCliClass::UnknownOrAmbiguous(label) => {
            Some(mutating_cortex_hit(&label))
        }
    }
}

fn is_inline_workspace_confined_rel_path(tok: &str) -> bool {
    let t = tok.trim();
    if t.is_empty()
        || t.starts_with(['/', '\\', '~', '$', '%'])
        || t.contains(['\\', '\0', '$', '`', '%', '*', '?', '[', '{'])
        || t.contains("://")
        || t.starts_with("file:")
        || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':')
    {
        return false;
    }
    let segs: Vec<&str> = t.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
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
        "chdir", "cwd", "environ", "putenv", "setenv", "process.env", "lambda", "function", "=>",
        "getattr", "setattr", "importlib", "eval(", "exec(", "compile(", "def ", "def\t", "def\n",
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
    let prev = pos.checked_sub(1).and_then(|p| raw.as_bytes().get(p)).copied();
    let next = raw.as_bytes().get(end).copied();
    if let Some(q @ (b'\'' | b'"')) = prev {
        // Reject f-strings / template prefixes (`f'...'`, `rf'...'`, `fr'...'`).
        let mut p = pos - 1;
        while p > 0 && raw.as_bytes()[p - 1].is_ascii_alphabetic() {
            p -= 1;
            if matches!(raw.as_bytes()[p], b'f' | b'F') {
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
            return after_close.bytes().all(|b| b.is_ascii_whitespace() || b == b')');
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
            .filter(|(t, _)| cmd_base_lower(t) == "cortex")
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
        CortexCliClass::ReadOnlySafe { workspace_confined, pos_token_idx } => (workspace_confined, pos_token_idx),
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
    for (j, &t) in tail.iter().enumerate() {
        if let Some(val) = t.strip_prefix("--files=").or_else(|| (t == "--files").then(|| tail.get(j + 1).copied()).flatten()) {
            if val.split(',').any(|item| !item.trim().is_empty() && !is_inline_workspace_confined_rel_path(item)) {
                return Some(mutating_cortex_hit("critic --files"));
            }
        } else if let Some(val) = t.strip_prefix("--diff=").or_else(|| (t == "--diff").then(|| tail.get(j + 1).copied()).flatten()) {
            if !is_inline_workspace_confined_rel_path(val) {
                return Some(mutating_cortex_hit("critic --diff"));
            }
        } else if let Some(val) = t.strip_prefix("--candidates-json=").or_else(|| (t == "--candidates-json").then(|| tail.get(j + 1).copied()).flatten()) {
            let trimmed = val.trim();
            if !trimmed.starts_with(['[', '{']) && !is_inline_workspace_confined_rel_path(trimmed) {
                return Some(mutating_cortex_hit("critic --candidates-json"));
            }
        }
    }
    None
}

/// Return the global `words` index of the true command word in `cmd_idx` after unwrapping
/// transparent command wrappers (`env`, `command`, `arch`, `nice`, `timeout`, `sudo`, `script`, etc.).
pub(super) fn find_unwrapped_cmd_word_idx(words: &[ShellWord], cmd_idx: usize) -> Option<(usize, bool)> {
    let (mut cmd_words, mut global_indices, mut saw_cmd_start) = (Vec::new(), Vec::new(), false);
    for (gi, w) in words.iter().enumerate() {
        if w.cmd_idx != cmd_idx || w.is_redir_target || w.is_fd_dup || w.is_herestring_operand {
            continue;
        }
        if !saw_cmd_start && w.is_env_assign {
            continue;
        }
        saw_cmd_start = true;
        cmd_words.push(w);
        global_indices.push(gi);
    }
    if cmd_words.is_empty() {
        return None;
    }
    let res = unwrap_command_wrappers(&cmd_words, |_| {});
    global_indices.get(res.cmd_pos).copied().map(|gi| (gi, res.saw_xargs))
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
    pub(super) fn is_ro_operand(&self, word_idx: usize, eff_cwd: &ShellCwdState, eval_tainted: bool) -> bool {
        word_idx > self.cortex_word_idx && !eval_tainted && !eff_cwd.cwd_home && !eff_cwd.cwd_tainted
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
        || parsed.words.iter().any(|w| w.cmd_idx == cmd_idx && w.is_herestring_operand)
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
        CortexCliClass::ReadOnlySafe { workspace_confined, pos_token_idx } => {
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
                    let t = arg_tokens[k];
                    let mapped = [
                        ("--files", CortexArgCheck::CriticFiles),
                        ("--diff", CortexArgCheck::CriticDiff),
                        ("--candidates-json", CortexArgCheck::CriticCandidatesJson),
                    ];
                    for (flag, kind) in mapped {
                        if t.starts_with(flag) && t.as_bytes().get(flag.len()) == Some(&b'=') {
                            checks.push((arg_word_indices[k], kind));
                        } else if t == flag && k + 1 < arg_tokens.len() {
                            checks.push((arg_word_indices[k + 1], kind));
                            k += 1;
                        }
                    }
                    k += 1;
                }
            }
            Some(CortexRoScanMode { cortex_word_idx, checks })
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
        format!("{}/{}", ws_res.trim_end_matches('/'), norm.trim_start_matches('/'))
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
    if let Some(SingleHit::Protected(tok)) =
        check_single(val, false, ScanIntent::ReadOnly, has_unquoted_glob, false, eff_cwd, ctx)
    {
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
        CortexArgCheck::WorkspaceConfinedPos => (!is_workspace_confined_path(&word.assembled, eff_cwd, ctx))
            .then(|| confined_path_hit(word.assembled.clone())),
        CortexArgCheck::CriticFiles => {
            let raw = word.assembled.strip_prefix("--files=").unwrap_or(&word.assembled);
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .find_map(|item| check_ro_single_confined(item, word.has_unquoted_glob, eff_cwd, ctx))
        }
        CortexArgCheck::CriticDiff => {
            let val = word.assembled.strip_prefix("--diff=").unwrap_or(&word.assembled).trim();
            check_ro_single_confined(val, word.has_unquoted_glob, eff_cwd, ctx)
        }
        CortexArgCheck::CriticCandidatesJson => {
            let val = word.assembled.strip_prefix("--candidates-json=").unwrap_or(&word.assembled).trim();
            if val.starts_with(['[', '{']) {
                return None;
            }
            check_ro_single_confined(val, word.has_unquoted_glob, eff_cwd, ctx)
        }
    }
}
