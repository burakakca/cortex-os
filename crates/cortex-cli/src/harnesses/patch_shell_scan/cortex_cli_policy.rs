//! Clap-derived multi-level `cortex` CLI governance classifier (`ADR-0022`, `ADR-0017` §4.2–4.3,
//! `DF-317-02`).
//!
//! Single source of truth shared across POSIX shell scanning (`governance_bypass.rs`),
//! host-language inline script subtoken scanning (`governance_bypass_rules.rs`),
//! `host_readonly/exec_and_tail.rs`, and `ADR-0020` read-only path confinement
//! (`protected_targets.rs`). Verified recursively against `Cli::command()` in CI.

#![forbid(unsafe_code)]

use super::cmd_classifier::CmdMeta;
use super::governance_bypass_rules::{GovBypassHit, mutating_cortex_hit};
use super::shell_lexer::ShellWord;
use super::wrappers::unwrap_command_wrappers;

pub(super) use super::cortex_cli_policy_confinement::{
    CortexRoScanMode, check_cortex_inline_subtokens, check_cortex_ro_confined_arg,
    classify_cortex_cmd_for_scan,
};
#[cfg(test)]
pub(crate) use super::cortex_cli_policy_table::CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS;
pub(crate) use super::cortex_cli_policy_table::{
    MUTATING_FORBIDDEN_CLI_PATHS, READ_ONLY_SAFE_SPECS, TOP_LEVEL_ALLOWED_BOOL_FLAGS, is_cli_flag,
    is_forbidden_or_conditional_cortex_subcmd,
};
use super::cortex_cli_policy_table::{
    PositionalPolicy, ReadOnlyCliSpec, find_ro_spec, has_ro_descendant_exact, is_mutating_path_ci,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CortexCliClass {
    ReadOnlySafe {
        workspace_confined: bool,
        pos_token_idx: Option<usize>,
    },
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

fn is_bare_help_tail(tail: &[&str]) -> bool {
    matches!(tail, ["-h"] | ["--help"])
}

const MAX_READONLY_ONLY_ITEMS: usize = 8;
const LINT_ONLY_DOMAINS: &[&str] = &["adr", "rules", "policy", "health", "diff"];
const DOCTOR_ONLY_GROUPS: &[&str] = &["env", "harness", "governance", "adr"];

fn validate_only_csv(val: &str, allowed: &[&str], running_total: &mut usize) -> bool {
    if val.is_empty() || val.starts_with('-') {
        return false;
    }
    for item in val.split(',') {
        if item.is_empty() || !allowed.contains(&item) {
            return false;
        }
        *running_total += 1;
        if *running_total > MAX_READONLY_ONLY_ITEMS {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct ReadonlyValueFlagState {
    saw_builtin: bool,
    saw_template: bool,
    only_item_count: usize,
}

fn validate_readonly_value_flag(
    spec_path: &[&str],
    flag: &str,
    val: &str,
    state: &mut ReadonlyValueFlagState,
) -> bool {
    if val.is_empty() || val.starts_with('-') {
        return false;
    }
    if spec_path == ["rules", "pack", "verify"] && flag == "--builtin" {
        if state.saw_builtin || !cortex_core::is_valid_builtin_pack_slug(val) {
            return false;
        }
        state.saw_builtin = true;
    } else if spec_path == ["adr", "new-id"] && flag == "--template" {
        if state.saw_template || !matches!(val, "standard" | "lightweight") {
            return false;
        }
        state.saw_template = true;
    } else if spec_path == ["lint"] && flag == "--only" {
        return validate_only_csv(val, LINT_ONLY_DOMAINS, &mut state.only_item_count);
    } else if spec_path == ["doctor"] && flag == "--only" {
        return validate_only_csv(val, DOCTOR_ONLY_GROUPS, &mut state.only_item_count);
    }
    true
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
    let is_pack_verify = spec.path == ["rules", "pack", "verify"];
    let is_lint = spec.path == ["lint"];
    let allow_dd = matches!(
        spec.positional,
        PositionalPolicy::MaxOne | PositionalPolicy::MaxOneWorkspaceConfined
    );
    let mut val_state = ReadonlyValueFlagState::default();
    let (
        mut after_dd,
        mut pos_count,
        mut pos_token_idx,
        mut saw_req_sig,
        mut saw_allow_unsigned,
        mut saw_lint_scope_flag,
        mut j,
    ) = (false, 0usize, None, false, false, false, start_idx);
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
                    if spec.allowed_value_flags.contains(&flag)
                        && validate_readonly_value_flag(spec.path, flag, val, &mut val_state)
                    {
                        j += 1;
                        continue;
                    }
                    return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
                }
                if spec.allowed_bool_flags.contains(&tok) {
                    if is_pack_verify {
                        if tok == "--require-signature" {
                            saw_req_sig = true;
                        } else if tok == "--allow-unsigned" {
                            saw_allow_unsigned = true;
                        }
                    } else if is_lint && matches!(tok, "--all" | "--health" | "--diff") {
                        saw_lint_scope_flag = true;
                    }
                    j += 1;
                    continue;
                }
                if spec.allowed_value_flags.contains(&tok) {
                    let Some(&val) = tokens.get(j + 1) else {
                        return CortexCliClass::UnknownOrAmbiguous(format!("{} ({tok})", label()));
                    };
                    if !validate_readonly_value_flag(spec.path, tok, val, &mut val_state) {
                        return CortexCliClass::UnknownOrAmbiguous(format!(
                            "{} ({tok} {val})",
                            label()
                        ));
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
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !ok_ident {
                    return CortexCliClass::UnknownOrAmbiguous(label());
                }
                j += 1;
            }
        }
    }
    if is_pack_verify
        && ((saw_req_sig && saw_allow_unsigned)
            || (val_state.saw_builtin && (pos_count > 0 || saw_req_sig || saw_allow_unsigned)))
    {
        return CortexCliClass::UnknownOrAmbiguous(label());
    }
    if is_lint && val_state.only_item_count > 0 && saw_lint_scope_flag {
        return CortexCliClass::UnknownOrAmbiguous(label());
    }
    CortexCliClass::ReadOnlySafe {
        workspace_confined: spec.positional == PositionalPolicy::MaxOneWorkspaceConfined,
        pos_token_idx,
    }
}

/// Unified multi-level `cortex` CLI classifier over all post-`cortex` argument tokens
/// (`ADR-0022`, `DF-317-02`).
pub(crate) fn classify_cortex_cli_tokens(tokens: &[&str]) -> CortexCliClass {
    if let Some(&bad) = tokens.iter().find(|t| t.contains(['$', '`'])) {
        return CortexCliClass::UnknownOrAmbiguous(
            first_subcmd_hint(tokens).unwrap_or_else(|| bad.to_string()),
        );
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
        return CortexCliClass::ReadOnlySafe {
            workspace_confined: false,
            pos_token_idx: None,
        };
    }

    let top = tokens[i];
    let top_low = top.to_ascii_lowercase();
    if is_mutating_path_ci(&[top_low.as_str()]) {
        return CortexCliClass::MutatingForbidden(top_low);
    }
    let has_ro_prefix = READ_ONLY_SAFE_SPECS.iter().any(|s| s.path[0] == top_low);
    let has_mut_nested = MUTATING_FORBIDDEN_CLI_PATHS
        .iter()
        .any(|p| p.len() >= 2 && p[0] == top_low);
    if has_mut_nested && !has_ro_prefix {
        if let Some(&sub1) = tokens.get(i + 1)
            && is_mutating_path_ci(&[top_low.as_str(), sub1])
        {
            return CortexCliClass::MutatingForbidden(format!(
                "{top_low} {}",
                sub1.to_ascii_lowercase()
            ));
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
        if !saw_pre_flag && is_bare_help_tail(&tokens[i + 1..]) {
            return CortexCliClass::ReadOnlySafe {
                workspace_confined: false,
                pos_token_idx: None,
            };
        }
        let spec = find_ro_spec(&["scip", "index"]).expect("scip index spec");
        let arg_start = if tokens.get(i + 1) == Some(&"index") {
            i + 2
        } else {
            i + 1
        };
        return validate_readonly_leaf_args(spec, saw_pre_flag, tokens, arg_start);
    }
    if has_ro_prefix {
        let Some(&sub1) = tokens.get(i + 1) else {
            return CortexCliClass::UnknownOrAmbiguous(top_low);
        };
        if !saw_pre_flag && has_ro_descendant_exact(&[top]) && is_bare_help_tail(&tokens[i + 1..]) {
            return CortexCliClass::ReadOnlySafe {
                workspace_confined: false,
                pos_token_idx: None,
            };
        }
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
            if !saw_pre_flag
                && has_ro_descendant_exact(&[top, sub1])
                && is_bare_help_tail(&tokens[i + 2..])
            {
                return CortexCliClass::ReadOnlySafe {
                    workspace_confined: false,
                    pos_token_idx: None,
                };
            }
            let sub2_low = sub2.to_ascii_lowercase();
            if is_mutating_path_ci(&[top_low.as_str(), sub1_low.as_str(), sub2_low.as_str()]) {
                return CortexCliClass::MutatingForbidden(format!(
                    "{top_low} {sub1_low} {sub2_low}"
                ));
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

pub(super) fn word_has_dynamic_cortex_expansion(w: &ShellWord) -> bool {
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
    let sub1_low = top_pos
        .and_then(|p| arg_tokens.get(p + 1))
        .map(|s| s.to_ascii_lowercase());
    match classify_cortex_cli_tokens(&arg_tokens) {
        CortexCliClass::MutatingForbidden(_) => true,
        CortexCliClass::UnknownOrAmbiguous(_) => {
            if let Some(top) = top_low.as_deref()
                && MUTATING_FORBIDDEN_CLI_PATHS.iter().any(|p| p[0] == top)
            {
                return true;
            }
            match top_low.as_deref() {
                Some(
                    "ci-check" | "scip" | "critic" | "recall" | "adr" | "rules" | "eval"
                    | "doctor" | "lint",
                ) => true,
                Some("audit") => matches!(sub1_low.as_deref(), Some("verify" | "revisions")),
                Some("stats") => sub1_low.as_deref() == Some("quality"),
                _ => false,
            }
        }
        CortexCliClass::ReadOnlySafe {
            workspace_confined, ..
        } => workspace_confined || top_low.as_deref() == Some("critic"),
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
    let mut saw_herestring = words
        .iter()
        .any(|w| w.cmd_idx == cmd_idx && w.is_herestring_operand);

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

    if exec_redir_tainted
        || meta.has_file_redir
        || meta.has_heredoc
        || meta.has_proc_subst_arg
        || saw_herestring
    {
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

/// Return the global `words` index of the true command word in `cmd_idx` after unwrapping
/// transparent command wrappers (`env`, `command`, `arch`, `nice`, `timeout`, `sudo`, `script`, etc.).
pub(super) fn find_unwrapped_cmd_word_idx(
    words: &[ShellWord],
    cmd_idx: usize,
) -> Option<(usize, bool)> {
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
    global_indices
        .get(res.cmd_pos)
        .copied()
        .map(|gi| (gi, res.saw_xargs))
}
