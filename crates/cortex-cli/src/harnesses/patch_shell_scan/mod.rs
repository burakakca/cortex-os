//! Stateless shell subtoken & POSIX lexer scanner (`GAP-02` & `GAP-07`), unified patch hunk
//! parser, and inline suppression directive detector (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).

#![forbid(unsafe_code)]

mod args_cwd;
mod cmd_classifier;
mod cmd_flag_rules;
mod cortex_cli_policy;
mod cortex_cli_policy_confinement;
mod cortex_cli_policy_table;
mod deobfuscate;
mod first_party_mcp;
pub mod git_local;
mod git_local_inline;
mod git_local_worktree;
mod governance_bypass;
mod governance_bypass_rules;
mod home_env;
mod host_readonly;
mod payload_and_patch;
mod powershell;
mod powershell_norm;
pub(crate) mod protected_targets;
mod search_wrappers;
mod secret_globs;
mod shell_cwd;
mod shell_lexer;
mod shell_quotes;
mod wrappers;

pub(crate) const MAX_SHELL_SCAN_DEPTH: usize = 4;

pub(super) fn merge_shadowed(dst: &mut Vec<String>, src: &[String]) {
    for s in src {
        if !dst.iter().any(|existing| existing == s) {
            dst.push(s.clone());
        }
    }
}

pub(super) fn record_var_assign(tok: &str, vars: &mut std::collections::HashMap<String, String>) {
    if let Some((key, val)) = tok.split_once('=')
        && !key.is_empty()
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        vars.insert(key.to_string(), val.to_string());
    }
}

pub use git_local::{
    GitLocalBlock, GitLocalEvalOutcome, evaluate_git_local_write_shell_str,
    is_forbidden_git_env_var,
};
pub use governance_bypass::detect_forbidden_governance_shell_bypass;
pub use payload_and_patch::{
    collect_file_targets_and_contents, collect_run_command_strings, contains_inline_suppression,
    contains_inline_suppression_comment, extract_run_command_string,
    extract_unified_patch_target_paths,
};
pub use protected_targets::find_protected_shell_command_target;
pub use shell_quotes::scan_command_subtokens;

pub(crate) use deobfuscate::{
    is_safe_hidden_search_extension_glob, is_secret_targeted_glob_pattern,
};
pub(crate) use git_local::{
    evaluate_git_local_write_command, evaluate_git_local_write_command_with_cwd,
};
pub(crate) use git_local_inline::scan_workflow_script_git;

pub(crate) use cortex_cli_policy::MUTATING_FORBIDDEN_CLI_PATHS;
#[cfg(test)]
pub(crate) use cortex_cli_policy::{
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS, CortexCliClass, READ_ONLY_SAFE_SPECS,
    TOP_LEVEL_ALLOWED_BOOL_FLAGS, classify_cortex_cli_tokens, is_cli_flag,
    is_forbidden_or_conditional_cortex_subcmd,
};
pub(crate) use first_party_mcp::{
    INVALID_MCP_SERVER_SENTINEL, extract_top_level_mcp_server_name, is_first_party_cortex_server,
};
pub(crate) use governance_bypass::{
    detect_governance_bypass_parsed, scan_host_inline_script_governance,
};
pub(crate) use args_cwd::{
    WorkflowScopedItems, WorkflowStepCwd, WorkflowStepTargetKind, canonicalize_ws_cwd_segments,
    collect_envelope_cwds, collect_workflow_scoped_items, extract_shell_args_cwd,
    get_unique_str_norm, is_cwd_rel_tainted, is_relative_target_str, norm_key_alnum,
    rebase_relative_targets_with_cwd, resolve_workflow_step_cwd_rel,
};
pub(crate) use payload_and_patch::{
    collect_file_targets_and_contents_with_cmds, extract_unified_patch_target_paths_for_ws,
};
pub(crate) use powershell::{is_dedicated_powershell_tool, should_normalize_powershell};
pub(crate) use powershell_norm::{
    expand_powershell_whitespace_escapes, normalize_powershell_command,
};
#[cfg(test)]
pub(crate) use protected_targets::scan_shell_targets_and_checks;
pub(crate) use protected_targets::{ScanIntent, scan_workflow_script_paths_with_cwd};
pub(crate) use shell_lexer::parse_shell_command;
