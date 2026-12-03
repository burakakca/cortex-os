//! Stateless shell subtoken & POSIX lexer scanner (`GAP-02` & `GAP-07`), unified patch hunk
//! parser, and inline suppression directive detector (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).

#![forbid(unsafe_code)]

mod cmd_classifier;
mod cmd_flag_rules;
mod deobfuscate;
pub mod git_local;
mod git_local_inline;
mod governance_bypass;
mod governance_bypass_rules;
mod home_env;
mod host_readonly;
mod payload_and_patch;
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
pub(crate) use git_local::evaluate_git_local_write_command;
pub(crate) use git_local_inline::scan_workflow_script_git;

pub(crate) use governance_bypass::{
    detect_delegation_prompt_governance_bypass, detect_governance_bypass_parsed,
    scan_host_inline_script_governance,
};
#[cfg(test)]
pub(crate) use governance_bypass_rules::{
    CONDITIONAL_DELEGATION_CORTEX_SUBCOMMANDS, FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS,
    READ_ONLY_CORTEX_SUBCOMMANDS,
};
pub(crate) use payload_and_patch::{
    collect_file_targets_and_contents_with_cmds, extract_unified_patch_target_paths_for_ws,
};
pub(crate) use protected_targets::{ScanIntent, scan_workflow_script_paths};
#[cfg(test)]
pub(crate) use protected_targets::scan_shell_targets_and_checks;
pub(crate) use shell_lexer::parse_shell_command;