//! Stateless shell subtoken & POSIX lexer scanner (`GAP-02` & `GAP-07`), unified patch hunk
//! parser, and inline suppression directive detector (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).

#![forbid(unsafe_code)]

mod cmd_classifier;
mod cmd_flag_rules;
mod deobfuscate;
pub mod git_local;
mod governance_bypass;
mod home_env;
mod payload_and_patch;
pub(crate) mod protected_targets;
mod shell_lexer;
mod shell_quotes;

pub(crate) const MAX_SHELL_SCAN_DEPTH: usize = 4;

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

pub(crate) use git_local::evaluate_git_local_write_command;

pub(crate) use governance_bypass::detect_governance_bypass_parsed;
pub(crate) use payload_and_patch::{
    collect_file_targets_and_contents_with_cmds, extract_unified_patch_target_paths_for_ws,
};
pub(crate) use protected_targets::{ScanIntent, scan_shell_targets_and_checks};
pub(crate) use shell_lexer::parse_shell_command;