//! Thin backward-compatible facade re-exporting Google Antigravity (`agy` CLI / IDE / 2.0)
//! lifecycle hook primitives from [`crate::harnesses`].

#![forbid(unsafe_code)]

pub use crate::harnesses::antigravity::{
    evaluate_antigravity_pre_tool_strict, extract_transcript_utterances,
    format_pre_invocation_output, is_verified_antigravity_artifact_target,
    open_verified_antigravity_transcript, open_verified_antigravity_transcript_for_conversation,
    read_bounded_transcript_delta, run_hook_agy_self_test, ALLOWED_ANTIGRAVITY_SURFACES,
    MAX_STOP_SYNC_BYTES,
};
pub use crate::harnesses::guard_core::{
    contains_inline_suppression, detect_forbidden_governance_shell_bypass,
    effective_hook_workspace, evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
    extract_run_command_string, extract_unified_patch_target_paths,
    find_protected_shell_command_target, is_protected_governance_path, scan_command_subtokens,
    PreToolUseDecision,
};
pub use crate::harnesses::stop_gate::{
    decide_stop_action, decide_stop_action_with_details, format_tier1_diagnostic_suffix,
    record_stop_ignored_baseline_if_absent, snapshot_working_tree_tier1_violation_details,
    snapshot_working_tree_tier1_violation_details_with_session,
    snapshot_working_tree_tier1_violations, StopHookDecision, MAX_STOP_DIAGNOSTIC_ITEMS,
};
