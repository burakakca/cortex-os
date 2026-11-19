//! Thin backward-compatible facade re-exporting Claude Code (`claude`) lifecycle hook bridges
//! from [`crate::harnesses::claude`].

#![forbid(unsafe_code)]

pub use crate::harnesses::claude::{
    effective_claude_workspace, evaluate_claude_pre_tool_use_json, format_claude_stop_output,
    format_claude_stop_output_with_details, format_user_prompt_submit_output,
    run_hook_claude_self_test,
};
