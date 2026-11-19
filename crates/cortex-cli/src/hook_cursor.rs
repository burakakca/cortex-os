//! Thin backward-compatible facade re-exporting Cursor (`cursor`) lifecycle hook bridges
//! from [`crate::harnesses::cursor`].

#![forbid(unsafe_code)]

pub use crate::harnesses::cursor::{
    effective_cursor_workspace, evaluate_cursor_before_shell_json, extract_cursor_workspace_roots,
    format_cursor_stop_output, format_cursor_stop_output_with_details, run_hook_cursor_self_test,
};
