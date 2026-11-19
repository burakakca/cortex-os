//! Thin backward-compatible facade re-exporting Legacy Enterprise/Vertex Gemini CLI (`gemini-legacy`)
//! lifecycle hook bridges from [`crate::harnesses::gemini_legacy`].

#![forbid(unsafe_code)]

pub use crate::harnesses::gemini_legacy::{
    decide_after_agent_action, decide_after_agent_action_with_details, effective_gemini_workspace,
    evaluate_before_tool_payload, format_before_agent_output, open_verified_gemini_transcript,
    parse_gemini_session_json_str, read_gemini_transcript_delta, run_hook_gemini_self_test,
    GeminiAfterAgentOutput, GeminiTranscriptDelta, GeminiTranscriptFormat,
};
