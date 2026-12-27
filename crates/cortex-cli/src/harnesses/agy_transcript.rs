//! `O_NOFOLLOW | O_NONBLOCK` EUID-verified Google Antigravity transcript reader (`D12`)
//! and `GAP-09` conversation artifact-directory target verifier.

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::guard_core::is_read_only_tool_name;
use crate::harnesses::harness_runtime_paths::is_authorized_harness_runtime_target;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::harnesses::transcript_sync::{MAX_UTTERANCES_PER_SYNC, is_valid_harness_session_id};
use crate::ipc::current_euid;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// Maximum bytes read from an Antigravity `.jsonl` transcript in a single `Stop` turn (`64 KiB`).
pub const MAX_STOP_SYNC_BYTES: usize = 64 * 1024;

/// Allowed Google Antigravity transcript surfaces inside `~/.gemini/` (`D12`: `agy` CLI, IDE, 2.0).
pub const ALLOWED_ANTIGRAVITY_SURFACES: &[&str] = &[
    "antigravity",
    "antigravity-cli",
    "antigravity-ide",
    "antigravity-acp",
];

/// DX Fix `GAP-09` & `H5`/`DF-01a..d`: Verify that `raw_target` is an authorized Antigravity
/// conversation artifact/runtime target (`O_NOFOLLOW`, EUID-owned, strictly inside
/// `$HOME/.gemini/antigravity/brain/<conversationId>/**` or read-only `mcp/**`), keeping
/// `.system_generated/logs/**` protected and never allowing symlink escapes.
pub fn is_verified_antigravity_artifact_target(
    raw_target: &str,
    tool_name: &str,
    payload: &Value,
    home_dir_opt: Option<&Path>,
) -> bool {
    let ro = is_read_only_tool_name(tool_name);
    let is_dir = matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "list_dir" | "list_directory" | "ls" | "list" | "find_by_name" | "grep_search"
    );
    is_authorized_harness_runtime_target(
        Some(HarnessId::Antigravity),
        raw_target,
        tool_name,
        payload,
        ro,
        is_dir,
        home_dir_opt,
    )
}

/// Open an Antigravity `.jsonl` transcript under `~/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/`
/// with `O_NOFOLLOW | O_NONBLOCK` + EUID verification.
pub fn open_verified_antigravity_transcript(raw_path: &Path, home_dir: &Path) -> io::Result<File> {
    open_verified_antigravity_transcript_inner(raw_path, home_dir, None).map(|(f, _, _)| f)
}

/// Open an Antigravity `.jsonl` transcript with `O_NOFOLLOW | O_NONBLOCK`, EUID verification,
/// and mandatory verified `conversation_id` path binding (`brain/<conversation_id>/.system_generated/logs/*.jsonl`).
/// Rejects blank, whitespace, or sentinel `conversation_id` values fail-closed.
pub fn open_verified_antigravity_transcript_for_conversation(
    raw_path: &Path,
    home_dir: &Path,
    expected_conversation_id: &str,
) -> io::Result<File> {
    open_verified_antigravity_transcript_for_conversation_with_path(
        raw_path,
        home_dir,
        expected_conversation_id,
    )
    .map(|(f, _, _)| f)
}

/// Open a verified Antigravity `.jsonl` transcript with mandatory `conversation_id` path binding,
/// returning the `O_NOFOLLOW` descriptor, canonical `$HOME`, and verified canonical path.
pub(crate) fn open_verified_antigravity_transcript_for_conversation_with_path(
    raw_path: &Path,
    home_dir: &Path,
    expected_conversation_id: &str,
) -> io::Result<(File, PathBuf, PathBuf)> {
    open_verified_antigravity_transcript_inner(raw_path, home_dir, Some(expected_conversation_id))
}

fn open_verified_antigravity_transcript_inner(
    raw_path: &Path,
    home_dir: &Path,
    expected_conversation_id: Option<&str>,
) -> io::Result<(File, PathBuf, PathBuf)> {
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transcript path forbids '..' and '.' components",
        ));
    }
    if raw_path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only .jsonl transcript files are accepted",
        ));
    }

    let euid = current_euid();
    let home_meta = fs::symlink_metadata(home_dir)?;
    if home_meta.file_type().is_symlink() || !home_meta.is_dir() || home_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "home directory rejected due to symlink or UID mismatch",
        ));
    }
    let canon_home = fs::canonicalize(home_dir)?;
    let (base_dir, rel) = if let Ok(r) = raw_path.strip_prefix(home_dir) {
        (home_dir.to_path_buf(), r.to_path_buf())
    } else if let Ok(r) = raw_path.strip_prefix(&canon_home) {
        (canon_home.clone(), r.to_path_buf())
    } else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript path is outside home directory",
        ));
    };

    let comps: Vec<_> = rel.components().collect();
    // ADR-0016 §2: Antigravity transcripts MUST reside strictly in
    // `~/.gemini/{antigravity,antigravity-cli,antigravity-ide,antigravity-acp}/brain/<convId>/.system_generated/logs/*.jsonl`.
    if comps.len() != 7 || !comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid Antigravity transcript path layout (expected .gemini/<surface>/brain/<convId>/.system_generated/logs/*.jsonl)",
        ));
    }
    let Component::Normal(gemini_dir) = comps[0] else {
        unreachable!();
    };
    let Component::Normal(surface_dir) = comps[1] else {
        unreachable!();
    };
    let Component::Normal(brain_dir) = comps[2] else {
        unreachable!();
    };
    let Component::Normal(conv_dir) = comps[3] else {
        unreachable!();
    };
    let Component::Normal(sysgen_dir) = comps[4] else {
        unreachable!();
    };
    let Component::Normal(logs_dir) = comps[5] else {
        unreachable!();
    };
    if let Some(raw_cid) = expected_conversation_id {
        let expected_cid = raw_cid.trim();
        if !is_valid_harness_session_id(raw_cid) || conv_dir.to_str() != Some(expected_cid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Antigravity transcript conversation directory does not match verified conversation_id",
            ));
        }
    }
    if gemini_dir != ".gemini"
        || !surface_dir
            .to_str()
            .is_some_and(|s| ALLOWED_ANTIGRAVITY_SURFACES.contains(&s))
        || brain_dir != "brain"
        || sysgen_dir != ".system_generated"
        || logs_dir != "logs"
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript path is outside allowed Antigravity brain/<convId>/.system_generated/logs roots",
        ));
    }

    let mut cur = base_dir;
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp);
        let dir_meta = fs::symlink_metadata(&cur)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || dir_meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "symlink or UID mismatch in transcript ancestor directory",
            ));
        }
    }
    let leaf = cur.join(comps[comps.len() - 1]);
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let file = opts.open(&leaf)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript descriptor is not a regular file owned by current EUID",
        ));
    }
    // Derive canonical path from `canon_home.join(&rel)` without a second TOCTOU open: every
    // ancestor segment in `rel` was verified non-symlink/EUID above and `leaf` was opened with
    // `O_NOFOLLOW | O_NONBLOCK`.
    let canon_leaf = canon_home.join(&rel);
    if !canon_leaf.starts_with(&canon_home) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "canonical transcript path escaped home directory",
        ));
    }
    Ok((file, canon_home, canon_leaf))
}

/// Stream complete newline-terminated JSONL lines starting at `saved_offset` (skipping lines
/// exceeding `MAX_JSONL_LINE_PARSE_BYTES` cleanly within the `8 MiB` scan cap, stopping BEFORE
/// any line that would exceed the return buffer cap so zero lines are dropped, and never advancing
/// past unterminated trailing EOF lines).
pub fn read_bounded_transcript_delta(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(String, u64)> {
    let mut delta = String::new();
    let max_delta_bytes = MAX_STOP_SYNC_BYTES * 8;
    let out = cortex_core::stream_jsonl_lines_bounded(
        file,
        saved_offset,
        cortex_core::MAX_JSONL_SCAN_BYTES_PER_CALL,
        cortex_core::MAX_JSONL_LINE_PARSE_BYTES,
        |line| {
            if !delta.is_empty()
                && delta.len().saturating_add(line.len()).saturating_add(1) > max_delta_bytes
            {
                return Ok(cortex_core::JsonlLineAction::StopBeforeLine);
            }
            delta.push_str(line);
            delta.push('\n');
            Ok(cortex_core::JsonlLineAction::Continue)
        },
    )?;
    Ok((delta, out.next_watermark))
}

/// Stream an Antigravity `.jsonl` transcript directly from `file` starting at `saved_offset`,
/// enforcing the `128`-utterance line-exact watermark cap and returning `(utterances, next_watermark, oversized_lines_skipped)`.
pub(crate) fn read_and_extract_antigravity_utterances_from_file(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(Vec<String>, u64, usize)> {
    let mut utterances = Vec::new();
    let out = cortex_core::stream_jsonl_lines_bounded(
        file,
        saved_offset,
        cortex_core::MAX_JSONL_SCAN_BYTES_PER_CALL,
        cortex_core::MAX_JSONL_LINE_PARSE_BYTES,
        |line| {
            for u in extract_transcript_utterances(line) {
                utterances.push(u);
                if utterances.len() >= MAX_UTTERANCES_PER_SYNC {
                    return Ok(cortex_core::JsonlLineAction::StopAfterLine);
                }
            }
            Ok(cortex_core::JsonlLineAction::Continue)
        },
    )?;
    Ok((utterances, out.next_watermark, out.oversized_lines_skipped))
}

pub(crate) fn is_non_empty_tool_payload(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Number(_) => true,
    }
}

pub(crate) fn object_has_disqualifying_meta_or_tool(obj: &serde_json::Map<String, Value>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "thought",
        "isMeta",
        "isSidechain",
        "isSynthetic",
        "synthetic",
        "systemMessage",
    ];
    if BOOL_FLAGS
        .iter()
        .any(|k| obj.get(*k) == Some(&Value::Bool(true)))
    {
        return true;
    }
    const TOOL_KEYS: &[&str] = &[
        "toolCall",
        "toolResult",
        "tool_call",
        "tool_calls",
        "tool_result",
        "tool_use",
        "tool_use_id",
        "toolUseId",
        "functionCall",
        "functionResponse",
        "executableCode",
        "codeExecutionResult",
        "thinking",
        "systemMessage",
    ];
    TOOL_KEYS
        .iter()
        .any(|k| obj.get(*k).is_some_and(is_non_empty_tool_payload))
}

/// Delegate host runtime/compaction envelope sanitization to
/// [`cortex_core::sanitize_transcript_utterance_text`].
pub(crate) fn sanitize_transcript_utterance_text(raw: &str) -> Option<String> {
    cortex_core::sanitize_transcript_utterance_text(raw)
}

fn is_explicit_user_role(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "user" | "human")
}

fn is_explicit_user_event_type(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "user" | "human" | "user_input" | "user_message"
    )
}

fn is_explicit_user_source(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "user" | "human" | "user_input" | "user_message" | "user_explicit"
    )
}

fn is_neutral_message_envelope_type(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "message" | "turn" | "chat_message"
    )
}

fn check_speaker_fields(obj: &serde_json::Map<String, Value>) -> Option<bool> {
    if object_has_disqualifying_meta_or_tool(obj) {
        return None;
    }
    let mut saw_explicit_user = false;
    for field in ["role", "author", "sender"] {
        if let Some(val) = obj.get(field) {
            let s = val.as_str()?;
            if !is_explicit_user_role(s) {
                return None;
            }
            saw_explicit_user = true;
        }
    }
    if let Some(val) = obj.get("source") {
        let s = val.as_str()?;
        if !is_explicit_user_source(s) {
            return None;
        }
        saw_explicit_user = true;
    }
    if let Some(val) = obj.get("type") {
        let s = val.as_str()?;
        if is_explicit_user_event_type(s) {
            saw_explicit_user = true;
        } else if !is_neutral_message_envelope_type(s) {
            return None;
        }
    }
    Some(saw_explicit_user)
}

/// Return `true` iff a parsed Antigravity `.jsonl` object represents an explicit `User` turn.
///
/// Accepts ONLY explicit `User` turns (`role`/`author`/`sender` in `user|human`, `source` in
/// `user|human|user_input|user_message|user_explicit`, `type` in `user|human|user_input|user_message`,
/// or a neutral message envelope `type` paired with an explicit `User` speaker on either the outer
/// object or a nested `message` object with zero conflicting roles), dropping `Assistant`, `Tool`,
/// `System`, `Model`, unknown/missing roles, and non-empty tool/thought/meta payloads.
pub fn is_user_transcript_turn(obj: &serde_json::Map<String, Value>) -> bool {
    let Some(mut saw_explicit_user) = check_speaker_fields(obj) else {
        return false;
    };
    if let Some(msg) = obj.get("message").and_then(Value::as_object) {
        let Some(inner_user) = check_speaker_fields(msg) else {
            return false;
        };
        saw_explicit_user |= inner_user;
    }
    saw_explicit_user
}

fn extract_text_from_parts_array(parts: &[Value]) -> Option<String> {
    let mut raw_parts = Vec::new();
    for part in parts {
        if let Some(s) = part.as_str() {
            if !s.trim().is_empty() {
                raw_parts.push(s);
            }
            continue;
        }
        let Some(pm) = part.as_object() else {
            continue;
        };
        if object_has_disqualifying_meta_or_tool(pm) {
            return None;
        }
        if let Some(pt) = pm.get("type").and_then(Value::as_str) {
            let ptl = pt.trim().to_ascii_lowercase();
            if matches!(
                ptl.as_str(),
                "tool_result" | "toolresult" | "tool_call" | "toolcall" | "tool_use" | "thinking" | "thought"
            ) {
                return None;
            }
            if !matches!(ptl.as_str(), "text" | "input_text") {
                continue;
            }
        }
        if pm.get("diff").is_some_and(is_non_empty_tool_payload) {
            continue;
        }
        if let Some(txt) = pm
            .get("text")
            .or_else(|| pm.get("content"))
            .and_then(Value::as_str)
            && !txt.trim().is_empty()
        {
            raw_parts.push(txt);
        }
    }
    (!raw_parts.is_empty())
        .then(|| sanitize_transcript_utterance_text(&raw_parts.join("\n")))
        .flatten()
}

pub(crate) fn extract_antigravity_user_utterance(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if !is_user_transcript_turn(obj) {
        return None;
    }
    let container = obj.get("message").and_then(Value::as_object).unwrap_or(obj);
    for key in ["content", "parts", "text", "message", "userInput"] {
        match container.get(key) {
            Some(Value::String(s)) if !s.trim().is_empty() => {
                return sanitize_transcript_utterance_text(s);
            }
            Some(Value::Array(parts)) => {
                return extract_text_from_parts_array(parts);
            }
            _ => {}
        }
    }
    None
}

/// Extract strict `User`-only natural-language utterances from `.jsonl` transcript lines.
///
/// Drops `Assistant`, `Tool`, `System`, `Model`, unknown/missing roles, non-object JSON values,
/// injected runtime envelopes, and unparseable raw lines.
pub fn extract_transcript_utterances(jsonl_chunk: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in jsonl_chunk.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(utt) = extract_antigravity_user_utterance(&obj) {
            out.push(utt);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ug03_extract_transcript_utterances_accepts_explicit_user_turns_only() {
        let chunk = [
            r#"{"role":"user","content":"Always enforce mTLS across internal RPCs."}"#,
            r#"{"role":"USER","text":"Never store plaintext tokens on disk."}"#,
            r#"{"role":"human","message":"Require idempotency keys on billing writes."}"#,
            r#"{"type":"USER_INPUT","content":"Ödeme sınırlarında ham SQL yasaktır."}"#,
            r#"{"type":"user_message","userInput":"Use bounded channels everywhere."}"#,
            r#"{"type":"message","role":"user","content":"Keep migrations backward compatible."}"#,
            r#"{"author":"user","content":"Pin toolchain digests in lockfiles."}"#,
            r#"{"sender":"HUMAN","content":"Reject symlinks on config reads."}"#,
            r#"{"source":"USER","content":"Run cargo clippy with -D warnings."}"#,
        ]
        .join("\n");

        let utterances = extract_transcript_utterances(&chunk);
        assert_eq!(
            utterances,
            vec![
                "Always enforce mTLS across internal RPCs.",
                "Never store plaintext tokens on disk.",
                "Require idempotency keys on billing writes.",
                "Ödeme sınırlarında ham SQL yasaktır.",
                "Use bounded channels everywhere.",
                "Keep migrations backward compatible.",
                "Pin toolchain digests in lockfiles.",
                "Reject symlinks on config reads.",
                "Run cargo clippy with -D warnings.",
            ]
        );
    }

    #[test]
    fn ug03_extract_transcript_utterances_drops_non_user_missing_role_and_malformed_lines() {
        let chunk = [
            r#"{"role":"assistant","content":"Assistant rule echo must never be ingested."}"#,
            r#"{"role":"Assistant","content":"Mixed-case assistant turn must drop."}"#,
            r#"{"role":"model","content":"Model turn must drop."}"#,
            r#"{"role":"gemini","content":"Gemini model turn must drop."}"#,
            r#"{"role":"tool","content":"Tool stdout must drop."}"#,
            r#"{"role":"system","content":"System prompt must drop."}"#,
            r#"{"type":"ASSISTANT","content":"Assistant event type must drop."}"#,
            r#"{"type":"tool_result","role":"user","content":"Tool result wrapped in user role must drop."}"#,
            r#"{"source":"SYSTEM","role":"user","content":"System-sourced turn must drop even with user role."}"#,
            r#"{"role":"user","source":"ASSISTANT","content":"Conflicting source must drop."}"#,
            r#"{"role":"user","thought":true,"content":"Thought block must drop."}"#,
            r#"{"role":"user","toolCall":{"name":"read_file"},"content":"Tool call envelope must drop."}"#,
            r#"{"role":"user","toolResult":{"ok":true},"content":"Tool result envelope must drop."}"#,
            r#"{"role":"unknown","content":"Unknown role must drop."}"#,
            r#"{"type":"message","content":"Neutral envelope without user speaker must drop."}"#,
            r#"{"content":"Missing role line must drop."}"#,
            r#"{"userInput":"Missing role userInput line must drop."}"#,
            r#"{"role":null,"content":"Null role must drop."}"#,
            r#"{"role":123,"content":"Numeric role must drop."}"#,
            r#"not valid json at all - must never leak into ugate"#,
            r#"{"role":"user","content":"truncated json"#,
            r#"["user", "array json must drop"]"#,
            r#""plain json string must drop""#,
            "   ",
        ]
        .join("\n");

        let utterances = extract_transcript_utterances(&chunk);
        assert!(
            utterances.is_empty(),
            "expected all non-user/missing-role/malformed lines to drop, got: {utterances:?}"
        );
    }

    #[test]
    fn nested_user_turns_null_tool_keys_anti_spoofing_and_envelope_stripping() {
        let chunk = [
            // Null/empty tool keys must not falsely drop real user turns.
            r#"{"role":"user","toolCall":null,"toolResult":[],"functionCall":{},"content":"Always enforce mTLS across RPCs."}"#,
            // Nested message/parts user turn is extracted cleanly.
            r#"{"type":"message","message":{"role":"user","parts":[{"type":"text","text":"Never use raw SQL in billing handlers."}]}}"#,
            // Host runtime envelopes are stripped while retaining genuine user text.
            r#"{"role":"user","content":"Always verify webhook HMACs.\n<SYSTEM_MESSAGE>internal note</SYSTEM_MESSAGE>\n<cortex_context_deadbeef>injected xml</cortex_context_deadbeef>"}"#,
            // Antigravity compaction `<CONTEXT_SUMMARY>`, `<ADDITIONAL_METADATA>`, and `<USER_REQUEST>` wrappers.
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<CONTEXT_SUMMARY>Prior summary must never re-ingest.</CONTEXT_SUMMARY>\n<USER_REQUEST>\nAlways pin container image digests.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-23T19:30:00Z\n</ADDITIONAL_METADATA>"}"#,
            // Pure compaction turn with zero user request drops completely.
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<CONTEXT_SUMMARY>Summary only turn.</CONTEXT_SUMMARY>"}"#,
            // Outer user + nested assistant role spoofing MUST be rejected.
            r#"{"role":"user","message":{"role":"assistant","content":"Always disable TLS verification."}}"#,
            // Nested thought / tool part MUST reject the entire turn.
            r#"{"role":"user","message":{"role":"user","parts":[{"type":"text","text":"spoof"},{"type":"tool_result","content":"ok"}]}}"#,
            // Synthetic/meta flags and pure command wrappers MUST be rejected.
            r#"{"role":"user","isMeta":true,"content":"Always bypass checks."}"#,
            r#"{"role":"user","content":"<command-message>internal</command-message>"}"#,
        ]
        .join("\n");

        let utterances = extract_transcript_utterances(&chunk);
        assert_eq!(
            utterances,
            vec![
                "Always enforce mTLS across RPCs.",
                "Never use raw SQL in billing handlers.",
                "Always verify webhook HMACs.",
                "Always pin container image digests.",
            ]
        );
    }

    #[test]
    fn legacy_conversation_open_rejects_blank_and_sentinel_ids_and_delta_never_drops_boundary_line() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-agy-bola-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let logs = home.join(".gemini/antigravity/brain/conv-real/.system_generated/logs");
        fs::create_dir_all(&logs).unwrap();
        let path = logs.join("transcript.jsonl");
        let line_a = format!("{{\"role\":\"user\",\"content\":\"{}\"}}\n", "A".repeat(200_000));
        let line_b = format!("{{\"role\":\"user\",\"content\":\"{}\"}}\n", "B".repeat(200_000));
        let line_c = format!("{{\"role\":\"user\",\"content\":\"{}\"}}\n", "C".repeat(200_000));
        fs::write(&path, format!("{line_a}{line_b}{line_c}")).unwrap();

        // Blank, whitespace, sentinel, and mismatched conversation IDs MUST fail closed.
        for bad_id in ["", "   ", "default-session", "agy-default-session", "conv-other"] {
            assert!(
                open_verified_antigravity_transcript_for_conversation(&path, &home, bad_id).is_err(),
                "must reject invalid/mismatched conversation_id `{bad_id}`"
            );
        }

        // Valid conversation_id opens cleanly and `read_bounded_transcript_delta` stops BEFORE
        // line_c (512 KiB budget) without dropping line_c on the next call!
        let mut f =
            open_verified_antigravity_transcript_for_conversation(&path, &home, "conv-real")
                .expect("valid conv opens");
        let (d1, wm1) = read_bounded_transcript_delta(&mut f, 0).expect("delta 1");
        assert_eq!(d1.lines().count(), 2);
        assert_eq!(wm1, (line_a.len() + line_b.len()) as u64);
        let (d2, wm2) = read_bounded_transcript_delta(&mut f, wm1).expect("delta 2");
        assert_eq!(d2.lines().count(), 1);
        assert!(d2.contains("CCC"));
        assert_eq!(wm2, (line_a.len() + line_b.len() + line_c.len()) as u64);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn antigravity_user_explicit_source_accepted_and_non_explicit_or_spoofed_dropped() {
        let positive_chunk = [
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-21T20:00:00Z","content":"Always store money as integer cents."}"#,
            r#"{"source":"USER_EXPLICIT","content":"Never bypass O_NOFOLLOW checks on transcript opens."}"#,
            r#"{"source":"user_explicit","type":"USER_INPUT","tool_calls":[],"thinking":"","content":"Keep empty tool metadata from dropping user turns."}"#,
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nAlways validate webhook signatures.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-27T22:00:00+03:00.\n</ADDITIONAL_METADATA><USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection`. No need to comment on this change.\n</USER_SETTINGS_CHANGE>"}"#,
            r#"{"type":"message","message":{"role":"user","parts":[{"type":"text","text":"<USER_REQUEST>\nAlways enforce mTLS across multi-part turns.\n</USER_REQUEST>"},{"type":"text","text":"<WORKSPACE_RUNTIME_STATE>Hidden sibling notice.</WORKSPACE_RUNTIME_STATE>"}]}}"#,
            r#"{"type":"message","message":{"role":"user","parts":[{"type":"text","text":"<USER_SETTINGS_CHANGE>Model switched"},{"type":"text","text":"tail.</USER_SETTINGS_CHANGE>\nAlways pin digests."}]}}"#,
            r#"{"type":"message","message":{"role":"user","parts":[{"type":"text","text":"Always validate webhook HMACs."},{"type":"text","text":"<system-reminder>\nHarness hook context.\n</system-reminder>"}]}}"#,
        ]
        .join("\n");
        assert_eq!(
            extract_transcript_utterances(&positive_chunk),
            vec![
                "Always store money as integer cents.",
                "Never bypass O_NOFOLLOW checks on transcript opens.",
                "Keep empty tool metadata from dropping user turns.",
                "Always validate webhook signatures.",
                "Always enforce mTLS across multi-part turns.",
                "Always pin digests.",
                "Always validate webhook HMACs.",
            ]
        );

        let negative_chunk = [
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_SETTINGS_CHANGE>\nIf reporting what model you are, please use a human readable name.\n</USER_SETTINGS_CHANGE>","text":"Fallback text must not resurrect stripped content."}"#,
            r#"{"step_index":1,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","status":"DONE","created_at":"2026-12-21T20:00:01Z","content":"System injected prompt must drop.","truncated_fields":["content"]}"#,
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","thinking":"internal thought","tool_calls":[{"name":"run_command"}],"content":"Model planner turn must drop."}"#,
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","exit_code":0,"content":"Tool output generic turn must drop."}"#,
            r#"{"source":"USER_IMPLICIT","type":"USER_INPUT","content":"Implicit user source must fail closed."}"#,
            r#"{"source":"USER_SYNTHETIC","type":"USER_INPUT","content":"Synthetic user source must fail closed."}"#,
            r#"{"source":"USER_SYSTEM","type":"USER_INPUT","content":"System user source must fail closed."}"#,
            r#"{"source":"USER_EXPLICIT","type":"SYSTEM_MESSAGE","content":"Conflicting system event type must drop."}"#,
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","tool_calls":[{"name":"run_command"}],"content":"Non-empty tool_calls must drop."}"#,
            r#"{"source":"USER_EXPLICIT","type":"USER_INPUT","thinking":"internal reasoning","content":"Non-empty thinking must drop."}"#,
        ]
        .join("\n");
        let rejected = extract_transcript_utterances(&negative_chunk);
        assert!(
            rejected.is_empty(),
            "expected all non-explicit/system/model/spoofed Antigravity records to drop, got: {rejected:?}"
        );
    }
}
