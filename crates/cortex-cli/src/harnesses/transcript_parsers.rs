//! Human-`User`-only JSONL & rewritten-JSON transcript parsers and bounded delta readers
//! split from `transcript_sync.rs` (`ADR-0016` §3).

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::agy_transcript::{
    extract_transcript_utterances, is_non_empty_tool_payload,
    object_has_disqualifying_meta_or_tool, read_bounded_transcript_delta,
    sanitize_transcript_utterance_text,
};
use crate::harnesses::transcript_sync::{
    ExtractedTranscriptTurn, MAX_JSON_TRANSCRIPT_BYTES, MAX_UTTERANCES_PER_SYNC,
    OpenCodeEmbeddedSession, TranscriptFormat, VerifiedTranscriptHandle,
    path_matches_workspace_variants, workspace_path_variants,
};
use serde_json::Value;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Stream complete `\n`-terminated lines from an append-only `.jsonl` transcript using the
/// shared O(1)-memory streaming reader (`256 KiB` line cap, `8 MiB` scan cap, mid-line
/// self-healing, stopping cleanly before lines exceeding the return budget, and never advancing
/// past an unterminated trailing EOF line).
pub fn read_bounded_jsonl_delta_strict(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(String, u64)> {
    read_bounded_transcript_delta(file, saved_offset)
}

fn sanitize_user_text(text: &str) -> Option<String> {
    sanitize_transcript_utterance_text(text)
}

fn check_embedded_workspace_field(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    ws_variants: &[String],
) -> Result<bool, String> {
    if ws_variants.is_empty() {
        return Ok(false);
    }
    let mut saw_any = false;
    for &k in keys {
        if let Some(s) = obj
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            saw_any = true;
            if !path_matches_workspace_variants(s, ws_variants) {
                return Err(format!(
                    "PermissionDenied: transcript metadata `{k}` does not match authenticated workspace_root (BOLA)"
                ));
            }
        }
    }
    Ok(saw_any)
}

fn extract_claude_jsonl_utterances(
    delta: &str,
    ws_variants: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in delta.lines() {
        if out.len() >= MAX_UTTERANCES_PER_SYNC {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let _ = check_embedded_workspace_field(&obj, &["cwd"], ws_variants)?;
        if object_has_disqualifying_meta_or_tool(&obj) {
            continue;
        }
        if let Some(t) = obj.get("type").and_then(Value::as_str)
            && !t.eq_ignore_ascii_case("user")
        {
            continue;
        }
        if let Some(outer_role) = obj.get("role").and_then(Value::as_str)
            && !outer_role.eq_ignore_ascii_case("user")
        {
            continue;
        }
        let content_val = if let Some(msg) = obj.get("message").and_then(Value::as_object) {
            if object_has_disqualifying_meta_or_tool(msg)
                || msg
                    .get("role")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                    != Some("user")
            {
                continue;
            }
            msg.get("content")
        } else if obj
            .get("role")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
            == Some("user")
        {
            obj.get("content")
        } else {
            continue;
        };

        match content_val {
            Some(Value::String(s)) => {
                if let Some(clean) = sanitize_user_text(s) {
                    out.push(clean);
                }
            }
            Some(Value::Array(blocks)) => {
                let has_tool_result = blocks.iter().any(|b| {
                    b.as_object().is_some_and(|bm| {
                        object_has_disqualifying_meta_or_tool(bm)
                            || bm
                                .get("type")
                                .and_then(Value::as_str)
                                .is_some_and(|t| {
                                    matches!(
                                        t.to_ascii_lowercase().as_str(),
                                        "tool_result" | "tool_use" | "thinking" | "thought"
                                    )
                                })
                    })
                });
                if has_tool_result {
                    continue;
                }
                let mut raw_parts = Vec::new();
                for block in blocks {
                    let Some(bm) = block.as_object() else {
                        continue;
                    };
                    if bm
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("text"))
                        && let Some(txt) = bm.get("text").and_then(Value::as_str)
                        && !txt.trim().is_empty()
                    {
                        raw_parts.push(txt);
                    }
                }
                if !raw_parts.is_empty()
                    && let Some(clean) = sanitize_user_text(&raw_parts.join("\n"))
                {
                    out.push(clean);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn extract_pi_jsonl_utterances(
    delta: &str,
    ws_variants: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in delta.lines() {
        if out.len() >= MAX_UTTERANCES_PER_SYNC {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let _ = check_embedded_workspace_field(&obj, &["cwd"], ws_variants)?;
        if obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some("message")
        {
            continue;
        }
        if let Some(outer_role) = obj.get("role").and_then(Value::as_str)
            && !outer_role.eq_ignore_ascii_case("user")
        {
            continue;
        }
        let Some(msg) = obj.get("message").and_then(Value::as_object) else {
            continue;
        };
        if msg
            .get("role")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some("user")
            || object_has_disqualifying_meta_or_tool(&obj)
            || object_has_disqualifying_meta_or_tool(msg)
        {
            continue;
        }
        match msg.get("content") {
            Some(Value::String(s)) => {
                if let Some(clean) = sanitize_user_text(s) {
                    out.push(clean);
                }
            }
            Some(Value::Array(blocks)) => {
                let has_tool = blocks.iter().any(|b| {
                    b.as_object().is_some_and(|bm| {
                        object_has_disqualifying_meta_or_tool(bm)
                            || bm.get("type").and_then(Value::as_str).is_some_and(|t| {
                                matches!(
                                    t.to_ascii_lowercase().as_str(),
                                    "toolresult" | "tool_result" | "toolcall" | "tool_call" | "tool_use" | "thinking" | "thought"
                                )
                            })
                    })
                });
                if has_tool {
                    continue;
                }
                let mut raw_parts = Vec::new();
                for block in blocks {
                    let Some(bm) = block.as_object() else {
                        continue;
                    };
                    if bm
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("text"))
                        && let Some(txt) = bm.get("text").and_then(Value::as_str)
                        && !txt.trim().is_empty()
                    {
                        raw_parts.push(txt);
                    }
                }
                if !raw_parts.is_empty()
                    && let Some(clean) = sanitize_user_text(&raw_parts.join("\n"))
                {
                    out.push(clean);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn verify_message_obj_user_role(
    obj: &serde_json::Map<String, Value>,
    accept_type_as_role: bool,
) -> Option<bool> {
    if object_has_disqualifying_meta_or_tool(obj) {
        return None;
    }
    let mut saw_user = false;
    for field in ["role", "author", "sender", "source"] {
        if let Some(val) = obj.get(field) {
            let s = val.as_str()?;
            if !matches!(s.trim().to_ascii_lowercase().as_str(), "user" | "human") {
                return None;
            }
            saw_user = true;
        }
    }
    if let Some(val) = obj.get("type") {
        let s = val.as_str()?;
        let low = s.trim().to_ascii_lowercase();
        if accept_type_as_role && matches!(low.as_str(), "user" | "human") {
            saw_user = true;
        } else if !matches!(low.as_str(), "message" | "turn" | "chat_message")
            && !(accept_type_as_role && matches!(low.as_str(), "user" | "human"))
        {
            return None;
        }
    }
    Some(saw_user)
}

fn extract_user_text_from_message_obj(
    obj: &serde_json::Map<String, Value>,
    accept_type_as_role: bool,
) -> Option<String> {
    let mut saw_user = verify_message_obj_user_role(obj, accept_type_as_role)?;
    let container = if let Some(msg) = obj.get("message").and_then(Value::as_object) {
        saw_user |= verify_message_obj_user_role(msg, accept_type_as_role)?;
        msg
    } else {
        obj
    };
    if !saw_user {
        return None;
    }
    let body_val = container
        .get("content")
        .or_else(|| container.get("parts"))
        .or_else(|| container.get("text"));
    match body_val {
        Some(Value::String(s)) => sanitize_user_text(s),
        Some(Value::Array(parts)) => {
            let mut joined = Vec::new();
            for p in parts {
                let Some(pm) = p.as_object() else {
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
                    joined.push(txt);
                }
            }
            (!joined.is_empty())
                .then(|| sanitize_user_text(&joined.join("\n")))
                .flatten()
        }
        _ => None,
    }
}

fn extract_generic_jsonl_utterances(
    delta: &str,
    harness: HarnessId,
    ws_variants: &[String],
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in delta.lines() {
        if out.len() >= MAX_UTTERANCES_PER_SYNC {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let _ = check_embedded_workspace_field(
            &obj,
            &["directory", "worktree", "cwd", "projectRoot"],
            ws_variants,
        )?;
        if let Some(txt) =
            extract_user_text_from_message_obj(&obj, harness == HarnessId::GeminiLegacy)
        {
            out.push(txt);
        }
    }
    Ok(out)
}

fn observe_opencode_session_value(val: &Value, state: &mut OpenCodeEmbeddedSession) -> bool {
    let Some(raw) = val.as_str() else {
        *state = OpenCodeEmbeddedSession::InvalidOrConflict;
        return false;
    };
    if !cortex_core::grants::is_valid_harness_session_id(raw) {
        *state = OpenCodeEmbeddedSession::InvalidOrConflict;
        return false;
    }
    let trimmed = raw.trim();
    match state {
        OpenCodeEmbeddedSession::Absent => {
            *state = OpenCodeEmbeddedSession::Valid {
                session_id: trimmed.to_string(),
                all_user_utterances_tagged: true,
            };
            true
        }
        OpenCodeEmbeddedSession::Valid { session_id, .. } => {
            if cortex_core::canonical_session_ids_equal(session_id, trimmed) {
                true
            } else {
                *state = OpenCodeEmbeddedSession::InvalidOrConflict;
                false
            }
        }
        OpenCodeEmbeddedSession::InvalidOrConflict => false,
    }
}

/// Inspect all session-ID keys (`sessionID`, `sessionId`, `session_id`, plus nested `session`
/// and `metadata` containers) in `obj`, updating `state` fail-closed on any invalid/sentinel
/// value or cross-alias/cross-record mismatch. Returns `true` iff `obj` carried at least one
/// consistent valid session ID.
fn observe_opencode_session_obj(
    obj: &serde_json::Map<String, Value>,
    state: &mut OpenCodeEmbeddedSession,
) -> bool {
    let mut saw_valid = false;
    for key in ["sessionID", "sessionId", "session_id"] {
        if let Some(val) = obj.get(key) {
            if observe_opencode_session_value(val, state) {
                saw_valid = true;
            } else {
                return false;
            }
        }
    }
    if let Some(sess) = obj.get("session").and_then(Value::as_object) {
        for key in ["id", "sessionID", "sessionId", "session_id"] {
            if let Some(val) = sess.get(key) {
                if observe_opencode_session_value(val, state) {
                    saw_valid = true;
                } else {
                    return false;
                }
            }
        }
    }
    for container in ["metadata", "message"] {
        if let Some(sub) = obj.get(container).and_then(Value::as_object) {
            for key in ["sessionID", "sessionId", "session_id"] {
                if let Some(val) = sub.get(key) {
                    if observe_opencode_session_value(val, state) {
                        saw_valid = true;
                    } else {
                        return false;
                    }
                }
            }
        }
    }
    saw_valid
}

fn read_and_extract_rewritten_json(
    file: &mut File,
    saved_msg_idx: u64,
    harness: HarnessId,
    ws_variants: &[String],
) -> Result<ExtractedTranscriptTurn, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("transcript metadata failed: {e}"))?;
    if meta.len() > MAX_JSON_TRANSCRIPT_BYTES {
        return Err(format!(
            "PermissionDenied: JSON transcript exceeds {} MiB cap",
            MAX_JSON_TRANSCRIPT_BYTES / (1024 * 1024)
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("transcript seek failed: {e}"))?;
    let mut raw = String::new();
    file.take(MAX_JSON_TRANSCRIPT_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("transcript read failed: {e}"))?;
    if raw.len() as u64 > MAX_JSON_TRANSCRIPT_BYTES {
        return Err("PermissionDenied: JSON transcript exceeded 8 MiB cap".to_string());
    }
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON transcript: {e}"))?;

    let mut saw_ws_meta = false;
    let mut opencode_embedded_session = OpenCodeEmbeddedSession::Absent;
    let mut root_has_opencode_sid = false;
    if let Some(root) = val.as_object() {
        saw_ws_meta |= check_embedded_workspace_field(
            root,
            &["directory", "worktree", "cwd", "projectRoot"],
            ws_variants,
        )?;
        if harness == HarnessId::OpenCode {
            root_has_opencode_sid =
                observe_opencode_session_obj(root, &mut opencode_embedded_session);
        }
        if let Some(sess) = root.get("session").and_then(Value::as_object) {
            saw_ws_meta |= check_embedded_workspace_field(
                sess,
                &["directory", "worktree", "cwd", "projectRoot"],
                ws_variants,
            )?;
        }
        if let Some(meta_obj) = root.get("metadata").and_then(Value::as_object) {
            saw_ws_meta |= check_embedded_workspace_field(
                meta_obj,
                &["directory", "worktree", "cwd", "projectRoot"],
                ws_variants,
            )?;
        }
    }
    if harness == HarnessId::OpenCode && !saw_ws_meta {
        return Err(
            "PermissionDenied: OpenCode JSON transcript missing verified directory/worktree workspace metadata (BOLA)"
                .to_string(),
        );
    }

    if harness == HarnessId::GeminiLegacy {
        let (_sid, turns) = cortex_core::parse_gemini_session_json_str(&raw)?;
        let total = turns.len() as u64;
        let start = if saved_msg_idx > total { 0 } else { saved_msg_idx as usize };
        let mut utterances = Vec::new();
        let mut consumed = start;
        for turn in &turns[start..] {
            if utterances.len() >= MAX_UTTERANCES_PER_SYNC {
                break;
            }
            consumed += 1;
            if turn.role == cortex_core::GeminiMessageRole::User
                && let Some(clean) = sanitize_user_text(&turn.content)
            {
                utterances.push(clean);
            }
        }
        return Ok(ExtractedTranscriptTurn {
            utterances,
            next_watermark: consumed as u64,
            oversized_lines_skipped: 0,
            opencode_embedded_session: OpenCodeEmbeddedSession::Absent,
        });
    }

    let messages_slice: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(root) = val.as_object() {
        if let Some(arr) = root
            .get("messages")
            .or_else(|| root.get("conversation"))
            .or_else(|| root.get("turns"))
            .or_else(|| root.get("history"))
            .and_then(Value::as_array)
        {
            arr.iter().collect()
        } else if root.contains_key("role") || root.contains_key("message") {
            vec![&val]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if harness == HarnessId::OpenCode {
        for msg in &messages_slice {
            if let Some(obj) = msg.as_object() {
                let _ = observe_opencode_session_obj(obj, &mut opencode_embedded_session);
            }
        }
    }

    let total = messages_slice.len() as u64;
    let start = if saved_msg_idx > total { 0 } else { saved_msg_idx as usize };
    let mut utterances = Vec::new();
    let mut consumed = start;
    let mut any_untagged_user_msg = false;
    for msg in &messages_slice[start..] {
        if utterances.len() >= MAX_UTTERANCES_PER_SYNC {
            break;
        }
        consumed += 1;
        if let Some(obj) = msg.as_object() {
            let _ = check_embedded_workspace_field(
                obj,
                &["directory", "worktree", "cwd", "projectRoot"],
                ws_variants,
            )?;
            if let Some(txt) = extract_user_text_from_message_obj(obj, false) {
                if harness == HarnessId::OpenCode
                    && !root_has_opencode_sid
                    && !observe_opencode_session_obj(obj, &mut opencode_embedded_session)
                {
                    any_untagged_user_msg = true;
                }
                utterances.push(txt);
            }
        }
    }
    if any_untagged_user_msg
        && let OpenCodeEmbeddedSession::Valid {
            ref mut all_user_utterances_tagged,
            ..
        } = opencode_embedded_session
    {
        *all_user_utterances_tagged = false;
    }
    Ok(ExtractedTranscriptTurn {
        utterances,
        next_watermark: consumed as u64,
        oversized_lines_skipped: 0,
        opencode_embedded_session,
    })
}

/// Read and extract strictly human-`User` utterances from a verified [`VerifiedTranscriptHandle`]
/// starting at `saved_watermark` (byte offset for `.jsonl`, message index for rewritten `.json`).
///
/// For `.jsonl` transcripts, streams line-by-line via `cortex_core::stream_jsonl_lines_bounded`
/// with O(1) memory, skipping lines `> 256 KiB` cleanly and stopping on the exact line boundary
/// when `MAX_UTTERANCES_PER_SYNC` (`128`) is reached so turns `129+` are never dropped.
pub fn read_and_extract_verified_transcript_turn(
    handle: &mut VerifiedTranscriptHandle,
    saved_watermark: u64,
    workspace_root: Option<&Path>,
) -> Result<ExtractedTranscriptTurn, String> {
    let ws_variants = workspace_root.map(workspace_path_variants).unwrap_or_default();
    match handle.format {
        TranscriptFormat::Jsonl => {
            let mut utterances = Vec::new();
            let mut saw_any_non_empty_line = false;
            let mut saw_opencode_ws_meta = false;
            let mut opencode_embedded_session = OpenCodeEmbeddedSession::Absent;
            let mut any_untagged_opencode_user_line = false;
            let mut bola_error: Option<String> = None;

            let stream_out = cortex_core::stream_jsonl_lines_bounded(
                &mut handle.file,
                saved_watermark,
                cortex_core::MAX_JSONL_SCAN_BYTES_PER_CALL,
                cortex_core::MAX_JSONL_LINE_PARSE_BYTES,
                |line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        return Ok(cortex_core::JsonlLineAction::Continue);
                    }
                    saw_any_non_empty_line = true;
                    let line_res: Result<Vec<String>, String> = match handle.harness {
                        HarnessId::Antigravity => Ok(extract_transcript_utterances(trimmed)),
                        HarnessId::Claude => extract_claude_jsonl_utterances(trimmed, &ws_variants),
                        HarnessId::Pi => extract_pi_jsonl_utterances(trimmed, &ws_variants),
                        HarnessId::Cursor | HarnessId::GeminiLegacy => {
                            extract_generic_jsonl_utterances(trimmed, handle.harness, &ws_variants)
                        }
                        HarnessId::OpenCode => {
                            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
                                match check_embedded_workspace_field(
                                    &obj,
                                    &["directory", "worktree", "cwd", "projectRoot"],
                                    &ws_variants,
                                ) {
                                    Ok(matched) => {
                                        saw_opencode_ws_meta |= matched;
                                        let line_tagged = observe_opencode_session_obj(
                                            &obj,
                                            &mut opencode_embedded_session,
                                        );
                                        let maybe_txt =
                                            extract_user_text_from_message_obj(&obj, false);
                                        if maybe_txt.is_some() && !line_tagged {
                                            any_untagged_opencode_user_line = true;
                                        }
                                        Ok(maybe_txt.into_iter().collect())
                                    }
                                    Err(e) => Err(e),
                                }
                            } else {
                                Ok(Vec::new())
                            }
                        }
                    };
                    match line_res {
                        Ok(mut line_utts) => {
                            utterances.append(&mut line_utts);
                            if utterances.len() >= MAX_UTTERANCES_PER_SYNC {
                                utterances.truncate(MAX_UTTERANCES_PER_SYNC);
                                return Ok(cortex_core::JsonlLineAction::StopAfterLine);
                            }
                            Ok(cortex_core::JsonlLineAction::Continue)
                        }
                        Err(e) => {
                            bola_error = Some(e);
                            Ok(cortex_core::JsonlLineAction::StopAfterLine)
                        }
                    }
                },
            )
            .map_err(|e| format!("bounded JSONL transcript read failed: {e}"))?;

            if let Some(err) = bola_error {
                return Err(err);
            }
            if handle.harness == HarnessId::OpenCode
                && saw_any_non_empty_line
                && !saw_opencode_ws_meta
            {
                return Err(
                    "PermissionDenied: OpenCode JSONL transcript missing directory/worktree workspace metadata (BOLA)"
                        .to_string(),
                );
            }
            if any_untagged_opencode_user_line
                && let OpenCodeEmbeddedSession::Valid {
                    ref mut all_user_utterances_tagged,
                    ..
                } = opencode_embedded_session
            {
                *all_user_utterances_tagged = false;
            }
            Ok(ExtractedTranscriptTurn {
                utterances,
                next_watermark: stream_out.next_watermark,
                oversized_lines_skipped: stream_out.oversized_lines_skipped,
                opencode_embedded_session,
            })
        }
        TranscriptFormat::Json => read_and_extract_rewritten_json(
            &mut handle.file,
            saved_watermark,
            handle.harness,
            &ws_variants,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::transcript_sync::{
        open_verified_harness_transcript, verified_origin_for_harness,
    };
    use cortex_core::IngestOrigin;

    #[test]
    fn opencode_embedded_session_id_handles_conflicts_untagged_lines_aliases_and_case_folding() {
        let root = std::env::temp_dir().join(format!(
            "cx_tparsers_oc_sid_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let ws_canon = std::fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();

        // 1. OpenCode JSONL under `storage/message/<ses_id>/**` with conflicting embedded
        // `sessionID`s MUST fail closed to `InvalidOrConflict` -> `IngestOrigin::CliText`.
        let msg_conflict =
            home.join(".local/share/opencode/storage/message/ses_1/msg_conflict.jsonl");
        std::fs::create_dir_all(msg_conflict.parent().unwrap()).unwrap();
        std::fs::write(
            &msg_conflict,
            format!(
                "{{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_1\",\"role\":\"user\",\"content\":\"Turn 1.\"}}\n\
                 {{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_2\",\"role\":\"user\",\"content\":\"Turn 2.\"}}\n"
            ),
        )
        .unwrap();
        let mut h = open_verified_harness_transcript(
            HarnessId::OpenCode,
            &msg_conflict,
            &home,
            Some(&ws),
            "c",
        )
        .unwrap();
        let t = read_and_extract_verified_transcript_turn(&mut h, 0, Some(&ws)).unwrap();
        assert_eq!(
            t.opencode_embedded_session,
            OpenCodeEmbeddedSession::InvalidOrConflict
        );
        assert_eq!(
            verified_origin_for_harness(
                HarnessId::OpenCode,
                &h.canonical_home,
                &h.canonical_path,
                &t.opencode_embedded_session,
            ),
            IngestOrigin::CliText
        );

        // 2. OpenCode JSONL under `storage/part/**` where an assistant line carries `sessionID`
        // but a user utterance line omits it MUST fail closed to `CliText` (no session inheritance).
        let part_untagged = home.join(".local/share/opencode/storage/part/msg_1/prt_untagged.jsonl");
        std::fs::create_dir_all(part_untagged.parent().unwrap()).unwrap();
        std::fs::write(
            &part_untagged,
            format!(
                "{{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_A\",\"role\":\"assistant\",\"content\":\"Hi.\"}}\n\
                 {{\"directory\":\"{ws_str}\",\"role\":\"user\",\"content\":\"Always sign commits.\"}}\n"
            ),
        )
        .unwrap();
        let mut h2 = open_verified_harness_transcript(
            HarnessId::OpenCode,
            &part_untagged,
            &home,
            Some(&ws),
            "c",
        )
        .unwrap();
        let t2 = read_and_extract_verified_transcript_turn(&mut h2, 0, Some(&ws)).unwrap();
        assert_eq!(
            t2.opencode_embedded_session,
            OpenCodeEmbeddedSession::Valid {
                session_id: "ses_A".to_string(),
                all_user_utterances_tagged: false,
            }
        );
        assert_eq!(
            verified_origin_for_harness(
                HarnessId::OpenCode,
                &h2.canonical_home,
                &h2.canonical_path,
                &t2.opencode_embedded_session,
            ),
            IngestOrigin::CliText
        );

        // 3. OpenCode JSONL NFC/case-variant `sessionID` on macOS/Windows remains Valid (no false conflict).
        let part_nfc = home.join(".local/share/opencode/storage/part/msg_2/prt_nfc.jsonl");
        std::fs::create_dir_all(part_nfc.parent().unwrap()).unwrap();
        std::fs::write(
            &part_nfc,
            format!(
                "{{\"directory\":\"{ws_str}\",\"sessionID\":\"Ses_Caf\u{00E9}\",\"role\":\"user\",\"content\":\"Turn 1.\"}}\n\
                 {{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_cafe\u{0301}\",\"role\":\"user\",\"content\":\"Turn 2.\"}}\n"
            ),
        )
        .unwrap();
        let mut h3 = open_verified_harness_transcript(
            HarnessId::OpenCode,
            &part_nfc,
            &home,
            Some(&ws),
            "c",
        )
        .unwrap();
        let t3 = read_and_extract_verified_transcript_turn(&mut h3, 0, Some(&ws)).unwrap();
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            assert!(matches!(
                t3.opencode_embedded_session,
                OpenCodeEmbeddedSession::Valid {
                    all_user_utterances_tagged: true,
                    ..
                }
            ));
            assert!(matches!(
                verified_origin_for_harness(
                    HarnessId::OpenCode,
                    &h3.canonical_home,
                    &h3.canonical_path,
                    &t3.opencode_embedded_session,
                ),
                IngestOrigin::VerifiedTranscript { .. }
            ));
        }

        // 4. OpenCode JSON intra-object alias conflict (`sessionID` vs `session_id`) and
        // `messages[]` cross-message conflict BOTH fail closed to `InvalidOrConflict`.
        let alias_conflict = home.join(".local/share/opencode/storage/session/ses_1.json");
        std::fs::create_dir_all(alias_conflict.parent().unwrap()).unwrap();
        std::fs::write(
            &alias_conflict,
            format!(
                "{{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_1\",\"session_id\":\"ses_2\",\"messages\":[{{\"role\":\"user\",\"content\":\"Rule.\"}}]}}"
            ),
        )
        .unwrap();
        let mut h4 = open_verified_harness_transcript(
            HarnessId::OpenCode,
            &alias_conflict,
            &home,
            Some(&ws),
            "c",
        )
        .unwrap();
        let t4 = read_and_extract_verified_transcript_turn(&mut h4, 0, Some(&ws)).unwrap();
        assert_eq!(
            t4.opencode_embedded_session,
            OpenCodeEmbeddedSession::InvalidOrConflict
        );
        assert_eq!(
            verified_origin_for_harness(
                HarnessId::OpenCode,
                &h4.canonical_home,
                &h4.canonical_path,
                &t4.opencode_embedded_session,
            ),
            IngestOrigin::CliText
        );

        let msgs_conflict = home.join(".local/share/opencode/storage/session/ses_3.json");
        std::fs::write(
            &msgs_conflict,
            format!(
                "{{\"directory\":\"{ws_str}\",\"messages\":[{{\"sessionID\":\"ses_3\",\"role\":\"user\",\"content\":\"A.\"}},{{\"sessionID\":\"ses_4\",\"role\":\"user\",\"content\":\"B.\"}}]}}"
            ),
        )
        .unwrap();
        let mut h5 = open_verified_harness_transcript(
            HarnessId::OpenCode,
            &msgs_conflict,
            &home,
            Some(&ws),
            "c",
        )
        .unwrap();
        let t5 = read_and_extract_verified_transcript_turn(&mut h5, 0, Some(&ws)).unwrap();
        assert_eq!(
            t5.opencode_embedded_session,
            OpenCodeEmbeddedSession::InvalidOrConflict
        );
        assert_eq!(
            verified_origin_for_harness(
                HarnessId::OpenCode,
                &h5.canonical_home,
                &h5.canonical_path,
                &t5.opencode_embedded_session,
            ),
            IngestOrigin::CliText
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
