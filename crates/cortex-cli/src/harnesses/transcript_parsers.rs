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
    ExtractedTranscriptTurn, MAX_JSON_TRANSCRIPT_BYTES, MAX_UTTERANCES_PER_SYNC, TranscriptFormat,
    VerifiedTranscriptHandle, path_matches_workspace_variants, workspace_path_variants,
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
                let mut joined = Vec::new();
                for block in blocks {
                    let Some(bm) = block.as_object() else {
                        continue;
                    };
                    if bm
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("text"))
                        && let Some(txt) = bm.get("text").and_then(Value::as_str)
                        && let Some(clean) = sanitize_user_text(txt)
                    {
                        joined.push(clean);
                    }
                }
                if !joined.is_empty() {
                    out.push(joined.join("\n"));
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
                let mut joined = Vec::new();
                for block in blocks {
                    let Some(bm) = block.as_object() else {
                        continue;
                    };
                    if bm
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("text"))
                        && let Some(txt) = bm.get("text").and_then(Value::as_str)
                        && let Some(clean) = sanitize_user_text(txt)
                    {
                        joined.push(clean);
                    }
                }
                if !joined.is_empty() {
                    out.push(joined.join("\n"));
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
                    && let Some(clean) = sanitize_user_text(txt)
                {
                    joined.push(clean);
                }
            }
            (!joined.is_empty()).then(|| joined.join("\n"))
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
    let mut saw_ws_meta = false;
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
        saw_ws_meta |= check_embedded_workspace_field(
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
    if harness == HarnessId::OpenCode && !delta.trim().is_empty() && !saw_ws_meta {
        return Err(
            "PermissionDenied: OpenCode JSONL transcript missing directory/worktree workspace metadata (BOLA)"
                .to_string(),
        );
    }
    Ok(out)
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
    if let Some(root) = val.as_object() {
        saw_ws_meta |= check_embedded_workspace_field(
            root,
            &["directory", "worktree", "cwd", "projectRoot"],
            ws_variants,
        )?;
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

    let total = messages_slice.len() as u64;
    let start = if saved_msg_idx > total { 0 } else { saved_msg_idx as usize };
    let mut utterances = Vec::new();
    let mut consumed = start;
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
                utterances.push(txt);
            }
        }
    }
    Ok(ExtractedTranscriptTurn {
        utterances,
        next_watermark: consumed as u64,
        oversized_lines_skipped: 0,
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
                                        Ok(extract_user_text_from_message_obj(&obj, false)
                                            .into_iter()
                                            .collect())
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
            Ok(ExtractedTranscriptTurn {
                utterances,
                next_watermark: stream_out.next_watermark,
                oversized_lines_skipped: stream_out.oversized_lines_skipped,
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
