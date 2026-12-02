//! Human-`User`-only JSONL & rewritten-JSON transcript parsers and bounded delta readers
//! split from `transcript_sync.rs` (`ADR-0016` §3).

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::agy_transcript::{MAX_STOP_SYNC_BYTES, extract_transcript_utterances};
use crate::harnesses::transcript_sync::{
    ExtractedTranscriptTurn, MAX_JSON_TRANSCRIPT_BYTES, MAX_UTTERANCES_PER_SYNC, TranscriptFormat,
    VerifiedTranscriptHandle, path_matches_workspace_variants, workspace_path_variants,
};
use serde_json::Value;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Read at most `MAX_STOP_SYNC_BYTES` (`64 KiB`) from an append-only `.jsonl` transcript,
/// resetting cleanly on truncation (`saved_offset > file_len`) and NEVER advancing past a partial
/// trailing EOF line without `\n` (`ADR-0016` §3).
pub fn read_bounded_jsonl_delta_strict(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(String, u64)> {
    let file_len = file.metadata()?.len();
    let start = if saved_offset > file_len {
        0
    } else {
        saved_offset
    };
    if start == file_len {
        return Ok((String::new(), start));
    }
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity(MAX_STOP_SYNC_BYTES.min((file_len - start) as usize));
    file.take(MAX_STOP_SYNC_BYTES as u64)
        .read_to_end(&mut buf)?;
    if buf.is_empty() {
        return Ok((String::new(), start));
    }
    let reached_eof = start + (buf.len() as u64) >= file_len;
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
        if !reached_eof {
            return Ok((String::new(), start + (buf.len() as u64)));
        }
        return Ok((String::new(), start));
    };
    let slice = &buf[..=last_nl];
    Ok((
        String::from_utf8_lossy(slice).into_owned(),
        start + (slice.len() as u64),
    ))
}

fn is_injected_command_wrapper(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || trimmed.starts_with("<command-message>")
        || trimmed.starts_with("<command-name>")
        || trimmed.starts_with("<local-command-stdout>")
        || trimmed.starts_with("<local-command-caveat>")
        || trimmed.starts_with("<system-reminder>")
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
        if obj.get("isMeta") == Some(&Value::Bool(true))
            || obj.get("isSidechain") == Some(&Value::Bool(true))
        {
            continue;
        }
        if let Some(t) = obj.get("type").and_then(Value::as_str)
            && !t.eq_ignore_ascii_case("user")
        {
            continue;
        }
        let content_val = if let Some(msg) = obj.get("message").and_then(Value::as_object) {
            if msg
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
                if !is_injected_command_wrapper(s) {
                    out.push(s.trim().to_string());
                }
            }
            Some(Value::Array(blocks)) => {
                let has_tool_result = blocks.iter().any(|b| {
                    b.as_object().is_some_and(|bm| {
                        bm.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.eq_ignore_ascii_case("tool_result"))
                            || bm.contains_key("tool_use_id")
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
                        && !is_injected_command_wrapper(txt)
                    {
                        joined.push(txt.trim().to_string());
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
        let Some(msg) = obj.get("message").and_then(Value::as_object) else {
            continue;
        };
        if msg
            .get("role")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
            != Some("user")
            || msg.contains_key("toolResult")
            || msg.contains_key("tool_result")
            || msg.contains_key("toolCall")
        {
            continue;
        }
        match msg.get("content") {
            Some(Value::String(s)) => {
                if !is_injected_command_wrapper(s) {
                    out.push(s.trim().to_string());
                }
            }
            Some(Value::Array(blocks)) => {
                let has_tool = blocks.iter().any(|b| {
                    b.as_object().is_some_and(|bm| {
                        bm.get("type").and_then(Value::as_str).is_some_and(|t| {
                            matches!(
                                t.to_ascii_lowercase().as_str(),
                                "toolresult" | "tool_result" | "toolcall" | "tool_call"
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
                        && !is_injected_command_wrapper(txt)
                    {
                        joined.push(txt.trim().to_string());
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

fn extract_user_text_from_message_obj(
    obj: &serde_json::Map<String, Value>,
    accept_type_as_role: bool,
) -> Option<String> {
    if obj.get("thought") == Some(&Value::Bool(true))
        || obj.get("isMeta") == Some(&Value::Bool(true))
        || obj.contains_key("toolCall")
        || obj.contains_key("toolResult")
        || obj.contains_key("tool_call")
        || obj.contains_key("tool_result")
        || obj.contains_key("functionCall")
        || obj.contains_key("functionResponse")
    {
        return None;
    }
    let role_opt = obj
        .get("role")
        .or_else(|| obj.get("author"))
        .or_else(|| obj.get("sender"))
        .or_else(|| obj.get("message").and_then(|m| m.get("role")))
        .or_else(|| if accept_type_as_role { obj.get("type") } else { None })
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    if !matches!(role_opt.as_deref(), Some("user" | "human")) {
        return None;
    }
    let container = obj.get("message").and_then(Value::as_object).unwrap_or(obj);
    let body_val = container
        .get("content")
        .or_else(|| container.get("parts"))
        .or_else(|| container.get("text"));
    match body_val {
        Some(Value::String(s)) => {
            let t = s.trim();
            (!is_injected_command_wrapper(t)).then(|| t.to_string())
        }
        Some(Value::Array(parts)) => {
            let mut joined = Vec::new();
            for p in parts {
                let Some(pm) = p.as_object() else {
                    continue;
                };
                if let Some(pt) = pm.get("type").and_then(Value::as_str)
                    && !pt.eq_ignore_ascii_case("text")
                {
                    continue;
                }
                if pm.contains_key("tool_result")
                    || pm.contains_key("toolResult")
                    || pm.contains_key("tool_call")
                    || pm.contains_key("toolCall")
                    || pm.contains_key("diff")
                {
                    continue;
                }
                if let Some(txt) = pm
                    .get("text")
                    .or_else(|| pm.get("content"))
                    .and_then(Value::as_str)
                    && !is_injected_command_wrapper(txt)
                {
                    joined.push(txt.trim().to_string());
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
                && !is_injected_command_wrapper(&turn.content)
            {
                utterances.push(turn.content.trim().to_string());
            }
        }
        return Ok(ExtractedTranscriptTurn {
            utterances,
            next_watermark: consumed as u64,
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
    })
}

/// Read and extract strictly human-`User` utterances from a verified [`VerifiedTranscriptHandle`]
/// starting at `saved_watermark` (byte offset for `.jsonl`, message index for rewritten `.json`).
pub fn read_and_extract_verified_transcript_turn(
    handle: &mut VerifiedTranscriptHandle,
    saved_watermark: u64,
    workspace_root: Option<&Path>,
) -> Result<ExtractedTranscriptTurn, String> {
    let ws_variants = workspace_root.map(workspace_path_variants).unwrap_or_default();
    match handle.format {
        TranscriptFormat::Jsonl => {
            let (delta, next_offset) =
                read_bounded_jsonl_delta_strict(&mut handle.file, saved_watermark)
                    .map_err(|e| format!("bounded JSONL transcript read failed: {e}"))?;
            let utterances = match handle.harness {
                HarnessId::Antigravity => extract_transcript_utterances(&delta)
                    .into_iter()
                    .take(MAX_UTTERANCES_PER_SYNC)
                    .collect(),
                HarnessId::Claude => extract_claude_jsonl_utterances(&delta, &ws_variants)?,
                HarnessId::Pi => extract_pi_jsonl_utterances(&delta, &ws_variants)?,
                HarnessId::Cursor | HarnessId::OpenCode | HarnessId::GeminiLegacy => {
                    extract_generic_jsonl_utterances(&delta, handle.harness, &ws_variants)?
                }
            };
            Ok(ExtractedTranscriptTurn {
                utterances,
                next_watermark: next_offset,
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
