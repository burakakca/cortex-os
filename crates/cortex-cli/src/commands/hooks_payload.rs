//! Hook stdin payload extraction helpers (session IDs, compaction epochs, active paths, queries).

#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::Path;

pub fn extract_hook_session_id(payload: &Value) -> Option<String> {
    [
        "conversationId",
        "conversation_id",
        "session_id",
        "sessionId",
        "sessionID",
        "thread_id",
        "chat_id",
        "chatId",
        "run_id",
        "runId",
        "agent_session_id",
        "agentSessionId",
    ]
    .into_iter()
    .find_map(|k| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
    .map(ToOwned::to_owned)
}

fn is_verified_session_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    if s.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '/' | '\\')) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "agy-default-session"
            | "gemini-default-session"
            | "default-session"
            | "default"
            | "null"
            | "undefined"
            | "none"
    ) && !low.ends_with("-default-session")
}

/// Extract a verified top-level harness `session_id` / `conversation_id`,
/// rejecting empty strings, control/wildcard characters, and sentinel defaults (`TM-21`).
pub fn extract_verified_hook_session_id(payload: &Value) -> Option<String> {
    extract_hook_session_id(payload).filter(|s| is_verified_session_id(s))
}

fn parse_nonzero_epoch_value(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .filter(|&x| x > 0)
            .map(|x| x.to_string())
            .or_else(|| n.as_i64().filter(|&x| x > 0).map(|x| x.to_string())),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t == "0" {
                None
            } else {
                Some(t.to_string())
            }
        }
        _ => None,
    }
}

fn is_truthy_compaction_flag(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64().is_some_and(|x| x > 0),
        Value::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        }
        _ => false,
    }
}

/// Extract compaction / context-reset epoch metadata from a `PreInvocation` hook payload.
/// Baseline turns (`0`, `false`, or absent) return `None` so omitting vs zeroing fields never
/// creates spurious re-injections.
pub fn extract_hook_compaction_epoch(payload: &Value) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ep) = ["compaction_epoch", "compactionEpoch"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("epoch={ep}"));
    }
    if let Some(cnt) = ["compaction_count", "compactionCount"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("count={cnt}"));
    }
    if let Some(id) = ["compaction_id", "compactionId"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("id={id}"));
    }
    if !parts.is_empty() {
        return Some(parts.join(";"));
    }
    let reset = [
        "context_reset",
        "contextReset",
        "post_compaction",
        "postCompaction",
        "compacted",
    ]
    .into_iter()
    .any(|k| payload.get(k).is_some_and(is_truthy_compaction_flag));
    reset.then(|| "reset=1".to_string())
}

pub(super) fn extract_hook_query(payload: &Value) -> &str {
    payload
        .get("lastUserInput")
        .or_else(|| payload.get("prompt"))
        .or_else(|| payload.get("userInput"))
        .and_then(Value::as_str)
        .map_or("", str::trim)
}

fn normalize_hook_active_path(raw: &str, effective_ws: &Path) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains('\0') {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let rel_str = if Path::new(&normalized).is_absolute() {
        let p = Path::new(&normalized);
        let stripped = p.strip_prefix(effective_ws).ok().or_else(|| {
            let canon_ws = fs::canonicalize(effective_ws).ok()?;
            p.strip_prefix(&canon_ws).ok()
        })?;
        stripped.to_string_lossy().replace('\\', "/")
    } else {
        normalized.trim_start_matches("./").to_string()
    };
    let clean = rel_str.trim_matches('/');
    if clean.is_empty() || clean.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(clean.to_string())
}

/// Extract bounded workspace-relative active/open/edited file paths from harness `PreInvocation`
/// payloads for `path_globs` scoping and `1.25x` RRF boosting (`ADR-0003`).
pub fn extract_hook_active_paths(payload: &Value, effective_ws: &Path) -> Vec<String> {
    const MAX_HOOK_ACTIVE_PATHS: usize = 16;
    let mut out: Vec<String> = Vec::new();
    let mut push_raw = |raw: &str| {
        if out.len() >= MAX_HOOK_ACTIVE_PATHS {
            return;
        }
        if let Some(norm) = normalize_hook_active_path(raw, effective_ws)
            && !out.iter().any(|existing| existing == &norm)
        {
            out.push(norm);
        }
    };

    for arr_key in [
        "active_paths",
        "activePaths",
        "open_files",
        "openFiles",
        "edited_files",
        "editedFiles",
        "changed_files",
        "changedFiles",
        "files",
    ] {
        if let Some(arr) = payload.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_raw(s);
                } else if let Some(s) = item
                    .get("path")
                    .or_else(|| item.get("filePath"))
                    .or_else(|| item.get("file_path"))
                    .and_then(Value::as_str)
                {
                    push_raw(s);
                }
            }
        }
    }

    for str_key in [
        "active_file",
        "activeFile",
        "current_file",
        "currentFile",
        "file_path",
        "filePath",
        "target_file",
        "targetFile",
        "path",
    ] {
        if let Some(s) = payload.get(str_key).and_then(Value::as_str) {
            push_raw(s);
        }
    }

    if let Some(ti) = payload.get("tool_input").or_else(|| payload.get("toolInput")) {
        for key in [
            "path",
            "Path",
            "file_path",
            "filePath",
            "TargetFile",
            "AbsolutePath",
        ] {
            if let Some(s) = ti.get(key).and_then(Value::as_str) {
                push_raw(s);
            }
        }
    }

    out
}

pub(super) fn is_continuation_active(payload: &Value) -> bool {
    payload
        .get("continuationActive")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || payload
            .get("executionNum")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0)
}

pub(super) fn extract_hook_invocation_num(payload: &Value) -> Option<u64> {
    payload
        .get("invocationNum")
        .or_else(|| payload.get("invocation_num"))
        .and_then(Value::as_u64)
}
