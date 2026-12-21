//! Hook stdin payload extraction helpers (session IDs, compaction epochs, active paths, queries).

#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::Path;

fn extract_raw_hook_session_id(payload: &Value) -> Option<&str> {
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
            .filter(|s| !s.trim().is_empty())
    })
}

pub fn extract_hook_session_id(payload: &Value) -> Option<String> {
    extract_raw_hook_session_id(payload).map(|s| s.trim().to_string())
}

pub(crate) fn is_verified_session_id(s: &str) -> bool {
    cortex_core::grants::is_valid_harness_session_id(s)
}

/// Extract a verified top-level harness `session_id` / `conversation_id`,
/// rejecting empty strings, control/wildcard characters (including leading/trailing control
/// characters prior to trimming), and sentinel defaults (`TM-21`).
pub fn extract_verified_hook_session_id(payload: &Value) -> Option<String> {
    extract_raw_hook_session_id(payload)
        .filter(|raw| is_verified_session_id(raw))
        .map(|raw| raw.trim().to_string())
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
            if t.is_empty()
                || t == "0"
                || t.len() > 128
                || t.chars().any(char::is_control)
            {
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

fn collect_payload_scopes<'a>(payload: &'a Value, containers: &[&str]) -> Vec<&'a Value> {
    let mut scopes = Vec::with_capacity(1 + containers.len());
    scopes.push(payload);
    for key in containers {
        if let Some(obj) = payload.get(*key).filter(|v| v.is_object()) {
            scopes.push(obj);
        }
    }
    scopes
}

fn find_epoch_in_scopes(
    scopes: &[&Value],
    direct_keys: &[&str],
    nested_compaction_keys: &[&str],
) -> Option<String> {
    for scope in scopes {
        if let Some(val) = direct_keys
            .iter()
            .find_map(|k| scope.get(*k).and_then(parse_nonzero_epoch_value))
        {
            return Some(val);
        }
        if let Some(comp) = scope.get("compaction").filter(|v| v.is_object())
            && let Some(val) = nested_compaction_keys
                .iter()
                .find_map(|k| comp.get(*k).and_then(parse_nonzero_epoch_value))
        {
            return Some(val);
        }
    }
    None
}

/// Extract compaction / context-reset epoch metadata from a `PreInvocation` hook payload
/// across top-level keys and 1-level nested `metadata` / `context` / `session` / `workspace`
/// containers. Baseline turns (`0`, `false`, or absent) return `None` so omitting vs zeroing
/// fields never creates spurious re-injections.
pub fn extract_hook_compaction_epoch(payload: &Value) -> Option<String> {
    let scopes = collect_payload_scopes(payload, &["metadata", "context", "session", "workspace"]);
    let mut parts = Vec::new();
    if let Some(ep) = find_epoch_in_scopes(
        &scopes,
        &[
            "compaction_epoch",
            "compactionEpoch",
            "compaction_version",
            "compactionVersion",
        ],
        &["epoch", "version"],
    ) {
        parts.push(format!("epoch={ep}"));
    }
    if let Some(cnt) =
        find_epoch_in_scopes(&scopes, &["compaction_count", "compactionCount"], &["count"])
    {
        parts.push(format!("count={cnt}"));
    }
    if let Some(id) = find_epoch_in_scopes(&scopes, &["compaction_id", "compactionId"], &["id"]) {
        parts.push(format!("id={id}"));
    }
    if !parts.is_empty() {
        return Some(parts.join(";"));
    }
    let reset = scopes.iter().any(|scope| {
        [
            "context_reset",
            "contextReset",
            "post_compaction",
            "postCompaction",
            "compacted",
            "context_compacted",
            "contextCompacted",
            "was_compacted",
            "wasCompacted",
        ]
        .into_iter()
        .any(|k| scope.get(k).is_some_and(is_truthy_compaction_flag))
            || scope.get("compaction").is_some_and(|c| {
                is_truthy_compaction_flag(c)
                    || c.is_object()
                        && ["compacted", "reset", "active"]
                            .into_iter()
                            .any(|k| c.get(k).is_some_and(is_truthy_compaction_flag))
            })
    });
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
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let is_file_uri = trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"));
    let stripped = if is_file_uri {
        let s = cortex_core::util::strip_file_uri_prefix(trimmed);
        s.split(['?', '#']).next().unwrap_or(s)
    } else {
        trimmed
    };
    if stripped.is_empty() || stripped.contains("://") {
        return None;
    }
    let low = stripped.to_ascii_lowercase();
    if low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00") {
        return None;
    }
    let normalized = stripped.replace('\\', "/");
    let rel_str = if Path::new(&normalized).is_absolute() {
        let p = Path::new(&normalized);
        let stripped_rel = p.strip_prefix(effective_ws).ok().or_else(|| {
            let canon_ws = fs::canonicalize(effective_ws).ok()?;
            p.strip_prefix(&canon_ws).ok()
        })?;
        stripped_rel.to_string_lossy().replace('\\', "/")
    } else {
        normalized.trim_start_matches("./").to_string()
    };
    let clean = rel_str.trim_matches('/');
    if clean.is_empty() || clean.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(clean.to_string())
}

const HOOK_ACTIVE_PATH_ARRAY_KEYS: &[&str] = &[
    "active_paths",
    "activePaths",
    "open_files",
    "openFiles",
    "edited_files",
    "editedFiles",
    "changed_files",
    "changedFiles",
    "files",
    "active_files",
    "activeFiles",
    "open_documents",
    "openDocuments",
    "active_documents",
    "activeDocuments",
    "mentioned_files",
    "mentionedFiles",
    "attached_files",
    "attachedFiles",
    "context_files",
    "contextFiles",
    "recent_files",
    "recentFiles",
    "modified_files",
    "modifiedFiles",
];

const HOOK_ACTIVE_PATH_ITEM_KEYS: &[&str] = &[
    "path",
    "filePath",
    "file_path",
    "absolutePath",
    "AbsolutePath",
    "targetFile",
    "target_file",
    "filename",
    "fileName",
    "uri",
    "fileUri",
    "file_uri",
];

const HOOK_ACTIVE_PATH_SINGLE_KEYS: &[&str] = &[
    "active_file",
    "activeFile",
    "current_file",
    "currentFile",
    "active_document",
    "activeDocument",
    "active_editor",
    "activeEditor",
    "focused_file",
    "focusedFile",
    "file_path",
    "filePath",
    "target_file",
    "targetFile",
    "path",
    "uri",
    "fileUri",
    "file_uri",
    "absolutePath",
    "AbsolutePath",
];

fn extract_item_path_str(item: &Value) -> Option<&str> {
    item.as_str().or_else(|| {
        HOOK_ACTIVE_PATH_ITEM_KEYS
            .iter()
            .find_map(|k| item.get(*k).and_then(Value::as_str))
    })
}

fn collect_active_paths_from_scope(scope: &Value, push_raw: &mut impl FnMut(&str)) {
    for arr_key in HOOK_ACTIVE_PATH_ARRAY_KEYS {
        if let Some(arr) = scope.get(*arr_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = extract_item_path_str(item) {
                    push_raw(s);
                }
            }
        }
    }

    for single_key in HOOK_ACTIVE_PATH_SINGLE_KEYS {
        if let Some(val) = scope.get(*single_key)
            && let Some(s) = extract_item_path_str(val)
        {
            push_raw(s);
        }
    }
}

/// Extract bounded workspace-relative active/open/edited file paths from harness `PreInvocation`
/// payloads (top-level keys, `tool_input`/`toolCall` args, and 1-level nested
/// `metadata`/`context`/`workspace`/`editor`/`ide` containers) for `path_globs` scoping and
/// `1.25x` RRF boosting (`ADR-0003`).
///
/// Prose-mentioned paths are intentionally NOT probed on the client side; when structured keys
/// yield zero paths, the daemon authoritatively extracts verified repo-root prose paths under
/// non-destructive `BoostOnly` mode.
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

    collect_active_paths_from_scope(payload, &mut push_raw);

    let tool_input = payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"))
        .or_else(|| {
            payload
                .get("toolCall")
                .and_then(|tc| tc.get("args").or_else(|| tc.get("arguments")))
        });
    if let Some(ti) = tool_input {
        for key in [
            "path",
            "Path",
            "file_path",
            "filePath",
            "TargetFile",
            "AbsolutePath",
            "uri",
            "fileUri",
        ] {
            if let Some(s) = ti.get(key).and_then(Value::as_str) {
                push_raw(s);
            }
        }
    }

    for container in ["metadata", "context", "workspace", "editor", "ide"] {
        if let Some(nested) = payload.get(container).filter(|v| v.is_object()) {
            collect_active_paths_from_scope(nested, &mut push_raw);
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
    for scope in collect_payload_scopes(payload, &["metadata", "context"]) {
        if let Some(n) = scope
            .get("invocationNum")
            .or_else(|| scope.get("invocation_num"))
            .and_then(Value::as_u64)
        {
            return Some(n);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_payload_ws(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-hooks-payload-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("crates/cortex-cli/src/commands")).unwrap();
        fs::create_dir_all(dir.join("docs/adr")).unwrap();
        dir
    }

    #[test]
    fn df314_44_agy_live_pre_invocation_payload_aliases_and_path_hygiene() {
        let ws = fresh_payload_ws("agy-live");
        let ws_s = ws.to_string_lossy().to_string();
        let file_uri_in_ws = format!("file://{ws_s}/crates/cortex-cli/src/commands/hooks_payload.rs");
        let file_uri_with_query = format!("file://localhost{ws_s}/docs/adr/ADR-0020.md?line=12");

        // Captured-shape live `agy` CLI `PreInvocation` payload with nested `metadata`/`context`/`workspace`.
        let payload = json!({
            "conversationId": "e8c9a8fd-deb1-461f-af41-b7fc0ac33d4c",
            "cwd": ws_s,
            "workspacePaths": [ws_s],
            "artifactDirectoryPath": "/Users/dev/.gemini/antigravity-cli/brain/e8c9a8fd-deb1-461f-af41-b7fc0ac33d4c",
            "lastUserInput": "Audit hooks payload extraction parity",
            "continuationActive": false,
            "metadata": {
                "invocationNum": 2,
                "compactionEpoch": 3,
                "activeFiles": [file_uri_in_ws]
            },
            "context": {
                "openDocuments": [
                    { "uri": file_uri_with_query },
                    { "filePath": "./crates/cortex-cli/src/harnesses/claude.rs" },
                    { "uri": "file:///etc/passwd" },
                    { "uri": format!("file://{ws_s}/%2e%2e/secret.txt") },
                    { "uri": "https://example.com/crates/foo.rs" }
                ],
                "activeEditor": { "path": "crates/cortex-cli/src/harnesses/opencode.rs" }
            },
            "workspace": {
                "modifiedFiles": [
                    "crates/cortex-cli/src/commands/hooks.rs",
                    "../outside/escape.rs",
                    "bad\npath.rs"
                ]
            }
        });

        assert_eq!(
            extract_verified_hook_session_id(&payload).as_deref(),
            Some("e8c9a8fd-deb1-461f-af41-b7fc0ac33d4c")
        );
        assert_eq!(extract_hook_invocation_num(&payload), Some(2));
        assert_eq!(extract_hook_compaction_epoch(&payload).as_deref(), Some("epoch=3"));
        assert_eq!(
            extract_hook_active_paths(&payload, &ws),
            vec![
                "crates/cortex-cli/src/commands/hooks_payload.rs".to_string(),
                "docs/adr/ADR-0020.md".to_string(),
                "crates/cortex-cli/src/harnesses/claude.rs".to_string(),
                "crates/cortex-cli/src/harnesses/opencode.rs".to_string(),
                "crates/cortex-cli/src/commands/hooks.rs".to_string(),
            ]
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn df314_44_nested_compaction_aliases_precedence_and_baseline_hygiene() {
        // Baseline nested zero/false values must return `None` (no spurious re-injections).
        assert_eq!(
            extract_hook_compaction_epoch(&json!({
                "metadata": { "compactionEpoch": 0, "compacted": false },
                "context": { "compaction": { "count": 0, "id": "", "active": false } },
                "workspace": { "contextCompacted": false }
            })),
            None
        );

        // Nested compaction object with count + id.
        assert_eq!(
            extract_hook_compaction_epoch(&json!({
                "context": { "compaction": { "count": 2, "id": "cmp-agy-7" } }
            }))
            .as_deref(),
            Some("count=2;id=cmp-agy-7")
        );

        // Nested boolean compaction flags.
        for payload in [
            json!({ "metadata": { "contextCompacted": true } }),
            json!({ "context": { "wasCompacted": true } }),
            json!({ "session": { "compaction": true } }),
            json!({ "context": { "compaction": { "reset": true } } }),
        ] {
            assert_eq!(
                extract_hook_compaction_epoch(&payload).as_deref(),
                Some("reset=1"),
                "expected reset=1 for {payload}"
            );
        }

        // Top-level takes precedence over nested metadata.
        assert_eq!(
            extract_hook_compaction_epoch(&json!({
                "compactionEpoch": 5,
                "metadata": { "compactionEpoch": 2 }
            }))
            .as_deref(),
            Some("epoch=5")
        );

        // Oversized or control-char compaction IDs are rejected cleanly.
        assert_eq!(
            extract_hook_compaction_epoch(&json!({
                "compactionId": "a".repeat(200),
                "metadata": { "compaction_id": "bad\nid" }
            })),
            None
        );
    }

    #[test]
    fn hook_active_paths_remain_structured_only_so_daemon_owns_prose_fallback() {
        let ws = std::env::temp_dir().join(format!("cortex-hook-structured-only-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(ws.join("crates/cortex-cli/src")).expect("mkdir src");
        fs::write(ws.join("_genesis/constitution.yaml"), "version: 1\n").expect("write const");
        fs::write(ws.join("crates/cortex-cli/src/serve.rs"), "fn main() {}\n").expect("write rs");

        let structured = extract_hook_active_paths(
            &json!({
                "activeFile": "crates/cortex-cli/src/serve.rs",
                "prompt": "Also check _genesis/constitution.yaml"
            }),
            &ws,
        );
        assert_eq!(structured, vec!["crates/cortex-cli/src/serve.rs"]);

        let prose_only = extract_hook_active_paths(
            &json!({ "prompt": "Check _genesis/constitution.yaml and crates/cortex-cli/src/serve.rs" }),
            &ws,
        );
        assert!(
            prose_only.is_empty(),
            "hook payload extractor must not probe filesystem for prose paths: {prose_only:?}"
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn extract_verified_hook_session_id_rejects_leading_and_trailing_control_chars() {
        assert_eq!(
            extract_verified_hook_session_id(&json!({ "conversationId": "conv-1\n" })),
            None
        );
        assert_eq!(
            extract_verified_hook_session_id(&json!({ "session_id": "\tconv-1\u{0085}" })),
            None
        );
        assert_eq!(
            extract_verified_hook_session_id(&json!({ "conversationId": "  conv-ok-1  " }))
                .as_deref(),
            Some("conv-ok-1")
        );
    }
}
