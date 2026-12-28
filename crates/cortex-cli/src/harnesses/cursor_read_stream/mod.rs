//! True `O(1)`-memory RFC 8259 streaming stdin extractor and fail-closed evaluator for Cursor's
//! `beforeReadFile` hook (`ADR-20261215-927F01` §2.3).
//!
//! Large legitimate workspace reads (`> 512 KiB`, e.g. `Cargo.lock`) include full file contents in
//! `"content"`. This scanner enforces `MAX_META_STR_BYTES` (`16 KiB`) *during* key and metadata
//! string decoding, skips `"content"` and unknown values byte-by-byte with zero heap allocation
//! under a hard `32 MiB` stream cap, rejects duplicate security-critical keys, and scopes
//! `"type": "rule"` attachment exemptions strictly to verified regular files under
//! `$HOME/.cursor/rules/**` (no symlinks, EUID-owned, canonical containment).

#![forbid(unsafe_code)]

mod json_stream;

use self::json_stream::JsonStream;
use crate::commands::hooks_payload::is_verified_session_id;
use crate::harnesses::HarnessId;
use crate::harnesses::cursor::effective_cursor_workspace;
use crate::harnesses::guard_core::evaluate_pre_tool_use_for_harness;
use crate::harnesses::path_policy::{has_percent_encoded_path_smuggling, is_windows_drive_path};
use crate::ipc::current_euid;
use cortex_core::grants::{
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars, strip_file_uri_prefix,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Hard streaming cap (`32 MiB`) for Cursor `beforeReadFile` stdin payloads.
pub const MAX_BEFORE_READ_FILE_STDIN_BYTES: usize = 32 * 1024 * 1024;
const MAX_META_STR_BYTES: usize = 16 * 1024;
const MAX_EXTRACTED_PATHS: usize = 256;
const MAX_WORKSPACE_ROOTS: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct BeforeReadFileMeta {
    pub workspace_roots: Vec<String>,
    pub cwd: Option<String>,
    pub session_id: Option<String>,
    pub top_level_paths: Vec<String>,
    pub file_attachment_paths: Vec<String>,
    pub rule_attachment_paths: Vec<String>,
}

fn parse_workspace_roots_array<R: Read>(
    s: &mut JsonStream<R>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    s.skip_ws()?;
    if s.peek()? == Some(b'n') {
        return s.expect_literal(b"null");
    }
    s.expect_byte(b'[')?;
    s.skip_ws()?;
    if s.peek()? == Some(b']') {
        s.consume_one();
        return Ok(());
    }
    loop {
        if let Some(item) = s.read_opt_bounded_string(MAX_META_STR_BYTES)? {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                if out.len() >= MAX_WORKSPACE_ROOTS {
                    return Err("too many workspace_roots entries".to_string());
                }
                out.push(trimmed.to_string());
            }
        }
        s.skip_ws()?;
        match s.req_byte()? {
            b',' => continue,
            b']' => return Ok(()),
            _ => return Err("invalid workspace_roots array in beforeReadFile JSON".to_string()),
        }
    }
}

fn parse_attachment_item<R: Read>(
    s: &mut JsonStream<R>,
    file_out: &mut Vec<String>,
    rule_out: &mut Vec<String>,
) -> Result<(), String> {
    s.skip_ws()?;
    match s.peek()? {
        Some(b'"') => {
            let p = s.read_bounded_string(MAX_META_STR_BYTES)?;
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                if file_out.len() >= MAX_EXTRACTED_PATHS {
                    return Err("too many attachment paths".to_string());
                }
                file_out.push(trimmed.to_string());
            }
            Ok(())
        }
        Some(b'{') => {
            s.consume_one();
            s.skip_ws()?;
            if s.peek()? == Some(b'}') {
                s.consume_one();
                return Ok(());
            }
            let mut saw_type = false;
            let mut att_type: Option<String> = None;
            let mut local_paths: Vec<String> = Vec::new();
            loop {
                s.skip_ws()?;
                let key = s.read_bounded_string(MAX_META_STR_BYTES)?;
                s.expect_byte(b':')?;
                match key.as_str() {
                    "type" => {
                        if saw_type {
                            return Err("duplicate attachment `type` key".to_string());
                        }
                        saw_type = true;
                        att_type = s
                            .read_opt_bounded_string(MAX_META_STR_BYTES)?
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty());
                    }
                    "file_path" | "filePath" | "path" | "uri" => {
                        if let Some(p) = s.read_opt_bounded_string(MAX_META_STR_BYTES)? {
                            let trimmed = p.trim();
                            if !trimmed.is_empty() {
                                if local_paths.len() >= MAX_EXTRACTED_PATHS {
                                    return Err("too many paths in single attachment".to_string());
                                }
                                local_paths.push(trimmed.to_string());
                            }
                        }
                    }
                    _ => s.skip_value(2)?,
                }
                s.skip_ws()?;
                match s.req_byte()? {
                    b',' => continue,
                    b'}' => break,
                    _ => return Err("invalid attachment object in beforeReadFile JSON".to_string()),
                }
            }
            let dest = if att_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("rule"))
            {
                rule_out
            } else {
                file_out
            };
            if dest.len().saturating_add(local_paths.len()) > MAX_EXTRACTED_PATHS {
                return Err("too many attachment paths".to_string());
            }
            dest.extend(local_paths);
            Ok(())
        }
        _ => Err("invalid attachment item in beforeReadFile JSON".to_string()),
    }
}

fn parse_attachments_array<R: Read>(
    s: &mut JsonStream<R>,
    file_out: &mut Vec<String>,
    rule_out: &mut Vec<String>,
) -> Result<(), String> {
    s.skip_ws()?;
    if s.peek()? == Some(b'n') {
        return s.expect_literal(b"null");
    }
    s.expect_byte(b'[')?;
    s.skip_ws()?;
    if s.peek()? == Some(b']') {
        s.consume_one();
        return Ok(());
    }
    let mut count = 0usize;
    loop {
        count += 1;
        if count > MAX_EXTRACTED_PATHS {
            return Err("too many attachment entries".to_string());
        }
        parse_attachment_item(s, file_out, rule_out)?;
        s.skip_ws()?;
        match s.req_byte()? {
            b',' => continue,
            b']' => return Ok(()),
            _ => return Err("invalid attachments array in beforeReadFile JSON".to_string()),
        }
    }
}

pub(crate) fn extract_before_read_file_meta_from_reader<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<BeforeReadFileMeta, String> {
    let mut s = JsonStream::new(reader, max_bytes);
    s.expect_byte(b'{')?;
    let mut meta = BeforeReadFileMeta::default();
    let (mut saw_cwd, mut saw_roots) = (false, false);
    // Track session ID keys individually to match `extract_verified_hook_session_id` precedence
    // (`conversationId` > `conversation_id` > `session_id` > `sessionId`) while rejecting
    // duplicate occurrences of the same key.
    let mut sid_slots: [Option<Option<String>>; 4] = [None, None, None, None];

    s.skip_ws()?;
    if s.peek()? == Some(b'}') {
        s.consume_one();
        s.expect_eof()?;
        return Ok(meta);
    }

    loop {
        s.skip_ws()?;
        let key = s.read_bounded_string(MAX_META_STR_BYTES)?;
        s.expect_byte(b':')?;
        match key.as_str() {
            "content" => s.skip_value(1)?,
            "file_path" | "filePath" | "path" => {
                if let Some(p) = s.read_opt_bounded_string(MAX_META_STR_BYTES)? {
                    let trimmed = p.trim();
                    if !trimmed.is_empty() {
                        if strip_file_uri_prefix(trimmed).trim().is_empty() {
                            return Err("empty file_path URI in beforeReadFile JSON".to_string());
                        }
                        if meta.top_level_paths.len() >= MAX_EXTRACTED_PATHS {
                            return Err("too many file_path entries".to_string());
                        }
                        meta.top_level_paths.push(trimmed.to_string());
                    }
                }
            }
            "cwd" => {
                if saw_cwd {
                    return Err("duplicate `cwd` key in beforeReadFile JSON".to_string());
                }
                saw_cwd = true;
                meta.cwd = s
                    .read_opt_bounded_string(MAX_META_STR_BYTES)?
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty());
            }
            "workspace_roots" | "workspaceRoots" => {
                if saw_roots {
                    return Err("duplicate `workspace_roots` key in beforeReadFile JSON".to_string());
                }
                saw_roots = true;
                parse_workspace_roots_array(&mut s, &mut meta.workspace_roots)?;
            }
            "attachments" => {
                parse_attachments_array(
                    &mut s,
                    &mut meta.file_attachment_paths,
                    &mut meta.rule_attachment_paths,
                )?;
            }
            "conversationId" | "conversation_id" | "session_id" | "sessionId" => {
                let slot = match key.as_str() {
                    "conversationId" => 0,
                    "conversation_id" => 1,
                    "session_id" => 2,
                    _ => 3,
                };
                if sid_slots[slot].is_some() {
                    return Err(format!("duplicate `{key}` key in beforeReadFile JSON"));
                }
                let val = s
                    .read_opt_bounded_string(MAX_META_STR_BYTES)?
                    .filter(|v| is_verified_session_id(v))
                    .map(|v| v.trim().to_string());
                sid_slots[slot] = Some(val);
            }
            _ => s.skip_value(1)?,
        }
        s.skip_ws()?;
        match s.req_byte()? {
            b',' => continue,
            b'}' => break,
            _ => return Err("expected ',' or '}' in beforeReadFile JSON".to_string()),
        }
    }
    s.expect_eof()?;
    meta.session_id = sid_slots.into_iter().flatten().flatten().next();
    Ok(meta)
}

/// Strictly verify that a `"type": "rule"` attachment targets an authentic, non-symlink,
/// EUID-owned regular file inside `$HOME/.cursor/rules/**` (never `.env`, `~/.ssh`, `~/.cortex`,
/// or a symlinked escape).
fn is_verified_global_cursor_rule_path(raw: &str, home_dir_opt: Option<&Path>) -> bool {
    let Some(home) = home_dir_opt else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || has_percent_encoded_path_smuggling(trimmed)
        || contains_forbidden_terminal_chars(trimmed)
        || contains_confusable_path_homoglyph(trimmed)
    {
        return false;
    }
    let stripped = strip_file_uri_prefix(trimmed);
    if is_windows_drive_path(stripped) {
        return false;
    }
    let norm = stripped.replace('\\', "/");
    let candidate: PathBuf = if let Some(rest) = norm.strip_prefix("~/") {
        home.join(rest)
    } else if norm.starts_with('/') {
        PathBuf::from(&norm)
    } else {
        return false;
    };
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let Ok(canon_home) = fs::canonicalize(home) else {
        return false;
    };
    let rules_root = canon_home.join(".cursor").join("rules");
    // Verify `.cursor` and `.cursor/rules` are real directories owned by current EUID (no symlinks).
    let euid = current_euid();
    for dir in [canon_home.join(".cursor"), rules_root.clone()] {
        let Ok(m) = fs::symlink_metadata(&dir) else {
            return false;
        };
        if m.file_type().is_symlink() || !m.is_dir() || m.uid() != euid {
            return false;
        }
    }
    // Resolve target relative to either `home` or `canon_home` and walk every component via `lstat`.
    let rel_under_rules = candidate
        .strip_prefix(home.join(".cursor").join("rules"))
        .or_else(|_| candidate.strip_prefix(&rules_root))
        .ok()
        .filter(|rel| rel.components().next().is_some());
    let Some(rel) = rel_under_rules else {
        return false;
    };
    let mut cur = rules_root.clone();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return false;
        };
        let seg_str = seg.to_string_lossy();
        let seg_low = seg_str.to_ascii_lowercase();
        if seg_low == ".env"
            || seg_low.starts_with(".env.")
            || seg_low.ends_with(".key")
            || seg_low.ends_with(".pem")
            || cortex_core::grants::tiers::is_tier2b_secret_filename(&seg_str)
            || crate::harnesses::path_policy::is_secret_segments(&[seg_str.as_ref()])
        {
            return false;
        }
        cur.push(seg);
        let Ok(m) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if m.file_type().is_symlink() || m.uid() != euid {
            return false;
        }
        let is_last = idx + 1 == comps.len();
        if is_last {
            if !m.file_type().is_file() {
                return false;
            }
        } else if !m.is_dir() {
            return false;
        }
    }
    let Ok(canon_target) = fs::canonicalize(&cur) else {
        return false;
    };
    let Ok(canon_rules_root) = fs::canonicalize(&rules_root) else {
        return false;
    };
    canon_target.starts_with(&canon_rules_root) && canon_target != canon_rules_root
}

fn is_relative_target_path(raw: &str) -> bool {
    let t = strip_file_uri_prefix(raw.trim()).replace('\\', "/");
    !t.is_empty() && !t.starts_with('/') && !t.starts_with('~') && !is_windows_drive_path(&t)
}

fn format_before_read_file_allow() -> Value {
    json!({ "permission": "allow" })
}

fn format_before_read_file_deny(msg: impl Into<String>) -> Value {
    json!({ "permission": "deny", "user_message": msg.into() })
}

/// Evaluate Cursor `beforeReadFile` from a streaming reader in true `O(1)` memory,
/// emitting strictly `{"permission":"allow"}` or `{"permission":"deny","user_message": msg}`.
pub fn evaluate_cursor_before_read_file_reader<R: Read>(
    reader: R,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> Value {
    let meta = match extract_before_read_file_meta_from_reader(reader, MAX_BEFORE_READ_FILE_STDIN_BYTES)
    {
        Ok(m) => m,
        Err(msg) => return format_before_read_file_deny(format!("POLICY_TAMPER_DETECTED: {msg}")),
    };
    let Some(ws) = effective_cursor_workspace(meta.cwd.as_deref(), &meta.workspace_roots)
        .or(fallback_workspace)
    else {
        return format_before_read_file_deny(
            "POLICY_TAMPER_DETECTED: [rule=guard.workspace.missing-cwd] missing workspace `cwd`/`workspace_roots` in Cursor beforeReadFile payload",
        );
    };
    if meta.top_level_paths.is_empty() {
        return format_before_read_file_deny(
            "POLICY_TAMPER_DETECTED: missing `file_path` in Cursor beforeReadFile payload",
        );
    }

    let mut all_paths = meta.top_level_paths;
    all_paths.extend(meta.file_attachment_paths);
    for rule_path in meta.rule_attachment_paths {
        if !is_verified_global_cursor_rule_path(&rule_path, home_dir_opt) {
            all_paths.push(rule_path);
        }
    }

    let has_relative_target = all_paths.iter().any(|p| is_relative_target_path(p));
    let mut synth = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "Read",
        "tool_input": { "paths": all_paths }
    });
    if let Some(sid) = meta.session_id {
        synth["session_id"] = Value::String(sid);
    }
    if has_relative_target
        && !meta.workspace_roots.is_empty()
        && let Some(raw_cwd) = meta.cwd.as_deref()
    {
        let raw_p = Path::new(raw_cwd);
        let same_ws = raw_p == ws
            || matches!(
                (fs::canonicalize(raw_p), fs::canonicalize(ws)),
                (Ok(a), Ok(b)) if a == b
            );
        if !same_ws {
            synth["cwd_override"] = Value::String(raw_cwd.to_string());
        }
    }

    let decision = evaluate_pre_tool_use_for_harness(HarnessId::Cursor, &synth, Some(ws), home_dir_opt);
    if decision.decision == "deny" {
        let msg = decision.reason.unwrap_or_else(|| {
            "POLICY_TAMPER_DETECTED: file read blocked by CORTEX-OS governance hook".to_string()
        });
        format_before_read_file_deny(msg)
    } else {
        format_before_read_file_allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use json_stream::MAX_JSON_NEST_DEPTH;
    use std::io::Cursor as IoCursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_stream_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-cursor-read-stream-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn before_read_file_streams_large_content_verifies_rule_attachments_and_denies_bypasses() {
        let tmp = fresh_stream_dir("core");
        let ws = tmp.join("ws");
        let ws2 = tmp.join("ws2");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".git/cortex")).unwrap();
        fs::create_dir_all(&ws2).unwrap();
        fs::create_dir_all(home.join(".cursor/rules")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join(".cortex")).unwrap();
        fs::write(ws.join("Cargo.lock"), "lockdata\n").unwrap();
        fs::write(ws.join(".env"), "API_KEY=secret\n").unwrap();
        fs::write(ws.join(".git/cortex/ws_cap.token"), "tok\n").unwrap();
        fs::write(home.join(".cursor/rules/global.mdc"), "---\nalwaysApply: true\n---\n").unwrap();
        fs::write(home.join(".cursor/rules/id_ed25519"), "PRIVATE KEY\n").unwrap();
        fs::write(home.join(".ssh/id_rsa"), "PRIVATE KEY\n").unwrap();
        fs::write(home.join(".cortex/cortex.sqlite"), "sqlite\n").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(
                home.join(".ssh/id_rsa"),
                home.join(".cursor/rules/evil.mdc"),
            );
            let _ = std::os::unix::fs::symlink(ws.join(".env"), ws.join("src/link_env.txt"));
        }
        let ws_s = ws.to_string_lossy().to_string();
        let ws2_s = ws2.to_string_lossy().to_string();
        let home_s = home.to_string_lossy().to_string();

        // 1. > 1.5 MiB benign `Cargo.lock` with JSON escapes (`\n`, `\"`, `\u0041`) and verified
        //    `~/.cursor/rules/global.mdc` `"type": "rule"` attachment streams cleanly -> strictly allow.
        let large_content = "line1\\n\\\"quoted\\\"\\u0041".repeat(80_000);
        let large_payload = format!(
            r#"{{"workspace_roots":[{ws_q},{ws2_q}],"cwd":{ws2_q},"file_path":{fp_q},"content":"{large_content}","attachments":[{{"type":"rule","file_path":{rule_q}}},{{"type":"file","filePath":{src_q}}}]}}"#,
            ws_q = serde_json::to_string(&ws_s).unwrap(),
            ws2_q = serde_json::to_string(&ws2_s).unwrap(),
            fp_q = serde_json::to_string(&ws.join("Cargo.lock").to_string_lossy()).unwrap(),
            rule_q = serde_json::to_string(&format!("{home_s}/.cursor/rules/global.mdc")).unwrap(),
            src_q = serde_json::to_string(&ws.join("src/lib.rs").to_string_lossy()).unwrap(),
        );
        let allow_out = evaluate_cursor_before_read_file_reader(
            IoCursor::new(large_payload.as_bytes()),
            None,
            Some(&home),
        );
        assert_eq!(allow_out, json!({ "permission": "allow" }));

        // 2. Top-level `.env` read denies with strictly 2 keys (`permission` + `user_message`).
        let env_payload = json!({
            "workspace_roots": [ws_s],
            "file_path": ws.join(".env").to_string_lossy(),
            "content": "API_KEY=secret"
        })
        .to_string();
        let deny_out = evaluate_cursor_before_read_file_reader(
            IoCursor::new(env_payload.as_bytes()),
            None,
            Some(&home),
        );
        assert_eq!(deny_out["permission"], "deny");
        assert!(deny_out["user_message"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(deny_out.as_object().unwrap().len(), 2);

        // 3. Adversarial bypass vectors MUST ALL fail closed.
        let huge_key = "k".repeat(MAX_META_STR_BYTES + 128);
        let deep_nest = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_NEST_DEPTH + 4),
            "]".repeat(MAX_JSON_NEST_DEPTH + 4)
        );
        for (label, payload) in [
            (
                "rule_attachment_spoof_env",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": ws.join(".env").to_string_lossy() }]
                })
                .to_string(),
            ),
            (
                "rule_attachment_spoof_ssh",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": format!("{home_s}/.ssh/id_rsa") }]
                })
                .to_string(),
            ),
            (
                "rule_attachment_spoof_cortex_db",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": format!("{home_s}/.cortex/cortex.sqlite") }]
                })
                .to_string(),
            ),
            (
                "rule_attachment_spoof_etc_passwd",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": "/etc/passwd" }]
                })
                .to_string(),
            ),
            (
                "rule_attachment_symlink_escape",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": format!("{home_s}/.cursor/rules/evil.mdc") }]
                })
                .to_string(),
            ),
            (
                "duplicate_attachment_type_key",
                format!(
                    r#"{{"workspace_roots":[{ws_q}],"file_path":"Cargo.lock","attachments":[{{"type":"rule","type":null,"file_path":".env"}}]}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "duplicate_workspace_roots_smuggling",
                format!(
                    r#"{{"workspace_roots":[{ws_q}],"workspace_roots":["/etc"],"file_path":"passwd"}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "duplicate_cwd_key_smuggling",
                format!(
                    r#"{{"cwd":{ws_q},"cwd":null,"file_path":"Cargo.lock"}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "file_attachment_global_cursor_rule",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "file", "filePath": format!("{home_s}/.cursor/rules/global.mdc") }]
                })
                .to_string(),
            ),
            (
                "untyped_attachment_env",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "file_path": ws.join(".env").to_string_lossy() }]
                })
                .to_string(),
            ),
            (
                "top_level_symlink_to_env",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("src/link_env.txt").to_string_lossy()
                })
                .to_string(),
            ),
            (
                "relative_file_with_external_cwd",
                json!({
                    "workspace_roots": [ws_s],
                    "cwd": "/etc",
                    "file_path": "passwd"
                })
                .to_string(),
            ),
            (
                "relative_file_with_git_cortex_cwd",
                json!({
                    "workspace_roots": [ws_s],
                    "cwd": ws.join(".git/cortex").to_string_lossy(),
                    "file_path": "ws_cap.token"
                })
                .to_string(),
            ),
            (
                "duplicate_file_path_key_smuggling",
                format!(
                    r#"{{"workspace_roots":[{ws_q}],"file_path":"Cargo.lock","file_path":".env"}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "huge_key_exceeding_16k_rejected_early",
                format!(
                    r#"{{"{huge_key}":1,"workspace_roots":[{ws_q}],"file_path":"Cargo.lock"}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "deep_nesting_exceeding_depth_cap",
                format!(
                    r#"{{"workspace_roots":[{ws_q}],"file_path":"Cargo.lock","extra":{deep_nest}}}"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "form_feed_trailing_byte_rejected",
                format!(
                    "{{\"workspace_roots\":[{ws_q}],\"file_path\":\"Cargo.lock\"}}\x0c",
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            (
                "trailing_garbage_after_json",
                format!(
                    r#"{{"workspace_roots":[{ws_q}],"file_path":"Cargo.lock"}} trailing"#,
                    ws_q = serde_json::to_string(&ws_s).unwrap(),
                ),
            ),
            ("empty_stdin", String::new()),
            ("malformed_json", "{ not json".to_string()),
            (
                "empty_file_uri_rejected",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": "file://"
                })
                .to_string(),
            ),
            (
                "rule_attachment_secret_filename_id_ed25519",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "rule", "file_path": format!("{home_s}/.cursor/rules/id_ed25519") }]
                })
                .to_string(),
            ),
            (
                "attachment_uri_env_denied",
                json!({
                    "workspace_roots": [ws_s],
                    "file_path": ws.join("Cargo.lock").to_string_lossy(),
                    "attachments": [{ "type": "file", "uri": format!("file://{}", ws.join(".env").to_string_lossy()) }]
                })
                .to_string(),
            ),
        ] {
            let out = evaluate_cursor_before_read_file_reader(
                IoCursor::new(payload.as_bytes()),
                None,
                Some(&home),
            );
            assert_eq!(
                out["permission"], "deny",
                "beforeReadFile case `{label}` must fail closed: {out}"
            );
            assert_eq!(out.as_object().unwrap().len(), 2);
        }

        // 4. Stream exceeding the cap fails closed.
        assert!(
            extract_before_read_file_meta_from_reader(
                IoCursor::new(large_payload.as_bytes()),
                1024,
            )
            .is_err()
        );

        // 5. `conversation_id` takes precedence over `session_id` (matching `extract_verified_hook_session_id`).
        let sid_payload = json!({
            "workspace_roots": [ws_s],
            "conversation_id": "conv-primary-1",
            "session_id": "sess-secondary-2",
            "file_path": "Cargo.lock"
        })
        .to_string();
        let sid_meta = extract_before_read_file_meta_from_reader(
            IoCursor::new(sid_payload.as_bytes()),
            MAX_BEFORE_READ_FILE_STDIN_BYTES,
        )
        .expect("sid meta");
        assert_eq!(sid_meta.session_id.as_deref(), Some("conv-primary-1"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
