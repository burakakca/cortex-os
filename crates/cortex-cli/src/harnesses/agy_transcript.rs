//! `O_NOFOLLOW | O_NONBLOCK` EUID-verified Google Antigravity transcript reader (`D12`)
//! and `GAP-09` conversation artifact-directory target verifier.

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::guard_core::is_read_only_tool_name;
use crate::harnesses::harness_runtime_paths::is_authorized_harness_runtime_target;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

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
        (canon_home, r.to_path_buf())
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
    let Component::Normal(sysgen_dir) = comps[4] else {
        unreachable!();
    };
    let Component::Normal(logs_dir) = comps[5] else {
        unreachable!();
    };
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
    Ok(file)
}

/// Read at most `MAX_STOP_SYNC_BYTES` (`64 KiB`) starting from `saved_offset`, aligning to last newline.
pub fn read_bounded_transcript_delta(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(String, u64)> {
    let file_len = file.metadata()?.len();
    let start = if saved_offset > file_len { 0 } else { saved_offset };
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
    let slice = if !reached_eof {
        buf.iter()
            .rposition(|&b| b == b'\n')
            .map_or(&buf[..], |idx| &buf[..=idx])
    } else {
        &buf[..]
    };
    Ok((
        String::from_utf8_lossy(slice).into_owned(),
        start + (slice.len() as u64),
    ))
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

fn is_neutral_message_envelope_type(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "message" | "turn" | "chat_message"
    )
}

/// Return `true` iff a parsed Antigravity `.jsonl` object represents an explicit `User` turn.
///
/// Fail-closed (`UG-03`): accepts ONLY explicit `User` turns (`role`/`author`/`sender` in
/// `user|human`, `source`/`type` in `user|human|user_input|user_message`, or a neutral message
/// envelope `type` paired with an explicit `User` speaker) and drops `Assistant`, `Tool`,
/// `System`, `Model`, unknown/missing roles, and tool/thought payloads.
pub fn is_user_transcript_turn(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.get("thought") == Some(&Value::Bool(true))
        || obj.contains_key("toolCall")
        || obj.contains_key("toolResult")
        || obj.contains_key("tool_call")
        || obj.contains_key("tool_result")
        || obj.contains_key("functionCall")
        || obj.contains_key("functionResponse")
    {
        return false;
    }

    let mut saw_explicit_user = false;

    for field in ["role", "author", "sender"] {
        if let Some(val) = obj.get(field) {
            let Some(s) = val.as_str() else {
                return false;
            };
            if !is_explicit_user_role(s) {
                return false;
            }
            saw_explicit_user = true;
        }
    }

    if let Some(val) = obj.get("source") {
        let Some(s) = val.as_str() else {
            return false;
        };
        if !is_explicit_user_event_type(s) {
            return false;
        }
        saw_explicit_user = true;
    }

    if let Some(val) = obj.get("type") {
        let Some(s) = val.as_str() else {
            return false;
        };
        if is_explicit_user_event_type(s) {
            saw_explicit_user = true;
        } else if !is_neutral_message_envelope_type(s) {
            return false;
        }
    }

    saw_explicit_user
}

/// Extract strict `User`-only natural-language utterances from `.jsonl` transcript lines.
///
/// Drops `Assistant`, `Tool`, `System`, `Model`, unknown/missing roles, non-object JSON values,
/// and unparseable raw lines (`UG-03`).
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
        if !is_user_transcript_turn(&obj) {
            continue;
        }
        for key in ["content", "text", "message", "userInput"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                let st = s.trim();
                if !st.is_empty() {
                    out.push(st.to_string());
                    break;
                }
            }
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
}
