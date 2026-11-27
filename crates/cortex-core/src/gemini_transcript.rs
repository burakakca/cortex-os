//! Pure-Rust Gemini CLI Session Transcript (`session-*.json` & `.jsonl`) Incremental Extractor.
//!
//! Supports both native Gemini CLI chat recording files (`~/.gemini/tmp/<project_hash>/chats/session-*.json`
//! storing `{"sessionId": "...", "messages": [...]}`) and newline-delimited `.jsonl` session transcripts:
//! - Hardened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + EUID-verified file opening
//!   ([`open_verified_gemini_transcript`]), confining home-relative paths strictly beneath
//!   `<home_dir>/.gemini/<allowed_subdir>/...` so top-level credential/config files
//!   (`~/.gemini/oauth_creds.json`, `~/.gemini/settings.json`) can NEVER be read via a spoofed
//!   `transcript_path` in an `AfterAgent` hook payload.
//! - Deterministic `1:1` raw `messages` array index watermarking for rewritten `session-*.json`
//!   files and byte-offset watermarking (`64 KiB` newline-aligned chunks) for append-only `.jsonl`
//!   files via `transcript_watermarks` (`byte_offset >= 0`), guaranteeing **zero duplicate turn
//!   ingestion** across repeated `after-agent` calls and **truncation-safe reset** whenever a
//!   session file shrinks or is reset/rewound (`messages.len() < saved_watermark` or
//!   `file_len < saved_watermark`).

use crate::db;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path};

/// Hard upper bound (`8 MiB`) when loading a structured Gemini CLI `session-*.json` document.
pub const MAX_GEMINI_SESSION_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Per-invocation byte budget (`64 KiB`) when tailing append-only `.jsonl` transcript files.
pub const MAX_GEMINI_JSONL_DELTA_BYTES: usize = 64 * 1024;

/// Per-invocation conversational text budget (`64 KiB`) when slicing new turns from `session-*.json`.
pub const MAX_GEMINI_TURN_BATCH_BYTES: usize = 64 * 1024;

/// Maximum conversational utterances emitted in a single incremental `after-agent` sync pass.
pub const MAX_GEMINI_UTTERANCES_PER_SYNC: usize = 128;

/// Allowed first-level subdirectories beneath `<home_dir>/.gemini/` for transcript files.
///
/// Explicitly excludes top-level `~/.gemini/oauth_creds.json`, `~/.gemini/settings.json`,
/// `~/.gemini/google_accounts.json`, `~/.gemini/policies/**`, and `~/.gemini/extensions/**`.
pub const ALLOWED_GEMINI_HOME_SUBDIRS: &[&str] = &[
    "tmp",
    "chats",
    "sessions",
    "history",
    "transcripts",
    "antigravity-cli",
    "antigravity-ide",
    "antigravity",
    "antigravity-acp",
];

/// Detected wire format of a Gemini transcript file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GeminiTranscriptFormat {
    /// Structured JSON document (`{"sessionId": "...", "messages": [...]}`) where `byte_offset`
    /// in `transcript_watermarks` tracks the `1:1` raw `messages` array index (`0..=messages.len()`).
    SessionJson,
    /// Append-only newline-delimited JSON objects (`.jsonl`) where `byte_offset` in
    /// `transcript_watermarks` tracks the verified byte offset (`0..=file_len`).
    JsonLines,
}

/// Normalized role classification for a single Gemini transcript entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GeminiMessageRole {
    User,
    Assistant,
    /// Tool output, system banner, internal model thought-only block, or empty turn skipped from
    /// U-Gate ingestion while still advancing the raw message-array cursor.
    Skipped(String),
}

impl GeminiMessageRole {
    /// Return `true` iff this message represents a conversational human or assistant utterance.
    #[inline]
    pub fn is_conversational(&self) -> bool {
        matches!(self, Self::User | Self::Assistant)
    }
}

/// A parsed turn from a Gemini CLI `session-*.json` or `.jsonl` transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiTranscriptTurn {
    pub id: Option<String>,
    pub role: GeminiMessageRole,
    pub content: String,
}

impl GeminiTranscriptTurn {
    /// Return `true` iff this turn carries non-empty natural-language conversational text.
    #[inline]
    pub fn is_conversational(&self) -> bool {
        self.role.is_conversational() && !self.content.trim().is_empty()
    }
}

/// Incremental extraction delta produced from a Gemini transcript file and watermark cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiTranscriptDelta {
    pub session_id: String,
    pub format: GeminiTranscriptFormat,
    pub previous_watermark: u64,
    pub next_watermark: u64,
    pub was_reset: bool,
    pub turns: Vec<GeminiTranscriptTurn>,
    pub utterances: Vec<String>,
}

#[cfg(unix)]
#[inline]
fn current_euid() -> u32 {
    cortex_sys::uid::current_euid()
}

#[cfg(unix)]
fn open_leaf_rdonly_nofollow_euid(leaf: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = current_euid();
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(leaf)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Gemini transcript descriptor is not a regular file owned by current EUID",
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_leaf_rdonly_nofollow_euid(leaf: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(leaf)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Gemini transcript path is a symlink or non-regular file",
        ));
    }
    File::open(leaf)
}

fn validate_transcript_path_basics(raw_path: &Path) -> io::Result<()> {
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Gemini transcript path forbids '..' and '.' traversal components",
        ));
    }
    let ext_ok = matches!(
        raw_path.extension().and_then(|e| e.to_str()),
        Some("json" | "jsonl")
    );
    if !ext_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only .json and .jsonl Gemini transcript files are accepted",
        ));
    }
    Ok(())
}

/// Open an explicit local `.json` or `.jsonl` transcript file with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and current-EUID regular-file verification.
pub fn open_verified_transcript_file_nofollow(raw_path: &Path) -> io::Result<File> {
    validate_transcript_path_basics(raw_path)?;
    open_leaf_rdonly_nofollow_euid(raw_path)
}

/// Open a Gemini CLI transcript beneath `<home_dir>/.gemini/<allowed_subdir>/...` with full
/// ancestor non-symlink + EUID verification and `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Rejects:
/// - Any `.` or `..` traversal segment,
/// - Any extension other than `.json` or `.jsonl`,
/// - Any path outside `<home_dir>/.gemini/<ALLOWED_GEMINI_HOME_SUBDIRS>/...` (such as
///   `~/.gemini/oauth_creds.json` or `~/.gemini/settings.json`),
/// - Any symlinked ancestor directory or symlinked/FIFO/socket/foreign-UID leaf.
pub fn open_verified_gemini_transcript(raw_path: &Path, home_dir: &Path) -> io::Result<File> {
    validate_transcript_path_basics(raw_path)?;

    #[cfg(unix)]
    let euid = current_euid();

    let home_meta = fs::symlink_metadata(home_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if home_meta.file_type().is_symlink() || !home_meta.is_dir() || home_meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "home directory rejected due to symlink or EUID mismatch",
            ));
        }
    }
    #[cfg(not(unix))]
    if home_meta.file_type().is_symlink() || !home_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "home directory rejected due to symlink or non-directory",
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
            "Gemini transcript path is outside home directory",
        ));
    };

    let comps: Vec<_> = rel.components().collect();
    if comps.len() < 3 || !comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid Gemini transcript directory depth (top-level ~/.gemini files are forbidden)",
        ));
    }
    let Component::Normal(gemini_dir) = comps[0] else {
        unreachable!();
    };
    let Component::Normal(surface_dir) = comps[1] else {
        unreachable!();
    };
    let surface_ok = surface_dir
        .to_str()
        .is_some_and(|s| ALLOWED_GEMINI_HOME_SUBDIRS.contains(&s));
    if gemini_dir != ".gemini" || !surface_ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Gemini transcript path is outside allowed ~/.gemini transcript subdirectories",
        ));
    }

    let mut cur = base_dir;
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp);
        let dir_meta = fs::symlink_metadata(&cur)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || dir_meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "symlink or EUID mismatch in Gemini transcript ancestor directory",
                ));
            }
        }
        #[cfg(not(unix))]
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "symlink or non-directory in Gemini transcript ancestor directory",
            ));
        }
    }

    let leaf = cur.join(comps[comps.len() - 1]);
    open_leaf_rdonly_nofollow_euid(&leaf)
}

fn classify_role_str(raw_role: &str) -> GeminiMessageRole {
    let low = raw_role.trim().to_ascii_lowercase();
    match low.as_str() {
        "user" | "human" => GeminiMessageRole::User,
        "gemini" | "model" | "assistant" | "agent" => GeminiMessageRole::Assistant,
        other => GeminiMessageRole::Skipped(other.to_string()),
    }
}

fn is_non_conversational_part_object(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.get("thought") == Some(&Value::Bool(true)) {
        return true;
    }
    if let Some(part_type) = obj.get("type").and_then(Value::as_str) {
        let low = part_type.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "thought"
                | "thinking"
                | "reasoning"
                | "tool_use"
                | "tool_result"
                | "function_call"
                | "function_response"
                | "executable_code"
                | "code_execution_result"
        ) {
            return true;
        }
    }
    obj.contains_key("functionCall")
        || obj.contains_key("functionResponse")
        || obj.contains_key("inlineData")
        || obj.contains_key("fileData")
        || obj.contains_key("executableCode")
        || obj.contains_key("codeExecutionResult")
        || obj.contains_key("toolCall")
        || obj.contains_key("toolResult")
}

fn collect_clean_text_from_value(val: &Value, out_parts: &mut Vec<String>, depth: usize) {
    if depth > 4 {
        return;
    }
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out_parts.push(trimmed.to_string());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_clean_text_from_value(item, out_parts, depth + 1);
            }
        }
        Value::Object(obj) => {
            if is_non_conversational_part_object(obj) {
                return;
            }
            if let Some(parts) = obj.get("parts") {
                collect_clean_text_from_value(parts, out_parts, depth + 1);
                return;
            }
            for key in ["text", "content", "message", "userInput"] {
                if let Some(inner) = obj.get(key) {
                    let before = out_parts.len();
                    collect_clean_text_from_value(inner, out_parts, depth + 1);
                    if out_parts.len() > before {
                        break;
                    }
                }
            }
        }
        _ => {}
    }
}

fn parse_single_message_object(
    obj: &serde_json::Map<String, Value>,
    default_user_when_role_absent: bool,
) -> GeminiTranscriptTurn {
    let id = obj
        .get("id")
        .or_else(|| obj.get("messageId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let role = if let Some(r) = obj
        .get("type")
        .or_else(|| obj.get("role"))
        .or_else(|| obj.get("author"))
        .and_then(Value::as_str)
    {
        classify_role_str(r)
    } else if default_user_when_role_absent {
        GeminiMessageRole::User
    } else {
        GeminiMessageRole::Skipped("unknown".to_string())
    };

    if !role.is_conversational() {
        return GeminiTranscriptTurn {
            id,
            role,
            content: String::new(),
        };
    }

    let mut text_parts = Vec::new();
    for key in ["content", "parts", "text", "message", "userInput"] {
        if let Some(val) = obj.get(key) {
            collect_clean_text_from_value(val, &mut text_parts, 0);
            if !text_parts.is_empty() {
                break;
            }
        }
    }

    let joined = text_parts.join("\n");
    if joined.trim().is_empty() {
        GeminiTranscriptTurn {
            id,
            role: GeminiMessageRole::Skipped("empty".to_string()),
            content: String::new(),
        }
    } else {
        GeminiTranscriptTurn {
            id,
            role,
            content: joined,
        }
    }
}

/// Parse a structured Gemini CLI `session-*.json` document into `(session_id_opt, raw_indexed_turns)`.
///
/// `raw_indexed_turns` preserves `1:1` positional alignment with the source `"messages"` (or
/// `"history"` / `"turns"`) JSON array so `transcript_watermarks.byte_offset` can store the exact
/// array cursor without drifting across tool/info/empty entries.
pub fn parse_gemini_session_json_str(
    raw_json: &str,
) -> Result<(Option<String>, Vec<GeminiTranscriptTurn>), String> {
    if raw_json.len() > MAX_GEMINI_SESSION_JSON_BYTES {
        return Err(format!(
            "Gemini session JSON exceeds {} bytes ({} B)",
            MAX_GEMINI_SESSION_JSON_BYTES,
            raw_json.len()
        ));
    }
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok((None, Vec::new()));
    }

    let root: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid Gemini session JSON: {e}"))?;

    match root {
        Value::Object(map) => {
            let session_id = map
                .get("sessionId")
                .or_else(|| map.get("session_id"))
                .or_else(|| map.get("conversationId"))
                .or_else(|| map.get("conversation_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);

            let Some(messages_val) = map
                .get("messages")
                .or_else(|| map.get("history"))
                .or_else(|| map.get("turns"))
            else {
                return Err(
                    "Gemini session JSON object lacks a 'messages'/'history'/'turns' array"
                        .to_string(),
                );
            };
            let Some(arr) = messages_val.as_array() else {
                return Err("Gemini session 'messages' field is not a JSON array".to_string());
            };

            let mut turns = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(obj) = item.as_object() {
                    turns.push(parse_single_message_object(obj, false));
                } else {
                    turns.push(GeminiTranscriptTurn {
                        id: None,
                        role: GeminiMessageRole::Skipped("non_object".to_string()),
                        content: String::new(),
                    });
                }
            }
            Ok((session_id, turns))
        }
        Value::Array(arr) => {
            let mut turns = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(obj) = item.as_object() {
                    turns.push(parse_single_message_object(obj, false));
                } else {
                    turns.push(GeminiTranscriptTurn {
                        id: None,
                        role: GeminiMessageRole::Skipped("non_object".to_string()),
                        content: String::new(),
                    });
                }
            }
            Ok((None, turns))
        }
        _ => Err("Gemini session JSON root must be an object or array".to_string()),
    }
}

/// Extract clean conversational (`User` / `Assistant`) turns from a `.jsonl` transcript chunk.
///
/// Handles both Gemini structured event lines (`{"type": "user"|"gemini", "content": ...}`) and
/// flat JSONL utterance lines (`{"content"|"text"|"message"|"userInput": "..."}`), skipping
/// `"tool"`, `"system"`, `"thought"`, malformed, and empty lines.
pub fn extract_gemini_jsonl_turns(jsonl_chunk: &str) -> Vec<GeminiTranscriptTurn> {
    let mut out = Vec::new();
    for line in jsonl_chunk.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let turn = parse_single_message_object(&obj, true);
        if turn.is_conversational() {
            out.push(turn);
        }
        if out.len() >= MAX_GEMINI_UTTERANCES_PER_SYNC {
            break;
        }
    }
    out
}

fn parse_bounded_jsonl_bytes(
    buf: &[u8],
    reached_eof: bool,
) -> (Vec<GeminiTranscriptTurn>, usize) {
    let mut turns = Vec::new();
    let mut consumed = 0usize;
    let mut pos = 0usize;

    while pos < buf.len() {
        let Some(rel_nl) = buf[pos..].iter().position(|&b| b == b'\n') else {
            // Trailing bytes without '\n':
            // - If we have not reached EOF and consumed 0 bytes so far, this is a single
            //   oversized line (> 64 KiB) with no newline; advance past `buf.len()` so the
            //   watermark cursor never stalls in an infinite loop on subsequent hook runs.
            // - Otherwise (either split across the 64 KiB chunk boundary OR a partial in-flight
            //   trailing EOF line), leave it unconsumed so the next sync reads the complete line.
            if !reached_eof && consumed == 0 {
                consumed = buf.len();
            }
            break;
        };

        let line_end_excl = pos + rel_nl;
        let line_end_incl = line_end_excl + 1;
        let line_str = String::from_utf8_lossy(&buf[pos..line_end_excl]);
        let trimmed = line_str.trim();

        if !trimmed.is_empty()
            && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
        {
            let turn = parse_single_message_object(&obj, true);
            if turn.is_conversational() {
                turns.push(turn);
            }
        }

        consumed = line_end_incl;
        pos = line_end_incl;

        if turns.len() >= MAX_GEMINI_UTTERANCES_PER_SYNC {
            // Stop immediately after consuming the 128th complete line so turns 129+ remain
            // strictly at/after `next_watermark` for the subsequent sync pass.
            break;
        }
    }

    (turns, consumed)
}

fn read_bounded_jsonl_delta_from_file(
    file: &mut File,
    fallback_session_id: &str,
    saved_offset: u64,
) -> io::Result<GeminiTranscriptDelta> {
    let file_len = file.metadata()?.len();
    let was_reset = saved_offset > file_len;
    let start = if was_reset { 0 } else { saved_offset };

    if start == file_len {
        return Ok(GeminiTranscriptDelta {
            session_id: fallback_session_id.to_string(),
            format: GeminiTranscriptFormat::JsonLines,
            previous_watermark: saved_offset,
            next_watermark: start,
            was_reset,
            turns: Vec::new(),
            utterances: Vec::new(),
        });
    }

    file.seek(SeekFrom::Start(start))?;
    let cap = MAX_GEMINI_JSONL_DELTA_BYTES.min((file_len - start) as usize);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_GEMINI_JSONL_DELTA_BYTES as u64)
        .read_to_end(&mut buf)?;

    if buf.is_empty() {
        return Ok(GeminiTranscriptDelta {
            session_id: fallback_session_id.to_string(),
            format: GeminiTranscriptFormat::JsonLines,
            previous_watermark: saved_offset,
            next_watermark: start,
            was_reset,
            turns: Vec::new(),
            utterances: Vec::new(),
        });
    }

    let reached_eof = start + (buf.len() as u64) >= file_len;
    let (turns, consumed) = parse_bounded_jsonl_bytes(&buf, reached_eof);
    let next_offset = start + (consumed as u64);
    let utterances = turns.iter().map(|t| t.content.clone()).collect();

    Ok(GeminiTranscriptDelta {
        session_id: fallback_session_id.to_string(),
        format: GeminiTranscriptFormat::JsonLines,
        previous_watermark: saved_offset,
        next_watermark: next_offset,
        was_reset,
        turns,
        utterances,
    })
}

fn slice_session_json_delta(
    resolved_session_id: String,
    raw_turns: Vec<GeminiTranscriptTurn>,
    saved_watermark: u64,
) -> GeminiTranscriptDelta {
    let total = raw_turns.len();
    let saved_idx = usize::try_from(saved_watermark).unwrap_or(usize::MAX);
    let was_reset = saved_idx > total;
    let start_idx = if was_reset { 0 } else { saved_idx };

    let mut cursor = start_idx;
    let mut turns = Vec::new();
    let mut utterances = Vec::new();
    let mut batch_bytes = 0usize;

    for (idx, entry) in raw_turns.into_iter().enumerate().skip(start_idx) {
        if entry.is_conversational() {
            let entry_bytes = entry.content.len();
            if !turns.is_empty()
                && (turns.len() >= MAX_GEMINI_UTTERANCES_PER_SYNC
                    || batch_bytes.saturating_add(entry_bytes) > MAX_GEMINI_TURN_BATCH_BYTES)
            {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(entry_bytes);
            utterances.push(entry.content.clone());
            turns.push(entry);
        }
        cursor = idx + 1;
    }

    GeminiTranscriptDelta {
        session_id: resolved_session_id,
        format: GeminiTranscriptFormat::SessionJson,
        previous_watermark: saved_watermark,
        next_watermark: cursor as u64,
        was_reset,
        turns,
        utterances,
    }
}

fn default_session_id_from_path(path_hint: Option<&Path>) -> String {
    path_hint
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gemini-session")
        .to_string()
}

/// Read newly appended conversational turns from an already-opened Gemini transcript `File`
/// (`session-*.json` or `.jsonl`), applying truncation-safe watermark cursor semantics.
pub fn read_gemini_transcript_delta(
    file: &mut File,
    path_hint: Option<&Path>,
    fallback_session_id: &str,
    saved_watermark: u64,
) -> io::Result<GeminiTranscriptDelta> {
    let fallback_sid = if fallback_session_id.trim().is_empty() {
        default_session_id_from_path(path_hint)
    } else {
        fallback_session_id.trim().to_string()
    };

    let is_jsonl_ext = path_hint
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        == Some("jsonl");

    if is_jsonl_ext {
        return read_bounded_jsonl_delta_from_file(file, &fallback_sid, saved_watermark);
    }

    let meta = file.metadata()?;
    if meta.len() > MAX_GEMINI_SESSION_JSON_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Gemini session JSON file exceeds {} bytes ({} B)",
                MAX_GEMINI_SESSION_JSON_BYTES,
                meta.len()
            ),
        ));
    }

    file.seek(SeekFrom::Start(0))?;
    let mut raw_buf = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_GEMINI_SESSION_JSON_BYTES as u64) + 1)
        .read_to_end(&mut raw_buf)?;
    if raw_buf.len() > MAX_GEMINI_SESSION_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Gemini session JSON file grew past {} bytes",
                MAX_GEMINI_SESSION_JSON_BYTES
            ),
        ));
    }

    let raw_str = String::from_utf8(raw_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("non-UTF8 JSON: {e}")))?;

    if raw_str.trim().is_empty() {
        return Ok(GeminiTranscriptDelta {
            session_id: fallback_sid,
            format: GeminiTranscriptFormat::SessionJson,
            previous_watermark: saved_watermark,
            next_watermark: 0,
            was_reset: saved_watermark > 0,
            turns: Vec::new(),
            utterances: Vec::new(),
        });
    }

    match parse_gemini_session_json_str(&raw_str) {
        Ok((parsed_sid_opt, raw_turns)) => {
            let sid = if !fallback_session_id.trim().is_empty() {
                fallback_session_id.trim().to_string()
            } else {
                parsed_sid_opt.unwrap_or(fallback_sid)
            };
            Ok(slice_session_json_delta(sid, raw_turns, saved_watermark))
        }
        Err(session_err) => {
            // Fallback: if a `.json` transcript was written as newline-delimited JSON objects
            // without a top-level `messages` array, parse incrementally as `JsonLines`; if it is
            // syntactically corrupt single JSON (not JSONL), propagate `InvalidData`.
            let looks_like_jsonl = raw_str
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .all(|l| serde_json::from_str::<Value>(l).is_ok());
            if looks_like_jsonl {
                read_bounded_jsonl_delta_from_file(file, &fallback_sid, saved_watermark)
            } else {
                Err(io::Error::new(io::ErrorKind::InvalidData, session_err))
            }
        }
    }
}

/// Peek the incremental Gemini transcript delta against SQLite `transcript_watermarks`
/// **without** mutating `transcript_watermarks` yet (used for atomic ingest-then-commit).
pub fn peek_gemini_transcript_delta_with_watermark(
    conn: &Connection,
    transcript_path: &Path,
    home_dir_opt: Option<&Path>,
    session_id_override: Option<&str>,
    namespace: &str,
) -> Result<GeminiTranscriptDelta, String> {
    let mut file = match home_dir_opt {
        Some(home) => open_verified_gemini_transcript(transcript_path, home),
        None => open_verified_transcript_file_nofollow(transcript_path),
    }
    .map_err(|e| format!("open Gemini transcript failed: {e}"))?;

    let explicit_sid = session_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let is_jsonl_ext = transcript_path
        .extension()
        .and_then(|e| e.to_str())
        == Some("jsonl");

    if !is_jsonl_ext && explicit_sid.is_none() {
        // Resolve embedded `sessionId` from `session-*.json` first so the SQLite watermark lookup
        // key matches the canonical Gemini `sessionId` even when caller passes `None`.
        let meta = file
            .metadata()
            .map_err(|e| format!("stat Gemini transcript failed: {e}"))?;
        if meta.len() <= MAX_GEMINI_SESSION_JSON_BYTES as u64 {
            let mut raw_buf = Vec::with_capacity(meta.len() as usize);
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek Gemini transcript failed: {e}"))?;
            file.by_ref()
                .take((MAX_GEMINI_SESSION_JSON_BYTES as u64) + 1)
                .read_to_end(&mut raw_buf)
                .map_err(|e| format!("read Gemini transcript failed: {e}"))?;
            if raw_buf.len() <= MAX_GEMINI_SESSION_JSON_BYTES
                && let Ok(raw_str) = std::str::from_utf8(&raw_buf)
                && !raw_str.trim().is_empty()
                && let Ok((parsed_sid_opt, raw_turns)) = parse_gemini_session_json_str(raw_str)
            {
                let resolved_sid = parsed_sid_opt
                    .unwrap_or_else(|| default_session_id_from_path(Some(transcript_path)));
                let saved_wm = db::get_transcript_watermark(conn, &resolved_sid, namespace)
                    .map_err(|e| format!("query transcript_watermarks failed: {e}"))?
                    .unwrap_or(0)
                    .max(0) as u64;
                return Ok(slice_session_json_delta(resolved_sid, raw_turns, saved_wm));
            }
        }
    }

    let lookup_sid = explicit_sid
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| default_session_id_from_path(Some(transcript_path)));
    let saved_wm = db::get_transcript_watermark(conn, &lookup_sid, namespace)
        .map_err(|e| format!("query transcript_watermarks failed: {e}"))?
        .unwrap_or(0)
        .max(0) as u64;

    read_gemini_transcript_delta(&mut file, Some(transcript_path), &lookup_sid, saved_wm)
        .map_err(|e| format!("read Gemini transcript delta failed: {e}"))
}

/// Persist `delta.next_watermark` into `transcript_watermarks` (`byte_offset >= 0`) when the
/// cursor advanced or reset.
pub fn commit_gemini_transcript_watermark(
    conn: &Connection,
    transcript_path: &Path,
    delta: &GeminiTranscriptDelta,
    namespace: &str,
    now_iso: &str,
) -> Result<(), String> {
    if delta.next_watermark == delta.previous_watermark && !delta.was_reset {
        return Ok(());
    }
    let next_i64 = i64::try_from(delta.next_watermark)
        .map_err(|_| "Gemini transcript watermark overflowed i64".to_string())?;
    db::upsert_transcript_watermark(
        conn,
        &delta.session_id,
        namespace,
        &transcript_path.to_string_lossy(),
        next_i64,
        now_iso,
    )
    .map_err(|e| format!("upsert transcript_watermarks failed: {e}"))
}

/// Read newly appended turns from a verified Gemini CLI transcript (`session-*.json` or `.jsonl`)
/// and advance `transcript_watermarks` in one call.
pub fn sync_gemini_transcript_with_watermark(
    conn: &Connection,
    transcript_path: &Path,
    home_dir_opt: Option<&Path>,
    session_id_override: Option<&str>,
    namespace: &str,
    now_iso: &str,
) -> Result<GeminiTranscriptDelta, String> {
    let delta = peek_gemini_transcript_delta_with_watermark(
        conn,
        transcript_path,
        home_dir_opt,
        session_id_override,
        namespace,
    )?;
    commit_gemini_transcript_watermark(conn, transcript_path, &delta, namespace, now_iso)?;
    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn m14_jsonl_watermark_advances_strictly_to_last_processed_complete_line() {
        let dir = std::env::temp_dir().join(format!("cx_gem_wm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("stream.jsonl");

        // Write 140 complete JSONL lines (< 64 KiB total) + 1 partial in-flight EOF line without '\n'.
        let mut raw = String::new();
        for i in 1..=140 {
            raw.push_str(&format!(
                "{{\"type\":\"user\",\"content\":\"Turn number {i}\"}}\n"
            ));
        }
        let complete_len = raw.len() as u64;
        raw.push_str("{\"type\":\"user\",\"content\":\"Partial trailing");
        fs::write(&path, &raw).expect("write jsonl");

        // Pass 1: processes turns 1..=128 and stops watermark strictly after line 128!
        let mut f = open_verified_transcript_file_nofollow(&path).expect("open");
        let d1 = read_gemini_transcript_delta(&mut f, Some(&path), "sess-m14", 0).expect("d1");
        assert_eq!(d1.turns.len(), MAX_GEMINI_UTTERANCES_PER_SYNC);
        assert_eq!(d1.utterances.first().map(String::as_str), Some("Turn number 1"));
        assert_eq!(d1.utterances.last().map(String::as_str), Some("Turn number 128"));
        assert!(d1.next_watermark < complete_len);

        // Pass 2: processes turns 129..=140 and stops strictly BEFORE the partial EOF line!
        let d2 = read_gemini_transcript_delta(&mut f, Some(&path), "sess-m14", d1.next_watermark)
            .expect("d2");
        assert_eq!(d2.turns.len(), 12);
        assert_eq!(d2.utterances.first().map(String::as_str), Some("Turn number 129"));
        assert_eq!(d2.utterances.last().map(String::as_str), Some("Turn number 140"));
        assert_eq!(
            d2.next_watermark, complete_len,
            "watermark must NOT advance past partial trailing EOF line"
        );

        // Pass 3: once writer finishes the partial line with '\n', turn 141 is extracted cleanly!
        {
            let mut app = OpenOptions::new().append(true).open(&path).expect("append");
            app.write_all(b" completed\"}\n").expect("finish line");
        }
        let mut f2 = open_verified_transcript_file_nofollow(&path).expect("reopen");
        let d3 = read_gemini_transcript_delta(&mut f2, Some(&path), "sess-m14", d2.next_watermark)
            .expect("d3");
        assert_eq!(d3.utterances, vec!["Partial trailing completed"]);
        assert_eq!(d3.next_watermark, fs::metadata(&path).expect("meta").len());

        let _ = fs::remove_dir_all(&dir);
    }
}
