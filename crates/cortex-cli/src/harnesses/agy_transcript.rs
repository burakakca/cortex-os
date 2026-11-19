//! `O_NOFOLLOW | O_NONBLOCK` EUID-verified Google Antigravity transcript reader (`D12`)
//! and `GAP-09` conversation artifact-directory target verifier.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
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

fn is_valid_conversation_slug(conv_id: &str) -> bool {
    let bytes = conv_id.as_bytes();
    (8..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// DX Fix `GAP-09`: Allow `write_file` / `edit_file` strictly inside
/// `$HOME/.gemini/antigravity/brain/<conversationId>/` when `payload.artifactDirectoryPath`
/// canonicalizes (`O_NOFOLLOW`) to that exact directory, EXCLUDING `.system_generated/**`.
pub fn is_verified_antigravity_artifact_target(
    raw_target: &str,
    tool_name: &str,
    payload: &Value,
    home_dir_opt: Option<&Path>,
) -> bool {
    if !matches!(
        tool_name.to_ascii_lowercase().as_str(),
        "write_file" | "edit_file" | "replace_file_content" | "multi_replace_file_content"
    ) {
        return false;
    }
    let Some(home) = home_dir_opt else {
        return false;
    };
    let Some(conv_id) = payload
        .get("conversationId")
        .or_else(|| payload.get("conversation_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_valid_conversation_slug(s))
    else {
        return false;
    };
    let Some(raw_art_dir) = payload
        .get("artifactDirectoryPath")
        .or_else(|| payload.get("artifact_directory_path"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };

    let art_path = Path::new(raw_art_dir);
    if !art_path.is_absolute()
        || art_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }

    let euid = current_euid();
    let Ok(hmeta) = fs::symlink_metadata(home) else {
        return false;
    };
    if hmeta.file_type().is_symlink() || !hmeta.is_dir() || hmeta.uid() != euid {
        return false;
    }
    let Ok(canon_home) = fs::canonicalize(home) else {
        return false;
    };

    let mut cur = home.to_path_buf();
    for seg in [".gemini", "antigravity", "brain", conv_id] {
        cur.push(seg);
        let Ok(dm) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if dm.file_type().is_symlink() || !dm.is_dir() || dm.uid() != euid {
            return false;
        }
    }
    let mut dir_opts = OpenOptions::new();
    dir_opts
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let Ok(art_fd) = dir_opts.open(art_path) else {
        return false;
    };
    let Ok(art_meta) = art_fd.metadata() else {
        return false;
    };
    if !art_meta.is_dir() || art_meta.uid() != euid {
        return false;
    }
    let expected_canon = canon_home
        .join(".gemini/antigravity/brain")
        .join(conv_id);
    let Ok(actual_canon) = fs::canonicalize(art_path) else {
        return false;
    };
    if actual_canon != expected_canon {
        return false;
    }

    let expanded_target = if let Some(after_tilde) = raw_target.trim().strip_prefix("~/") {
        home.join(after_tilde)
    } else {
        PathBuf::from(raw_target.trim())
    };
    if !expanded_target.is_absolute()
        || expanded_target
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }

    let home_art = home.join(".gemini/antigravity/brain").join(conv_id);
    let Ok(rel) = expanded_target
        .strip_prefix(&home_art)
        .or_else(|_| expanded_target.strip_prefix(&expected_canon))
    else {
        return false;
    };

    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return false;
    }
    let mut check_cur = expected_canon;
    for c in comps {
        let Component::Normal(seg) = c else {
            return false;
        };
        if seg.to_string_lossy().eq_ignore_ascii_case(".system_generated") {
            return false;
        }
        check_cur.push(seg);
        if let Ok(m) = fs::symlink_metadata(&check_cur) {
            if m.file_type().is_symlink() || m.uid() != euid {
                return false;
            }
        }
    }
    true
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
    if comps.len() < 3 || !comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid Antigravity transcript directory depth",
        ));
    }
    let Component::Normal(gemini_dir) = comps[0] else {
        unreachable!();
    };
    let Component::Normal(surface_dir) = comps[1] else {
        unreachable!();
    };
    if gemini_dir != ".gemini"
        || !surface_dir
            .to_str()
            .is_some_and(|s| ALLOWED_ANTIGRAVITY_SURFACES.contains(&s))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript path is outside allowed Antigravity roots",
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

/// Extract candidate natural-language utterances from `.jsonl` transcript lines.
pub fn extract_transcript_utterances(jsonl_chunk: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in jsonl_chunk.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            for key in ["content", "text", "message", "userInput"] {
                if let Some(s) = val.get(key).and_then(Value::as_str) {
                    let st = s.trim();
                    if !st.is_empty() {
                        out.push(st.to_string());
                        break;
                    }
                }
            }
        }
    }
    out
}
