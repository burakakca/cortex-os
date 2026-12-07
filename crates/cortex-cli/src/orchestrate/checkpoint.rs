//! Atomic `0600` `O_NOFOLLOW` `--resume` Checkpoint Persistence & Validation (`02-P2`, `#64`).

#![forbid(unsafe_code)]

use super::agent_presets::OrchestrateAgentHarness;
use super::sandbox_srt::{ensure_private_run_dir_0700, read_regular_nofollow_utf8};
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED,
};
use crate::harnesses::io_safe::HARNESS_O_NOFOLLOW;
use crate::ipc::current_euid;
use crate::xml_envelope::generate_csprng_nonce_128;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_CHECKPOINT_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestrateResumeCheckpoint {
    pub trace_id: String,
    pub task_base_oid: String,
    pub runner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<OrchestrateAgentHarness>,
    pub attempt: u8,
    pub last_feedback: String,
    pub last_tree_oid: Option<String>,
    pub agent_session_id: Option<String>,
    pub updated_at: String,
}

pub(crate) fn validate_safe_trace_id(trace_id: &str) -> Result<&str, (u8, String)> {
    let trimmed = trace_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')))
    {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("invalid orchestrate trace_id `{trace_id}`"),
        ));
    }
    Ok(trimmed)
}

fn checkpoint_path(run_dir: &Path, trace_id: &str) -> Result<PathBuf, (u8, String)> {
    let safe_id = validate_safe_trace_id(trace_id)?;
    let file_safe = safe_id.replace(':', "_");
    Ok(run_dir.join(format!("resume-{file_safe}.json")))
}

impl OrchestrateResumeCheckpoint {
    /// Atomically persist checkpoint as `0600` regular file inside `0700` `run_dir` (`O_NOFOLLOW`).
    pub fn save_nofollow(&self, run_dir: &Path) -> Result<PathBuf, (u8, String)> {
        let euid = current_euid();
        ensure_private_run_dir_0700(run_dir, euid)?;
        let final_path = checkpoint_path(run_dir, &self.trace_id)?;

        if let Ok(meta) = fs::symlink_metadata(&final_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked checkpoint `{}`",
                    final_path.display()
                ),
            ));
        }

        let payload = serde_json::to_vec_pretty(self).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed serializing resume checkpoint: {e}"),
            )
        })?;
        let nonce = generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let tmp_path = run_dir.join(format!(".resume-tmp-{}.json", &nonce[..16]));

        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(HARNESS_O_NOFOLLOW);
        let mut f = opts.open(&tmp_path).map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed creating temp checkpoint `{}`: {e}", tmp_path.display()),
            )
        })?;
        if let Err(e) = f.write_all(&payload).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed writing temp checkpoint `{}`: {e}", tmp_path.display()),
            ));
        }
        drop(f);

        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed locking 0600 on `{}`: {e}", tmp_path.display()),
            ));
        }
        fs::rename(&tmp_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed renaming checkpoint `{}`: {e}", final_path.display()),
            )
        })?;

        let meta = fs::symlink_metadata(&final_path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: checkpoint verify failed: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: unsafe checkpoint `{}`",
                    final_path.display()
                ),
            ));
        }
        Ok(final_path)
    }

    /// Load and validate a `0600` `O_NOFOLLOW` checkpoint from an already-private `0700` `run_dir`
    /// (`#64`: rejects weak directory modes, tampered `trace_id`, or mismatched file/content IDs).
    pub fn load_nofollow(run_dir: &Path, trace_id: &str) -> Result<Self, (u8, String)> {
        let expected_trace = validate_safe_trace_id(trace_id)?;
        let euid = current_euid();
        match fs::symlink_metadata(run_dir) {
            Err(e) => {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("run_dir `{}` unavailable: {e}", run_dir.display()),
                ));
            }
            Ok(m) => {
                let dir_mode = m.permissions().mode() & 0o777;
                if m.file_type().is_symlink() || !m.is_dir() || m.uid() != euid || dir_mode != 0o700
                {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: unsafe run_dir `{}` (mode={dir_mode:04o}, uid={}, expected_uid={euid})",
                            run_dir.display(),
                            m.uid()
                        ),
                    ));
                }
            }
        }

        let path = checkpoint_path(run_dir, expected_trace)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::NotFound {
                CORTEX_ERR_SHALLOW_REPO
            } else {
                POLICY_TAMPER_DETECTED
            };
            (code, format!("checkpoint `{}` unavailable: {e}", path.display()))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.uid() != euid
            || (mode & 0o077) != 0
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: checkpoint `{}` has unsafe mode {:04o} or ownership",
                    path.display(),
                    mode
                ),
            ));
        }

        let raw = read_regular_nofollow_utf8(&path, MAX_CHECKPOINT_BYTES)?;
        let ckpt = serde_json::from_str::<Self>(&raw).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid resume checkpoint `{}`: {e}", path.display()),
            )
        })?;
        let ckpt_trace = validate_safe_trace_id(&ckpt.trace_id).map_err(|(_, msg)| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: tampered checkpoint trace_id: {msg}"),
            )
        })?;
        if ckpt_trace != expected_trace {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: checkpoint trace_id `{ckpt_trace}` does not match requested `--resume {expected_trace}`"
                ),
            ));
        }
        if ckpt.task_base_oid.trim().is_empty() || ckpt.runner.trim().is_empty() {
            return Err((
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: checkpoint missing `task_base_oid` or `runner`".to_string(),
            ));
        }
        if let Some(ref sid) = ckpt.agent_session_id
            && !sid.trim().is_empty()
            && !is_safe_agent_session_id(sid)
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: unsafe checkpoint agent_session_id `{sid}`"
                ),
            ));
        }
        Ok(ckpt)
    }
}

pub(crate) fn is_safe_agent_session_id(session_id: &str) -> bool {
    let sid = session_id.trim();
    !sid.is_empty()
        && sid.len() <= 128
        && sid.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && !sid.contains("..")
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn has_unquoted_shell_control_ops(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 || b == b'\n' || b == b'\r' {
            return true;
        }
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single {
            if b == b'`' || (b == b'$' && bytes.get(i + 1) == Some(&b'(')) {
                return true;
            }
            if !in_double && matches!(b, b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')') {
                return true;
            }
        }
        i += 1;
    }
    in_single || in_double || escaped
}

/// Append `--resume <session_id>` cleanly for warm `claude` / `gemini` (or `agy`) CLI sessions.
pub fn append_resume_hint_to_cmd(cmd: &str, session_id: &str) -> String {
    let trimmed_cmd = cmd.trim();
    let sid = session_id.trim();
    if trimmed_cmd.is_empty()
        || !is_safe_agent_session_id(sid)
        || trimmed_cmd.contains("--resume")
        || has_unquoted_shell_control_ops(trimmed_cmd)
    {
        return cmd.to_string();
    }
    let first_tok = trimmed_cmd.split_whitespace().next().unwrap_or("");
    if first_tok.contains('=') || first_tok.contains('\'') || first_tok.contains('"') {
        return cmd.to_string();
    }
    let bin_name = Path::new(first_tok)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first_tok)
        .to_ascii_lowercase();
    if matches!(bin_name.as_str(), "claude" | "gemini" | "agy") {
        format!("{trimmed_cmd} --resume {sid}")
    } else {
        cmd.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_resume_hint_blocks_flag_injection_dotdot_and_compound_shells() {
        // Negative: leading dash / flag injection must never be appended.
        for bad_sid in [
            "--dangerously-skip-permissions",
            "-p",
            "../escape",
            "sess..id",
            ".hidden",
            "_leading",
            ":colon",
            "sess id",
            "sess;id",
        ] {
            assert_eq!(
                append_resume_hint_to_cmd("claude -p \"fix\" --output-format json", bad_sid),
                "claude -p \"fix\" --output-format json",
                "bad session_id `{bad_sid}` must not be appended"
            );
            assert!(!is_safe_agent_session_id(bad_sid));
        }

        // Negative: compound shell commands must not receive appended `--resume`.
        for compound in [
            "claude -p \"fix\" && echo done",
            "claude -p \"fix\"; rm -rf /tmp/x",
            "claude -p \"fix\" | tee out.log",
            "claude -p \"$(id)\"",
            "claude -p \"fix\" > out.txt",
        ] {
            assert_eq!(
                append_resume_hint_to_cmd(compound, "sess-abc-42"),
                compound,
                "compound shell `{compound}` must skip --resume injection"
            );
        }

        // Positive: valid alphanumeric session IDs append cleanly to simple claude/gemini/agy commands.
        assert_eq!(
            append_resume_hint_to_cmd("claude -p \"fix lint\" --output-format json", "sess-abc_42.1:ok"),
            "claude -p \"fix lint\" --output-format json --resume sess-abc_42.1:ok"
        );
        assert_eq!(
            append_resume_hint_to_cmd("/usr/local/bin/agy -p \"fix (a && b)\"", "a1b2c3"),
            "/usr/local/bin/agy -p \"fix (a && b)\" --resume a1b2c3"
        );
    }

    #[test]
    fn checkpoint_load_rejects_leading_dash_agent_session_id() {
        let dir = std::env::temp_dir().join(format!(
            "cortex_ckpt_flag_inj_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let bad_cp = OrchestrateResumeCheckpoint {
            trace_id: "trace-flag-inj-1".to_string(),
            task_base_oid: "0123456789abcdef".to_string(),
            runner: "srt".to_string(),
            agent: None,
            attempt: 1,
            last_feedback: String::new(),
            last_tree_oid: None,
            agent_session_id: Some("--dangerously-skip-permissions".to_string()),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };
        bad_cp.save_nofollow(&run_dir).unwrap();
        let err = OrchestrateResumeCheckpoint::load_nofollow(&run_dir, "trace-flag-inj-1")
            .expect_err("leading-dash agent_session_id must fail closed");
        assert_eq!(err.0, POLICY_TAMPER_DETECTED);

        let good_cp = OrchestrateResumeCheckpoint {
            agent_session_id: Some("sess-valid-123".to_string()),
            ..bad_cp
        };
        good_cp.save_nofollow(&run_dir).unwrap();
        let loaded = OrchestrateResumeCheckpoint::load_nofollow(&run_dir, "trace-flag-inj-1")
            .expect("valid alphanumeric agent_session_id must load");
        assert_eq!(loaded.agent_session_id.as_deref(), Some("sess-valid-123"));

        let _ = fs::remove_dir_all(&dir);
    }
}
