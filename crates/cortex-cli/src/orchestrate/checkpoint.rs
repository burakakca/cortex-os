//! Atomic `0600` `O_NOFOLLOW` `--resume` Checkpoint Persistence & Validation (`02-P2`, `#64`).

#![forbid(unsafe_code)]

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
        Ok(ckpt)
    }
}

/// Append `--resume <session_id>` cleanly for warm `claude` / `gemini` (or `agy`) CLI sessions.
pub fn append_resume_hint_to_cmd(cmd: &str, session_id: &str) -> String {
    let trimmed_cmd = cmd.trim();
    let sid = session_id.trim();
    if trimmed_cmd.is_empty()
        || sid.is_empty()
        || sid.len() > 128
        || sid
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')))
        || trimmed_cmd.contains("--resume")
    {
        return cmd.to_string();
    }
    let first_tok = trimmed_cmd.split_whitespace().next().unwrap_or("");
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
