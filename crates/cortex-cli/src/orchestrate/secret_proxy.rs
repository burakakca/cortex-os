//! `cortex orchestrate` Secret-Free Environment Proxy (`F9`) and `--resume` Checkpoint (`02-P2`).
//!
//! - [`SecretEnvSanitizer`]: strips API keys/tokens/credentials from subagent child environments
//!   while capturing non-trivial secret literals (`len >= 6`) strictly in memory for output redaction.
//! - [`OrchestrateResumeCheckpoint`]: atomic `0600` `O_NOFOLLOW` checkpoint persistence under
//!   `<cortex_home>/run/` plus warm `--resume <session_id>` command hint formatting.

#![forbid(unsafe_code)]

use super::sandbox_srt::{ensure_private_run_dir_0700, read_regular_nofollow_utf8};
use crate::exit_codes::{CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use crate::harnesses::io_safe::HARNESS_O_NOFOLLOW;
use crate::ipc::current_euid;
use crate::xml_envelope::generate_csprng_nonce_128;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED_SECRET]";
const MIN_CAPTURED_SECRET_LEN: usize = 6;
const MAX_CHECKPOINT_BYTES: u64 = 256 * 1024;

const EXACT_SECRET_KEYS: &[&str] = &[
    "DATABASE_URL",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
];

const SECRET_SUFFIXES: &[&str] = &[
    "_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_CREDENTIAL",
];

const SECRET_PREFIXES: &[&str] = &["AWS_SECRET", "AWS_SESSION_TOKEN"];

const SAFE_SYSTEM_KEYS: &[&str] = &["PATH", "HOME", "TERM", "LANG", "LC_ALL", "USER", "SHELL", "TMPDIR", "TZ"];

#[derive(Debug, Clone, Default)]
pub struct SecretEnvSanitizer {
    pub vars_to_remove: Vec<String>,
    pub allowed_keys: Vec<String>,
    captured_secrets: Vec<String>,
}

impl SecretEnvSanitizer {
    fn is_secret_key(upper_key: &str) -> bool {
        if SAFE_SYSTEM_KEYS.contains(&upper_key) {
            return false;
        }
        if EXACT_SECRET_KEYS.contains(&upper_key)
            || SECRET_PREFIXES.iter().any(|p| upper_key.starts_with(p))
            || SECRET_SUFFIXES.iter().any(|s| upper_key.ends_with(s))
        {
            return true;
        }
        false
    }

    /// Inspect `env_pairs` and identify secret environment keys to strip (`vars_to_remove`)
    /// plus non-trivial secret literals (`len >= 6`, trimmed) for in-memory output redaction.
    /// Explicitly allowed keys (`allow_keys`) and safe `CORTEX_*` system variables (excluding
    /// `CORTEX_RELAY_TOKEN` and other `*_TOKEN`/`*_KEY`/`*_SECRET` vars) are preserved.
    pub fn capture_and_filter_env<I, K, V>(env_pairs: I, allow_keys: &[String]) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let allow_set: BTreeSet<&str> = allow_keys.iter().map(String::as_str).collect();
        let mut vars_to_remove = BTreeSet::new();
        let mut secrets_set = BTreeSet::new();

        for (k_raw, v_raw) in env_pairs {
            let key = k_raw.as_ref().trim();
            if key.is_empty() || allow_set.contains(key) {
                continue;
            }
            let upper = key.to_ascii_uppercase();
            if upper.starts_with("CORTEX_") && !Self::is_secret_key(&upper) {
                continue;
            }
            if Self::is_secret_key(&upper) {
                vars_to_remove.insert(key.to_string());
                let trimmed_val = v_raw.as_ref().trim();
                if trimmed_val.len() >= MIN_CAPTURED_SECRET_LEN {
                    secrets_set.insert(trimmed_val.to_string());
                }
            }
        }

        let mut captured_secrets: Vec<String> = secrets_set.into_iter().collect();
        // Redact longest secret literals first so shorter substrings never split longer tokens.
        captured_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self {
            vars_to_remove: vars_to_remove.into_iter().collect(),
            allowed_keys: allow_keys.to_vec(),
            captured_secrets,
        }
    }

    /// Capture and filter directly from the current process environment (`std::env::vars()`).
    pub fn from_process_env(allow_keys: &[String]) -> Self {
        Self::capture_and_filter_env(std::env::vars(), allow_keys)
    }

    pub fn captured_secret_count(&self) -> usize {
        self.captured_secrets.len()
    }

    /// Remove all flagged secret environment variables from a child [`Command`].
    pub fn apply_to_command(&self, cmd: &mut Command) {
        for key in &self.vars_to_remove {
            cmd.env_remove(key);
        }
    }

    /// Replace every captured secret literal in `text` with `[REDACTED_SECRET]`.
    pub fn redact_secrets_in_text(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.captured_secrets {
            if !secret.is_empty() && out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED_SECRET_PLACEHOLDER);
            }
        }
        out
    }
}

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

fn validate_safe_trace_id(trace_id: &str) -> Result<&str, (u8, String)> {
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
                format!("POLICY_TAMPER_DETECTED: unsafe checkpoint `{}`", final_path.display()),
            ));
        }
        Ok(final_path)
    }

    /// Load and validate a `0600` `O_NOFOLLOW` checkpoint from `run_dir`.
    pub fn load_nofollow(run_dir: &Path, trace_id: &str) -> Result<Self, (u8, String)> {
        let euid = current_euid();
        match fs::symlink_metadata(run_dir) {
            Err(e) => {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("run_dir `{}` unavailable: {e}", run_dir.display()),
                ));
            }
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() || m.uid() != euid => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: unsafe run_dir `{}`", run_dir.display()),
                ));
            }
            Ok(_) => {}
        }

        let path = checkpoint_path(run_dir, trace_id)?;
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
        serde_json::from_str::<Self>(&raw).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid resume checkpoint `{}`: {e}", path.display()),
            )
        })
    }
}

/// Append `--resume <session_id>` cleanly for warm `claude` / `gemini` (or `agy`) CLI sessions.
pub fn append_resume_hint_to_cmd(cmd: &str, session_id: &str) -> String {
    let trimmed_cmd = cmd.trim();
    let sid = session_id.trim();
    if trimmed_cmd.is_empty()
        || sid.is_empty()
        || sid.len() > 128
        || sid.bytes().any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')))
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
