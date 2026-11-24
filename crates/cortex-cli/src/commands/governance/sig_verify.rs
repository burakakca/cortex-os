//! Ed25519 SSHSIG signing and `MaintainersRegistry` verification for M-of-N HITL approvals (`#4`).

#![forbid(unsafe_code)]

use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::exit_codes::CanonicalExitCode;
use cortex_core::maintainers::{
    create_private_sshsig_tmp_dir, parse_canonical_ssh_pubkey, trusted_ssh_keygen_command,
    MaintainerEntry, MaintainersRegistry,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

pub const CORTEX_HITL_APPROVE_NAMESPACE: &str = "cortex-hitl-approve-v1";
pub const MAINTAINER_SSHSIG_CHANNEL: &str = "maintainer_sshsig";

struct ScopedVerifyDir(PathBuf);

impl Drop for ScopedVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Canonical signing payload bound to `(mutation_id, target_uid, target_rev_seq, action)`.
pub fn canonical_hitl_approve_payload(
    mutation_id: &str,
    target_uid: &str,
    target_rev_seq: i64,
    action: &str,
) -> String {
    format!(
        "{CORTEX_HITL_APPROVE_NAMESPACE}\n{mutation_id}\n{target_uid}\n{target_rev_seq}\n{action}"
    )
}

/// Sign `payload` using an Ed25519/ECDSA SSH private key via `ssh-keygen -Y sign` (`O_NOFOLLOW`).
pub fn sign_hitl_approval_ssh_keygen(
    privkey_path: &Path,
    payload: &str,
) -> Result<String, (ExitCode, String)> {
    let meta = fs::symlink_metadata(privkey_path).map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("cannot inspect signing key `{}`: {e}", privkey_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink/non-regular signing key `{}`",
                privkey_path.display()
            ),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(privkey_path)
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: failed opening `{}`: {e}", privkey_path.display()),
            )
        })?;
    drop(f);

    let mut keygen = trusted_ssh_keygen_command().map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!("POLICY_TAMPER_DETECTED: no trusted system `ssh-keygen`: {e}"),
        )
    })?;
    let mut child = keygen
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", CORTEX_HITL_APPROVE_NAMESPACE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                format!("failed spawning `ssh-keygen`: {e}"),
            )
        })?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("`ssh-keygen -Y sign` failed: {e}"),
        )
    })?;
    if !out.status.success() {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: `ssh-keygen -Y sign` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("invalid UTF-8 signature output: {e}"),
            )
        })
}

/// Resolve optional `--sig <sshsig_or_path>` or `--sign-key <key_path>` into raw armored SSHSIG text.
pub fn resolve_sig_material(
    sig_arg: Option<&str>,
    sign_key_arg: Option<&Path>,
    payload: &str,
) -> Result<Option<String>, (ExitCode, String)> {
    if sig_arg.is_some() && sign_key_arg.is_some() {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            "cortex approve: pass either `--sig` or `--sign-key`, not both".to_string(),
        ));
    }
    if let Some(key_path) = sign_key_arg {
        return sign_hitl_approval_ssh_keygen(key_path, payload).map(Some);
    }
    let Some(raw) = sig_arg.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.contains("-----BEGIN SSH SIGNATURE-----") || raw.starts_with("sshsig:") {
        return Ok(Some(raw.to_string()));
    }
    read_nofollow_utf8_with_tamper_code(Path::new(raw), 64 * 1024).map(Some)
}

/// Verify an armored SSHSIG over `payload` against active (non-revoked at trusted UTC `now_iso`)
/// maintainers in `registry`, returning `Some((maintainer_id, normalized_pem))` on match.
pub fn verify_hitl_approval_sshsig(
    registry: &MaintainersRegistry,
    payload: &str,
    raw_sig: &str,
    reviewer_hint: Option<&str>,
    now_iso: &str,
) -> Option<(String, String)> {
    let trimmed = raw_sig.trim();
    let (embedded_id, raw_pem) = if let Some(rest) = trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, trimmed)
    };
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let hint = reviewer_hint.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(emb), Some(h)) = (embedded_id, hint)
        && emb != h
    {
        return None;
    }
    let effective_hint = embedded_id.or(hint);

    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(now_iso) || effective_hint.is_some_and(|h| m.id != h) {
                return None;
            }
            let (kt, kb) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, kt, kb))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let tmp_dir = create_private_sshsig_tmp_dir("cx_hitl_sig").ok()?;
    let _guard = ScopedVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("approve.sig");
    let mut allowed_body = String::new();
    for (m, kt, kb) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{CORTEX_HITL_APPROVE_NAMESPACE}\" {kt} {kb}\n",
            m.id
        ));
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&allowed_path)
        .and_then(|mut f| f.write_all(allowed_body.as_bytes()))
        .ok()?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&sig_path)
        .and_then(|mut f| {
            f.write_all(normalized_pem.as_bytes())?;
            f.write_all(b"\n")
        })
        .ok()?;

    for (m, _, _) in candidates {
        let Ok(mut keygen) = trusted_ssh_keygen_command() else {
            return None;
        };
        let Ok(mut child) = keygen
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args(["-I", &m.id, "-n", CORTEX_HITL_APPROVE_NAMESPACE, "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if child.wait().map(|st| st.success()).unwrap_or(false) {
            return Some((m.id.clone(), normalized_pem));
        }
    }
    None
}
