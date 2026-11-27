//! Ed25519 SSHSIG signing and `MaintainersRegistry` verification for M-of-N HITL approvals (`#4`).

#![forbid(unsafe_code)]

use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::exit_codes::CanonicalExitCode;
use cortex_core::db::HitlApprovalRecord;
use cortex_core::maintainers::{
    create_private_sshsig_tmp_dir, parse_canonical_ssh_pubkey, sign_hitl_reject_sshsig,
    trusted_ssh_keygen_command, verify_hitl_reject_sshsig, DecisionScopeTarget,
    EffectiveApprovalPolicy, MaintainerEntry, MaintainersRegistry,
};
use cortex_core::path_globs::extract_path_globs_from_text;
use cortex_core::relay_sync::compute_node_content_blake3;
use cortex_core::{EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

/// Strict ceiling (`10 s`) on any `ssh-keygen` child process spawned for HITL signing or verification (`M6`).
pub const SSH_KEYGEN_TIMEOUT: Duration = Duration::from_secs(10);

fn wait_child_output_with_timeout(
    mut child: Child,
    timeout: Duration,
    label: &str,
) -> Result<Output, String> {
    let stdout_handle = child.stdout.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!(
                        "{label} timed out after {}ms and was terminated",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("{label} wait failed: {e}"));
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn wait_child_status_with_timeout(
    child: &mut Child,
    timeout: Duration,
    label: &str,
) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {}ms and was terminated",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} wait failed: {e}"));
            }
        }
    }
}

pub const CORTEX_HITL_APPROVE_NAMESPACE: &str = "cortex-hitl-approve-v1";
pub const CORTEX_HITL_DECIDE_NAMESPACE: &str = "cortex-hitl-decide-v1";
pub const MAINTAINER_SSHSIG_CHANNEL: &str = "maintainer_sshsig";
pub const MAINTAINER_VETO_SSHSIG_CHANNEL: &str = "maintainer_veto_sshsig";
pub const WEBAUTHN_VERIFIED_CHANNEL: &str = "webauthn_verified";
pub const WEBAUTHN_VETO_CHANNEL: &str = "webauthn_veto";

/// Owned scope/risk metadata derived from a `NodeRecord` or direct decision arguments
/// for passing into [`MaintainersRegistry::evaluate_effective_policy`] and
/// [`MaintainersRegistry::evaluate_decision_signatures`] (`ADR-0004`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedDecisionScopeTarget {
    pub path_globs: Vec<String>,
    pub risk_tags: Vec<String>,
    pub is_high_risk: bool,
    pub is_constitutional: bool,
}

impl OwnedDecisionScopeTarget {
    pub fn from_node(node: &NodeRecord) -> Self {
        Self::from_raw(
            &node.body,
            node.reversibility,
            node.node_type,
            node.epistemic_status,
        )
    }

    pub fn from_raw(
        body: &str,
        reversibility: Reversibility,
        node_type: NodeType,
        epistemic_status: EpistemicStatus,
    ) -> Self {
        let is_constitutional =
            epistemic_status == EpistemicStatus::Constitutional || node_type == NodeType::Axiom;
        let is_high_risk = reversibility == Reversibility::OneWayDoor
            || node_type == NodeType::Axiom
            || is_constitutional;
        Self {
            path_globs: extract_path_globs_from_text(body),
            risk_tags: extract_risk_tags_from_text(body),
            is_high_risk,
            is_constitutional,
        }
    }

    pub fn as_target(&self) -> DecisionScopeTarget<'_> {
        DecisionScopeTarget {
            path_globs: &self.path_globs,
            risk_tags: &self.risk_tags,
            is_high_risk: self.is_high_risk,
            is_constitutional: self.is_constitutional,
        }
    }
}

fn clean_yaml_list_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if unquoted.is_empty() || matches!(unquoted, "null" | "~" | "[]" | "{}") {
        None
    } else {
        Some(unquoted.to_string())
    }
}

fn push_unique_token(out: &mut Vec<String>, candidate: &str) {
    if let Some(clean) = clean_yaml_list_token(candidate)
        && !out.iter().any(|existing| existing.eq_ignore_ascii_case(&clean))
    {
        out.push(clean);
    }
}

fn strip_unquoted_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return &line[..idx];
        }
    }
    line
}

fn parse_inline_yaml_bracket_list(raw_bracketed: &str, out: &mut Vec<String>) {
    let Some(inner) = raw_bracketed
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return;
    };
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    for ch in inner.chars() {
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            current.push(ch);
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
            current.push(ch);
        } else if ch == '"' {
            in_double = true;
            current.push(ch);
        } else if ch == '\'' {
            in_single = true;
            current.push(ch);
        } else if ch == ',' {
            push_unique_token(out, &current);
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if !current.trim().is_empty() {
        push_unique_token(out, &current);
    }
}

/// Extract explicit `risk_tags` declared in node body text (inline `risk_tags: [security, auth]`
/// or YAML bullet lists `risk_tags:\n  - security`) for `ADR-0004` policy matching.
pub fn extract_risk_tags_from_text(body: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let lines: Vec<&str> = body.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let raw_line = lines[idx];
        let uncommented = strip_unquoted_yaml_comment(raw_line);
        let trimmed = uncommented.trim();
        let line_indent = raw_line.chars().take_while(|&c| c == ' ' || c == '\t').count();
        let key_target = trimmed
            .strip_prefix("- ")
            .map(str::trim)
            .unwrap_or(trimmed);

        if let Some(after_key) = key_target.strip_prefix("risk_tags:") {
            let val = after_key.trim();
            if val.starts_with('[') && val.ends_with(']') {
                parse_inline_yaml_bracket_list(val, &mut tags);
                idx += 1;
                continue;
            } else if !val.is_empty() {
                push_unique_token(&mut tags, val);
                idx += 1;
                continue;
            }
            idx += 1;
            while idx < lines.len() {
                let next_raw = lines[idx];
                let next_trimmed = strip_unquoted_yaml_comment(next_raw).trim();
                if next_trimmed.is_empty() {
                    idx += 1;
                    continue;
                }
                if next_trimmed == "---" || next_trimmed == "..." {
                    break;
                }
                let next_indent = next_raw
                    .chars()
                    .take_while(|&c| c == ' ' || c == '\t')
                    .count();
                if let Some(bullet_val) = next_trimmed.strip_prefix('-')
                    && next_indent >= line_indent
                    && (bullet_val.is_empty() || bullet_val.starts_with(char::is_whitespace))
                {
                    push_unique_token(&mut tags, bullet_val.trim());
                    idx += 1;
                    continue;
                }
                break;
            }
            continue;
        }
        idx += 1;
    }

    tags
}

/// Canonical 64-hex BLAKE3 content digest of a `NodeRecord` used to bind `cortex-hitl-reject-v1`
/// veto signatures (`ADR-0004`).
pub fn hitl_node_content_blake3(node: &NodeRecord) -> String {
    compute_node_content_blake3(node)
}

/// Partition `hitl_approvals` rows into cryptographic `(approvers, vetoers)` reviewer IDs.
/// Unsigned channels (such as `tty_pin_verified`) are intentionally ignored.
pub fn partition_hitl_approval_rows(rows: &[HitlApprovalRecord]) -> (Vec<String>, Vec<String>) {
    let mut approvers = Vec::new();
    let mut vetoers = Vec::new();
    for row in rows {
        match row.channel.as_str() {
            MAINTAINER_SSHSIG_CHANNEL | WEBAUTHN_VERIFIED_CHANNEL => {
                approvers.push(row.reviewer_id.clone());
            }
            MAINTAINER_VETO_SSHSIG_CHANNEL | WEBAUTHN_VETO_CHANNEL => {
                vetoers.push(row.reviewer_id.clone());
            }
            _ => {}
        }
    }
    (approvers, vetoers)
}

/// Return `true` iff `maintainer_id` is authorized to execute a signed HITL rejection/veto
/// under `policy`: requires membership in `eligible_vetoer_ids` whenever `veto_roles` is
/// non-empty, or any active scope-eligible maintainer (`eligible_maintainer_ids`) when no
/// matching policy specifies `veto_roles` (`ADR-0004`).
pub fn is_authorized_vetoer(policy: &EffectiveApprovalPolicy, maintainer_id: &str) -> bool {
    let id = maintainer_id.trim();
    if id.is_empty() {
        return false;
    }
    if policy.veto_roles.is_empty() {
        policy.eligible_maintainer_ids.contains(id)
    } else {
        policy.eligible_vetoer_ids.contains(id)
    }
}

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

/// Domain-separated canonical signing payload for direct `cortex decide` (`cortex-hitl-decide-v1`).
pub fn canonical_hitl_decide_payload(
    uid_opt: Option<&str>,
    namespace: &str,
    title: &str,
    body: &str,
    reversibility: Reversibility,
    sensitivity: Sensitivity,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-hitl-decide-content-v1\0");
    for field in [title, body, reversibility.as_str(), sensitivity.as_str()] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    let content_blake3 = h.finalize().to_hex().to_string();
    format!(
        "{CORTEX_HITL_DECIDE_NAMESPACE}\nuid:{}\nnamespace:{}\ncontent_blake3:{content_blake3}\n",
        uid_opt.map(str::trim).unwrap_or(""),
        namespace.trim(),
    )
}

fn sign_hitl_sshsig_in_namespace(
    privkey_path: &Path,
    namespace: &str,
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
        .args(["-n", namespace])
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
    let out = wait_child_output_with_timeout(child, SSH_KEYGEN_TIMEOUT, "`ssh-keygen -Y sign`")
        .map_err(|msg| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: {msg}"),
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

/// Sign `payload` using an Ed25519/ECDSA SSH private key via `ssh-keygen -Y sign` (`O_NOFOLLOW`).
pub fn sign_hitl_approval_ssh_keygen(
    privkey_path: &Path,
    payload: &str,
) -> Result<String, (ExitCode, String)> {
    sign_hitl_sshsig_in_namespace(privkey_path, CORTEX_HITL_APPROVE_NAMESPACE, payload)
}

/// Sign a direct `cortex decide` payload under `cortex-hitl-decide-v1` via `ssh-keygen -Y sign` (`O_NOFOLLOW`).
pub fn sign_hitl_decide_ssh_keygen(
    privkey_path: &Path,
    payload: &str,
) -> Result<String, (ExitCode, String)> {
    sign_hitl_sshsig_in_namespace(privkey_path, CORTEX_HITL_DECIDE_NAMESPACE, payload)
}

fn resolve_inline_or_file_sig(
    sig_arg: Option<&str>,
    sig_file_arg: Option<&Path>,
) -> Result<Option<String>, (ExitCode, String)> {
    if let Some(path) = sig_file_arg {
        return read_nofollow_utf8_with_tamper_code(path, 64 * 1024).map(Some);
    }
    let Some(raw) = sig_arg.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.contains("-----BEGIN SSH SIGNATURE-----") || raw.starts_with("sshsig:") {
        return Ok(Some(raw.to_string()));
    }
    read_nofollow_utf8_with_tamper_code(Path::new(raw), 64 * 1024).map(Some)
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
    resolve_inline_or_file_sig(sig_arg, None)
}

/// Resolve optional `--sig`, `--sig-file`, or `--sign-key` into raw armored SSHSIG text for
/// direct `cortex decide` (`cortex-hitl-decide-v1`).
pub fn resolve_decide_sig_material(
    sig_arg: Option<&str>,
    sig_file_arg: Option<&Path>,
    sign_key_arg: Option<&Path>,
    payload: &str,
) -> Result<Option<String>, (ExitCode, String)> {
    let provided = usize::from(sig_arg.map(str::trim).is_some_and(|s| !s.is_empty()))
        + usize::from(sig_file_arg.is_some())
        + usize::from(sign_key_arg.is_some());
    if provided > 1 {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            "cortex decide: pass at most one of `--sig`, `--sig-file`, or `--sign-key`".to_string(),
        ));
    }
    if let Some(key_path) = sign_key_arg {
        return sign_hitl_decide_ssh_keygen(key_path, payload).map(Some);
    }
    resolve_inline_or_file_sig(sig_arg, sig_file_arg)
}

/// Resolve optional `--sig`, `--sig-file`, or `--sign-key` into raw armored SSHSIG text for
/// domain-separated HITL rejection/veto (`cortex-hitl-reject-v1`, `ADR-0004`).
pub fn resolve_hitl_reject_sig_material(
    sig_arg: Option<&str>,
    sig_file_arg: Option<&Path>,
    sign_key_arg: Option<&Path>,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
) -> Result<Option<String>, (ExitCode, String)> {
    let provided = usize::from(sig_arg.map(str::trim).is_some_and(|s| !s.is_empty()))
        + usize::from(sig_file_arg.is_some())
        + usize::from(sign_key_arg.is_some());
    if provided > 1 {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            "cortex reject: pass at most one of `--sig`, `--sig-file`, or `--sign-key`".to_string(),
        ));
    }
    if let Some(key_path) = sign_key_arg {
        let meta = fs::symlink_metadata(key_path).map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                format!("cannot inspect signing key `{}`: {e}", key_path.display()),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink/non-regular signing key `{}`",
                    key_path.display()
                ),
            ));
        }
        return sign_hitl_reject_sshsig(
            key_path,
            mutation_id,
            target_uid,
            content_blake3,
            reviewer_id,
        )
        .map(Some)
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: `cortex-hitl-reject-v1` signing failed: {e}"),
            )
        });
    }
    resolve_inline_or_file_sig(sig_arg, sig_file_arg)
}

/// Extract an optional embedded signer ID from `"sshsig:<id>:<pem>"`.
pub fn extract_embedded_sshsig_signer(raw_sig: &str) -> Option<&str> {
    raw_sig
        .trim()
        .strip_prefix("sshsig:")
        .and_then(|rest| rest.split_once(':'))
        .map(|(id, _)| id.trim())
        .filter(|s| !s.is_empty())
}

/// Normalize raw SSHSIG text (stripping optional `"sshsig:<id>:"` prefix and unescaping `\n`).
pub fn normalize_sshsig_pem(raw_sig: &str) -> Option<String> {
    let trimmed = raw_sig.trim();
    let raw_pem = if let Some(rest) = trimmed.strip_prefix("sshsig:") {
        rest.split_once(':')?.1.trim()
    } else {
        trimmed
    };
    let normalized = raw_pem.replace("\\n", "\n");
    normalized
        .contains("-----BEGIN SSH SIGNATURE-----")
        .then_some(normalized)
}

/// Verify a domain-separated `cortex-hitl-reject-v1` SSHSIG via `cortex_core::verify_hitl_reject_sshsig`,
/// returning `Some((verified_maintainer_id, normalized_pem))` on match.
pub fn verify_hitl_reject_sshsig_material(
    registry: &MaintainersRegistry,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
    raw_sig: &str,
    now_iso: &str,
) -> Option<(String, String)> {
    let normalized_pem = normalize_sshsig_pem(raw_sig)?;
    let verified_id = verify_hitl_reject_sshsig(
        registry,
        mutation_id,
        target_uid,
        content_blake3,
        reviewer_id,
        raw_sig,
        now_iso,
    )?;
    Some((verified_id, normalized_pem))
}

fn verify_hitl_sshsig_in_namespace(
    registry: &MaintainersRegistry,
    namespace: &str,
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
    let sig_path = tmp_dir.join("hitl.sig");
    let mut allowed_body = String::new();
    for (m, kt, kb) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{namespace}\" {kt} {kb}\n",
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
            .args(["-I", &m.id, "-n", namespace, "-s"])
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
        if wait_child_status_with_timeout(&mut child, SSH_KEYGEN_TIMEOUT, "`ssh-keygen -Y verify`")
            .map(|st| st.success())
            .unwrap_or(false)
        {
            return Some((m.id.clone(), normalized_pem));
        }
    }
    None
}

/// Verify an armored SSHSIG over `payload` in an explicit domain-separated `namespace` against
/// active (non-revoked at trusted UTC `now_iso`) maintainers in `registry`.
pub(crate) fn verify_sshsig_in_namespace(
    registry: &MaintainersRegistry,
    namespace: &str,
    payload: &str,
    raw_sig: &str,
    reviewer_hint: Option<&str>,
    now_iso: &str,
) -> Option<(String, String)> {
    verify_hitl_sshsig_in_namespace(registry, namespace, payload, raw_sig, reviewer_hint, now_iso)
}

/// Sign `payload` using an Ed25519/ECDSA SSH private key in an explicit domain-separated
/// `namespace` via `ssh-keygen -Y sign` (`O_NOFOLLOW`, bounded by [`SSH_KEYGEN_TIMEOUT`]).
#[cfg(test)]
pub(crate) fn sign_sshsig_in_namespace_for_test(
    privkey_path: &Path,
    namespace: &str,
    payload: &str,
) -> Result<String, (ExitCode, String)> {
    sign_hitl_sshsig_in_namespace(privkey_path, namespace, payload)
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
    verify_hitl_sshsig_in_namespace(
        registry,
        CORTEX_HITL_APPROVE_NAMESPACE,
        payload,
        raw_sig,
        reviewer_hint,
        now_iso,
    )
}

/// Verify a domain-separated `cortex-hitl-decide-v1` SSHSIG over `payload` against active
/// maintainers in `registry` at trusted UTC `now_iso`.
pub fn verify_hitl_decide_sshsig(
    registry: &MaintainersRegistry,
    payload: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    now_iso: &str,
) -> Option<(String, String)> {
    verify_hitl_sshsig_in_namespace(
        registry,
        CORTEX_HITL_DECIDE_NAMESPACE,
        payload,
        raw_sig,
        signer_hint,
        now_iso,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn gen_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        let pub_s = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pub_s)
    }

    #[test]
    fn extracts_inline_and_bullet_risk_tags_and_partitions_channels() {
        let body = "path_globs: [crates/auth/**]\nrisk_tags:\n  - security\n  - \"Privacy\"\n  - security # dup\nBody text.";
        assert_eq!(
            extract_risk_tags_from_text(body),
            vec!["security".to_string(), "Privacy".to_string()]
        );
        let inline = "risk_tags: [security, one_way_door]\n";
        assert_eq!(
            extract_risk_tags_from_text(inline),
            vec!["security".to_string(), "one_way_door".to_string()]
        );

        let rows = vec![
            HitlApprovalRecord {
                id: 1,
                mutation_id: "M1".into(),
                reviewer_id: "local_human_tty".into(),
                channel: "tty_pin_verified".into(),
                signature: None,
                approved_at: "2026-11-26T10:00:00Z".into(),
            },
            HitlApprovalRecord {
                id: 2,
                mutation_id: "M1".into(),
                reviewer_id: "alice".into(),
                channel: MAINTAINER_SSHSIG_CHANNEL.into(),
                signature: Some("sig".into()),
                approved_at: "2026-11-26T10:01:00Z".into(),
            },
            HitlApprovalRecord {
                id: 3,
                mutation_id: "M1".into(),
                reviewer_id: "bob".into(),
                channel: WEBAUTHN_VERIFIED_CHANNEL.into(),
                signature: Some("sig".into()),
                approved_at: "2026-11-26T10:02:00Z".into(),
            },
            HitlApprovalRecord {
                id: 4,
                mutation_id: "M1".into(),
                reviewer_id: "sec-lead".into(),
                channel: MAINTAINER_VETO_SSHSIG_CHANNEL.into(),
                signature: Some("sig".into()),
                approved_at: "2026-11-26T10:03:00Z".into(),
            },
            HitlApprovalRecord {
                id: 5,
                mutation_id: "M1".into(),
                reviewer_id: "arch-lead".into(),
                channel: WEBAUTHN_VETO_CHANNEL.into(),
                signature: Some("sig".into()),
                approved_at: "2026-11-26T10:04:00Z".into(),
            },
        ];
        let (approvers, vetoers) = partition_hitl_approval_rows(&rows);
        assert_eq!(approvers, vec!["alice".to_string(), "bob".to_string()]);
        assert_eq!(vetoers, vec!["sec-lead".to_string(), "arch-lead".to_string()]);
    }

    #[test]
    fn domain_separates_approve_decide_and_reject_sshsig_namespaces() {
        let dir = create_private_sshsig_tmp_dir("cx_sig_domsep").expect("tmp dir");
        let _guard = ScopedVerifyDir(dir.clone());
        let (priv_a, pub_a) = gen_ed25519(&dir, "alice");
        let reg = MaintainersRegistry::from_toml_str(&format!(
            "version = \"1\"\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{pub_a}\"\n"
        ))
        .expect("parse registry");
        let now = "2026-11-26T12:00:00Z";
        let digest = blake3::hash(b"node-content").to_hex().to_string();

        let approve_payload = canonical_hitl_approve_payload("MUT-1", "ADR-1", 1, "PROMOTE_TEACH_RULE");
        let approve_sig = sign_hitl_approval_ssh_keygen(&priv_a, &approve_payload).expect("sign approve");
        assert!(verify_hitl_approval_sshsig(&reg, &approve_payload, &approve_sig, Some("alice"), now).is_some());
        assert!(
            verify_hitl_decide_sshsig(&reg, &approve_payload, &approve_sig, Some("alice"), now).is_none(),
            "approve signature must NEVER verify under decide namespace"
        );
        assert!(
            verify_hitl_reject_sshsig_material(&reg, "MUT-1", "ADR-1", &digest, "alice", &approve_sig, now).is_none(),
            "approve signature must NEVER verify under cortex-hitl-reject-v1"
        );

        let decide_payload = canonical_hitl_decide_payload(
            Some("ADR-1"),
            "proj:demo",
            "Title",
            "Body",
            Reversibility::TwoWayDoor,
            Sensitivity::LocalOnly,
        );
        let decide_sig = sign_hitl_decide_ssh_keygen(&priv_a, &decide_payload).expect("sign decide");
        assert!(verify_hitl_decide_sshsig(&reg, &decide_payload, &decide_sig, Some("alice"), now).is_some());
        assert!(
            verify_hitl_approval_sshsig(&reg, &decide_payload, &decide_sig, Some("alice"), now).is_none(),
            "decide signature must NEVER verify under approve namespace"
        );

        let reject_sig = sign_hitl_reject_sshsig(&priv_a, "MUT-1", "ADR-1", &digest, "alice")
            .expect("sign reject");
        assert!(
            verify_hitl_reject_sshsig_material(&reg, "MUT-1", "ADR-1", &digest, "alice", &reject_sig, now).is_some()
        );
        assert!(
            verify_hitl_approval_sshsig(&reg, &approve_payload, &reject_sig, Some("alice"), now).is_none(),
            "reject signature must NEVER verify under approve namespace"
        );
    }

    #[test]
    fn m6_axiom_node_type_is_constitutional_and_child_timeout_kills_hung_process() {
        let axiom_scope = OwnedDecisionScopeTarget::from_raw(
            "Axiom statement",
            Reversibility::TwoWayDoor,
            NodeType::Axiom,
            EpistemicStatus::HumanVerified,
        );
        assert!(
            axiom_scope.is_constitutional,
            "NodeType::Axiom must set is_constitutional = true"
        );
        assert!(axiom_scope.is_high_risk);

        let started = Instant::now();
        let child = Command::new("sleep")
            .arg("5")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sleep");
        let err = wait_child_output_with_timeout(child, Duration::from_millis(60), "sleep-test")
            .expect_err("hung child must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hung child should be killed promptly, took {:?}",
            started.elapsed()
        );

        let started2 = Instant::now();
        let mut child2 = Command::new("sleep")
            .arg("5")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep 2");
        let err2 = wait_child_status_with_timeout(&mut child2, Duration::from_millis(60), "sleep-status")
            .expect_err("hung status child must time out");
        assert!(err2.contains("timed out"), "{err2}");
        assert!(started2.elapsed() < Duration::from_secs(2));
    }
}
