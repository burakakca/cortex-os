//! Canonical ADR/veto/HITL signing payloads and `ssh-keygen -Y` (`SSHSIG`) sign/verify primitives.

#![forbid(unsafe_code)]

use super::types::{
    CORTEX_ADR_VETO_SSHSIG_NAMESPACE, CORTEX_HITL_REJECT_SSHSIG_NAMESPACE, CORTEX_SSHSIG_NAMESPACE,
    MaintainerEntry, MaintainersRegistry, RULE_PACK_V1_1_SSHSIG_NAMESPACE,
    SSH_KEYGEN_SIGN_TIMEOUT, SSH_KEYGEN_VERIFY_TIMEOUT, create_private_sshsig_tmp_dir,
    is_valid_maintainer_id, parse_canonical_ssh_pubkey, trusted_ssh_keygen_command,
};
#[cfg(test)]
use super::types::{
    TEST_RING_HITL_REJECT_SIG_PREFIX, TEST_RING_LIFECYCLE_SIG_PREFIX, TEST_RING_PUBKEY_PREFIX,
    TEST_RING_RULE_PACK_V1_1_SIG_PREFIX, TEST_RING_SIG_PREFIX, TEST_RING_VETO_SIG_PREFIX,
};
#[cfg(test)]
use crate::ipc_auth::constant_time_eq;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Canonical byte payload signed by `SSHSIG` (`ssh-keygen -Y sign -n cortex-adr-v1`).
pub fn canonical_adr_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

/// Domain-separated canonical byte payload for Git ADR vetoes (`ssh-keygen -Y sign -n cortex-adr-veto-v1`, `ADR-0004`).
pub fn canonical_adr_veto_signing_payload(uid: &str, stamped_blake3: &str) -> String {
    format!(
        "{CORTEX_ADR_VETO_SSHSIG_NAMESPACE}\nuid:{}\nstamped_blake3:{}\n",
        uid.trim(),
        stamped_blake3.trim().to_ascii_lowercase()
    )
}

/// Domain-separated canonical byte payload for SQLite HITL rejections/vetoes
/// (`ssh-keygen -Y sign -n cortex-hitl-reject-v1`, `ADR-0004`).
pub fn canonical_hitl_reject_signing_payload(
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
) -> String {
    format!(
        "{CORTEX_HITL_REJECT_SSHSIG_NAMESPACE}\nmutation_id:{}\ntarget_uid:{}\ncontent_blake3:{}\nreviewer_id:{}\n",
        mutation_id.trim(),
        target_uid.trim(),
        content_blake3.trim().to_ascii_lowercase(),
        reviewer_id.trim(),
    )
}

/// Domain-separated canonical UTF-8 stdin framing for `RulePackManifest` v1.1
/// (`ssh-keygen -Y sign -n cortex-rule-pack-v1.1`, `ADR-0025`).
pub fn canonical_rule_pack_v1_1_signing_payload(pack_id: &str, canonical_digest: &str) -> String {
    format!(
        "{RULE_PACK_V1_1_SSHSIG_NAMESPACE}\npack_id:{}\ncanonical_digest:{}\n",
        pack_id.trim(),
        canonical_digest.trim().to_ascii_lowercase()
    )
}

/// Security-relevant ADR frontmatter attributes that a maintainer signature must cover in
/// addition to the body digest (absent attributes are bound as empty strings; optional list
/// fields are bound conditionally whenever non-empty so existing sealed ADR digests remain
/// 100% bit-for-bit stable per `ADR-0003`, `ADR-0004`, and `ADR-20261222-BD73E9`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdrSignedMetadata<'a> {
    pub title: &'a str,
    pub node_type: &'a str,
    pub reversibility: &'a str,
    pub sensitivity: &'a str,
    pub path_globs: &'a [String],
    pub risk_tags: &'a [String],
    pub supersedes: &'a [String],
    pub amends: &'a [String],
    pub assumptions: &'a [String],
    pub revisit_if: &'a [String],
    pub exclude_path_globs: &'a [String],
    pub verified_by: &'a [String],
    pub depends_on: &'a [String],
}

fn bind_conditional_list_field(
    h: &mut blake3::Hasher,
    key: &str,
    items: &[String],
    sort_and_dedup: bool,
) {
    let mut clean: Vec<&str> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if sort_and_dedup {
        clean.sort_unstable();
        clean.dedup();
    }
    if !clean.is_empty() {
        let joined = clean.join("\0");
        h.update(key.as_bytes());
        h.update(b"=");
        h.update(joined.len().to_string().as_bytes());
        h.update(b":");
        h.update(joined.as_bytes());
        h.update(b"\n");
    }
}

/// Domain-separated BLAKE3 digest binding the ADR body digest (`stamped_blake3`) to its
/// `title`, `node_type`, `reversibility`, `sensitivity`, and (conditionally when non-empty)
/// `path_globs`, `risk_tags`, `supersedes`, `amends`, `assumptions`, `revisit_if`,
/// `exclude_path_globs`, `verified_by`, and `depends_on`.
pub fn adr_frontmatter_bound_digest(stamped_blake3: &str, meta: &AdrSignedMetadata<'_>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-adr-frontmatter-v2\n");
    for (k, v) in [
        ("stamped_blake3", stamped_blake3.trim().to_ascii_lowercase()),
        ("title", meta.title.trim().to_string()),
        ("node_type", meta.node_type.trim().to_string()),
        ("reversibility", meta.reversibility.trim().to_string()),
        ("sensitivity", meta.sensitivity.trim().to_string()),
    ] {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.len().to_string().as_bytes());
        h.update(b":");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    bind_conditional_list_field(&mut h, "path_globs", meta.path_globs, false);
    bind_conditional_list_field(&mut h, "risk_tags", meta.risk_tags, false);
    bind_conditional_list_field(&mut h, "supersedes", meta.supersedes, true);
    bind_conditional_list_field(&mut h, "amends", meta.amends, true);
    bind_conditional_list_field(&mut h, "assumptions", meta.assumptions, false);
    bind_conditional_list_field(&mut h, "revisit_if", meta.revisit_if, false);
    bind_conditional_list_field(&mut h, "exclude_path_globs", meta.exclude_path_globs, false);
    bind_conditional_list_field(&mut h, "verified_by", meta.verified_by, false);
    bind_conditional_list_field(&mut h, "depends_on", meta.depends_on, true);
    h.finalize().to_hex().to_string()
}

#[cfg(test)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub fn format_test_ring_pubkey(key: &[u8; 32]) -> String {
    format!("{TEST_RING_PUBKEY_PREFIX}{}", hex_encode(key))
}

/// Deterministic keyed-BLAKE3 test-ring approve signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_adr_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    uid: &str,
    stamped_blake3: &str,
) -> String {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Deterministic keyed-BLAKE3 test-ring veto signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_adr_veto_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    uid: &str,
    stamped_blake3: &str,
) -> String {
    let payload = canonical_adr_veto_signing_payload(uid, stamped_blake3);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_VETO_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Deterministic keyed-BLAKE3 test-ring HITL reject signer for hermetic `cortex-core` unit tests only.
#[cfg(test)]
pub fn sign_hitl_reject_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
) -> String {
    let payload =
        canonical_hitl_reject_signing_payload(mutation_id, target_uid, content_blake3, maintainer_id);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_HITL_REJECT_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

/// Deterministic keyed-BLAKE3 test-ring `RulePackManifest` v1.1 signer for hermetic unit tests only.
#[cfg(test)]
pub fn sign_rule_pack_v1_1_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    pack_id: &str,
    canonical_digest: &str,
) -> String {
    let payload = canonical_rule_pack_v1_1_signing_payload(pack_id, canonical_digest);
    let mac = blake3::keyed_hash(key, payload.as_bytes());
    format!(
        "{TEST_RING_RULE_PACK_V1_1_SIG_PREFIX}{}:{}",
        maintainer_id.trim(),
        mac.to_hex()
    )
}

pub(crate) fn sign_payload_ssh_keygen(
    privkey_path: &Path,
    namespace: &str,
    payload: &str,
) -> io::Result<String> {
    let meta = fs::symlink_metadata(privkey_path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-regular signing key: {}",
                privkey_path.display()
            ),
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(privkey_path)?;
    drop(f);

    let mut child = trusted_ssh_keygen_command()?
        .args(["-Y", "sign", "-q", "-f"])
        .arg(privkey_path)
        .args(["-n", namespace])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(payload.as_bytes())?;
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            std::io::Read::read_to_end(&mut out, &mut buf)?;
        }
        Ok(buf)
    });
    let stderr_reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut err) = stderr_pipe {
            std::io::Read::read_to_end(&mut err, &mut buf)?;
        }
        Ok(buf)
    });
    let status = wait_child_with_timeout_labeled(&mut child, SSH_KEYGEN_SIGN_TIMEOUT, "signing")?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| io::Error::other("ssh-keygen stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| io::Error::other("ssh-keygen stderr reader panicked"))??;
    if !status.success() {
        let err_msg = String::from_utf8_lossy(&stderr).trim().to_string();
        let detail = if err_msg.is_empty() {
            format!("ssh-keygen -Y sign exited with status {status}")
        } else {
            err_msg
        };
        return Err(io::Error::other(detail));
    }
    String::from_utf8(stdout)
        .map(|s| s.trim().to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Sign `(uid, stamped_blake3)` with an Ed25519 SSH private key via `ssh-keygen -Y sign -n cortex-adr-v1`.
pub fn sign_adr_ssh_keygen(
    privkey_path: &Path,
    uid: &str,
    stamped_blake3: &str,
) -> io::Result<String> {
    let payload = canonical_adr_signing_payload(uid, stamped_blake3);
    sign_payload_ssh_keygen(privkey_path, CORTEX_SSHSIG_NAMESPACE, &payload)
}

/// Sign a domain-separated Git ADR veto over `(uid, stamped_blake3)` via `ssh-keygen -Y sign -n cortex-adr-veto-v1`.
pub fn sign_adr_veto_sshsig(
    privkey_path: &Path,
    uid: &str,
    stamped_blake3: &str,
) -> io::Result<String> {
    let payload = canonical_adr_veto_signing_payload(uid, stamped_blake3);
    sign_payload_ssh_keygen(privkey_path, CORTEX_ADR_VETO_SSHSIG_NAMESPACE, &payload)
}

/// Sign a domain-separated SQLite HITL rejection/veto over `(mutation_id, target_uid, content_blake3, reviewer_id)`
/// via `ssh-keygen -Y sign -n cortex-hitl-reject-v1`.
pub fn sign_hitl_reject_sshsig(
    privkey_path: &Path,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
) -> io::Result<String> {
    let payload =
        canonical_hitl_reject_signing_payload(mutation_id, target_uid, content_blake3, reviewer_id);
    sign_payload_ssh_keygen(privkey_path, CORTEX_HITL_REJECT_SSHSIG_NAMESPACE, &payload)
}

/// Sign `(pack_id, canonical_digest)` for a `RulePackManifest` v1.1 via
/// `ssh-keygen -Y sign -n cortex-rule-pack-v1.1` (`ADR-0025`).
pub fn sign_rule_pack_v1_1_ssh_keygen(
    privkey_path: &Path,
    pack_id: &str,
    canonical_digest: &str,
) -> io::Result<String> {
    let id_clean = pack_id.trim();
    let digest_clean = canonical_digest.trim().to_ascii_lowercase();
    if id_clean.is_empty() || has_ascii_control(id_clean) || !is_valid_64_hex(&digest_clean) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid pack_id or 64-hex canonical_digest for cortex-rule-pack-v1.1 signing",
        ));
    }
    let payload = canonical_rule_pack_v1_1_signing_payload(id_clean, &digest_clean);
    sign_payload_ssh_keygen(privkey_path, RULE_PACK_V1_1_SSHSIG_NAMESPACE, &payload)
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    wait_child_with_timeout_labeled(child, timeout, "verification")
}

fn wait_child_with_timeout_labeled(
    child: &mut Child,
    timeout: Duration,
    op: &str,
) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("ssh-keygen {op} timed out"),
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct ScopedSigVerifyDir(PathBuf);
impl Drop for ScopedSigVerifyDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn is_valid_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn extract_embedded_signer_id(sig_trimmed: &str) -> Option<&str> {
    if let Some(rest) = sig_trimmed.strip_prefix("sshsig:") {
        return rest.split_once(':').map(|(id, _)| id.trim()).filter(|s| !s.is_empty());
    }
    #[cfg(test)]
    for prefix in [
        TEST_RING_SIG_PREFIX,
        TEST_RING_VETO_SIG_PREFIX,
        TEST_RING_HITL_REJECT_SIG_PREFIX,
        TEST_RING_RULE_PACK_V1_1_SIG_PREFIX,
        TEST_RING_LIFECYCLE_SIG_PREFIX,
    ] {
        if let Some(rest) = sig_trimmed.strip_prefix(prefix) {
            return rest.split_once(':').map(|(id, _)| id.trim()).filter(|s| !s.is_empty());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_sshsig_with_namespace(
    registry: &MaintainersRegistry,
    namespace: &str,
    payload: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
    allowed_ids: Option<&BTreeSet<String>>,
    #[cfg(test)] test_ring_prefix: &str,
) -> Option<String> {
    let hint_opt = signer_hint.map(str::trim).filter(|s| !s.is_empty());
    let sig_trimmed = raw_sig.trim();
    if sig_trimmed.is_empty() {
        return None;
    }

    #[cfg(test)]
    if let Some(rest) = sig_trimmed.strip_prefix(test_ring_prefix) {
        let (sig_id, mac_hex) = rest.split_once(':')?;
        if let Some(h) = hint_opt
            && h != sig_id
        {
            return None;
        }
        if let Some(allowed) = allowed_ids
            && !allowed.contains(sig_id)
        {
            return None;
        }
        let m = registry
            .maintainers
            .iter()
            .find(|m| m.id == sig_id && m.is_active_at(reference_iso))?;
        let key_hex = m.pubkey.strip_prefix(TEST_RING_PUBKEY_PREFIX)?;
        let key = decode_hex_32(key_hex)?;
        let expected_mac = blake3::keyed_hash(&key, payload.as_bytes());
        return constant_time_eq(expected_mac.to_hex().as_bytes(), mac_hex.as_bytes())
            .then(|| m.id.clone());
    }

    let (embedded_id_opt, raw_pem) = if let Some(rest) = sig_trimmed.strip_prefix("sshsig:") {
        let (id_part, pem_part) = rest.split_once(':')?;
        (Some(id_part.trim()), pem_part.trim())
    } else {
        (None, sig_trimmed)
    };
    if let (Some(emb), Some(h)) = (embedded_id_opt, hint_opt)
        && emb != h
    {
        return None;
    }
    let normalized_pem = raw_pem.replace("\\n", "\n");
    if !normalized_pem.contains("-----BEGIN SSH SIGNATURE-----") {
        return None;
    }

    let effective_hint = embedded_id_opt.or(hint_opt);
    let candidates: Vec<(&MaintainerEntry, &str, &str)> = registry
        .maintainers
        .iter()
        .filter_map(|m| {
            if !m.is_active_at(reference_iso)
                || !is_valid_maintainer_id(&m.id)
                || effective_hint.is_some_and(|h| m.id != h)
                || allowed_ids.is_some_and(|allowed| !allowed.contains(&m.id))
            {
                return None;
            }
            let (key_type, key_blob) = parse_canonical_ssh_pubkey(&m.pubkey)?;
            Some((m, key_type, key_blob))
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }

    let tmp_dir = create_private_sshsig_tmp_dir("cx_sshsig").ok()?;
    let _guard = ScopedSigVerifyDir(tmp_dir.clone());

    let allowed_path = tmp_dir.join("allowed_signers");
    let sig_path = tmp_dir.join("adr.sig");
    let mut allowed_body = String::new();
    for (m, key_type, key_blob) in &candidates {
        allowed_body.push_str(&format!(
            "{} namespaces=\"{namespace}\" {key_type} {key_blob}\n",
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
        let child_res = keygen
            .args(["-Y", "verify", "-f"])
            .arg(&allowed_path)
            .args(["-I", &m.id, "-n", namespace, "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child_res else {
            return None;
        };
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(payload.as_bytes());
        }
        if wait_child_with_timeout(&mut child, SSH_KEYGEN_VERIFY_TIMEOUT)
            .map(|st| st.success())
            .unwrap_or(false)
        {
            return Some(m.id.clone());
        }
    }

    None
}

/// Verify `cortex_sig` over canonical `(uid, stamped_blake3)` against active (non-revoked)
/// maintainers in `registry` under `cortex-adr-v1`, returning `Some(maintainer_id)` on match.
pub fn verify_adr_signature(
    registry: &MaintainersRegistry,
    uid: &str,
    stamped_blake3: &str,
    cortex_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let uid_clean = uid.trim();
    let stamp_clean = stamped_blake3.trim().to_ascii_lowercase();
    if uid_clean.is_empty() || has_ascii_control(uid_clean) || !is_valid_64_hex(&stamp_clean) {
        return None;
    }
    let payload = canonical_adr_signing_payload(uid_clean, &stamp_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_SSHSIG_NAMESPACE,
        &payload,
        cortex_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_SIG_PREFIX,
    )
}

/// Verify a domain-separated Git ADR veto signature over `(uid, stamped_blake3)` against active
/// maintainers in `registry` under `cortex-adr-veto-v1` (`ADR-0004`).
pub fn verify_adr_veto_sshsig(
    registry: &MaintainersRegistry,
    uid: &str,
    stamped_blake3: &str,
    cortex_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let uid_clean = uid.trim();
    let stamp_clean = stamped_blake3.trim().to_ascii_lowercase();
    if uid_clean.is_empty() || has_ascii_control(uid_clean) || !is_valid_64_hex(&stamp_clean) {
        return None;
    }
    let payload = canonical_adr_veto_signing_payload(uid_clean, &stamp_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_ADR_VETO_SSHSIG_NAMESPACE,
        &payload,
        cortex_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_VETO_SIG_PREFIX,
    )
}

/// Verify a domain-separated SQLite HITL reject/veto signature over
/// `(mutation_id, target_uid, content_blake3, reviewer_id)` under `cortex-hitl-reject-v1` (`ADR-0004`).
pub fn verify_hitl_reject_sshsig(
    registry: &MaintainersRegistry,
    mutation_id: &str,
    target_uid: &str,
    content_blake3: &str,
    reviewer_id: &str,
    raw_sig: &str,
    reference_iso: &str,
) -> Option<String> {
    let mut_clean = mutation_id.trim();
    let uid_clean = target_uid.trim();
    let hash_clean = content_blake3.trim().to_ascii_lowercase();
    let rev_clean = reviewer_id.trim();
    if mut_clean.is_empty()
        || uid_clean.is_empty()
        || rev_clean.is_empty()
        || has_ascii_control(mut_clean)
        || has_ascii_control(uid_clean)
        || has_ascii_control(rev_clean)
        || !is_valid_64_hex(&hash_clean)
    {
        return None;
    }
    let payload =
        canonical_hitl_reject_signing_payload(mut_clean, uid_clean, &hash_clean, rev_clean);
    verify_sshsig_with_namespace(
        registry,
        CORTEX_HITL_REJECT_SSHSIG_NAMESPACE,
        &payload,
        raw_sig,
        Some(rev_clean),
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_HITL_REJECT_SIG_PREFIX,
    )
}

/// Verify a `RulePackManifest` v1.1 signature over `(pack_id, canonical_digest)` against active
/// maintainers in `registry` under `cortex-rule-pack-v1.1` (`ADR-0025`).
pub fn verify_rule_pack_v1_1_sshsig(
    registry: &MaintainersRegistry,
    pack_id: &str,
    canonical_digest: &str,
    raw_sig: &str,
    signer_hint: Option<&str>,
    reference_iso: &str,
) -> Option<String> {
    let id_clean = pack_id.trim();
    let digest_clean = canonical_digest.trim().to_ascii_lowercase();
    if id_clean.is_empty() || has_ascii_control(id_clean) || !is_valid_64_hex(&digest_clean) {
        return None;
    }
    let payload = canonical_rule_pack_v1_1_signing_payload(id_clean, &digest_clean);
    verify_sshsig_with_namespace(
        registry,
        RULE_PACK_V1_1_SSHSIG_NAMESPACE,
        &payload,
        raw_sig,
        signer_hint,
        reference_iso,
        None,
        #[cfg(test)]
        TEST_RING_RULE_PACK_V1_1_SIG_PREFIX,
    )
}
