//! Phase P2: Authenticated E2EE envelope (`BLAKE3` XOF + Encrypt-then-MAC), local `0600` DEK
//! keyring with cryptographic shredding, signed logical event export/verification, split-brain
//! conflict quarantine (never silent LWW), and local re-embedding sync apply.

#![forbid(unsafe_code)]

use crate::db::migrations::record_hitl_approval;
use crate::db::nodes::{
    ApprovalAttestation, approve_hitl_mutation, get_node_by_namespace_and_uid,
    request_hitl_mutation_for_namespace,
};
use crate::ipc_auth::{constant_time_eq, fill_os_csprng_bytes};
#[cfg(test)]
use crate::maintainers::{sign_adr_test_ring, sign_adr_veto_test_ring};
use crate::maintainers::{
    DecisionScopeTarget, GovernanceVerdict, MAX_ADR_SIGNATURES, MaintainersRegistry,
    SignatureDecision, sign_adr_ssh_keygen, sign_adr_veto_sshsig, verify_adr_signature,
    verify_adr_veto_sshsig,
};
use crate::path_globs::extract_path_globs_from_text;
use crate::rcu::IndexedNode;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::CortexEngine;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LOCAL_ONLY_EGRESS_FORBIDDEN: &str = "LOCAL_ONLY_EGRESS_FORBIDDEN";
pub const RELAY_ISOLATION_DENIED_ERR: &str = "RELAY_ISOLATION_DENIED";
pub const CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR: &str = "ConstitutionalMutationForbidden";
pub const DEK_SHREDDED_ERR: &str = "DEK_SHREDDED";
pub const E2EE_MAC_MISMATCH_ERR: &str = "E2EE_MAC_MISMATCH";
pub const MAX_KEYRING_BYTES: usize = 512 * 1024;
pub const RELAY_SIGNING_NAMESPACE: &str = "cortex-relay-v1";
const E2EE_ENC_CONTEXT: &str = "cortex-os v3.4 relay e2ee enc-key";
const E2EE_MAC_CONTEXT: &str = "cortex-os v3.4 relay e2ee mac-key";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayEventKind {
    UpsertNode,
    DeprecateNode,
    RedactedTombstone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPayloadEnvelope {
    pub key_id: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub mac_hex: String,
    pub aad: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEventPayload {
    pub title: String,
    pub body: String,
    pub node_type: NodeType,
    pub reversibility: Reversibility,
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub tags: Vec<String>,
    pub valid_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub review_horizon_days: i64,
}

fn is_approve_decision(d: &SignatureDecision) -> bool {
    *d == SignatureDecision::Approve
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEventSignature {
    pub signer_id: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "is_approve_decision")]
    pub decision: SignatureDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySyncEvent {
    pub event_id: String,
    pub project_id: String,
    pub uid: String,
    pub rev_seq: i64,
    pub content_blake3: String,
    pub kind: RelayEventKind,
    pub sensitivity: Sensitivity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<RelayEventPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<EncryptedPayloadEnvelope>,
    #[serde(default)]
    pub signatures: Vec<RelayEventSignature>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RelayApplyOutcome {
    AppliedHumanVerified,
    QuarantinedProvisional,
    ConflictBranchCreated { conflict_uid: String },
    RedactedTombstoneApplied,
    IdempotentDuplicate,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDekKeyring {
    pub keys: HashMap<String, String>,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    Some(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex_bytes(hex).filter(|v| v.len() == 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

impl LocalDekKeyring {
    pub fn new() -> Self {
        Self { keys: HashMap::new() }
    }

    pub fn generate_csprng_dek(&mut self, key_id: impl Into<String>) -> io::Result<[u8; 32]> {
        let mut key = [0u8; 32];
        fill_os_csprng_bytes(&mut key)?;
        self.keys.insert(key_id.into(), encode_hex_lower(&key));
        Ok(key)
    }

    pub fn get_dek(&self, key_id: &str) -> Option<[u8; 32]> {
        self.keys.get(key_id).and_then(|h| decode_hex_32(h))
    }

    /// Irreversibly remove `key_id` from the local keyring (DEK cryptographic shredding).
    pub fn shred_dek(&mut self, key_id: &str) -> bool {
        self.keys.remove(key_id).map(|mut hex| { hex.clear(); true }).unwrap_or(false)
    }

    /// Load a `0600` JSON DEK keyring via `O_NOFOLLOW | O_NONBLOCK`. Returns empty keyring if absent.
    pub fn load_nofollow(path: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "DEK keyring must be a regular non-symlink file"));
            }
            Ok(_) => {}
        }
        let mut f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() || meta.len() > MAX_KEYRING_BYTES as u64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DEK keyring invalid or exceeds size cap"));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "DEK keyring permissions must be 0600"));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        (&mut f).take((MAX_KEYRING_BYTES + 1) as u64).read_to_end(&mut buf)?;
        if buf.len() > MAX_KEYRING_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DEK keyring read exceeded cap"));
        }
        serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad keyring JSON: {e}")))
    }

    /// Atomically persist the DEK keyring at `0600` via `O_NOFOLLOW` temp file + `fsync` + `rename`.
    pub fn save_0600_nofollow(&self, path: &Path) -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing symlink or non-regular keyring path"));
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        }
        let payload = serde_json::to_vec_pretty(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut nonce = [0u8; 8];
        fill_os_csprng_bytes(&mut nonce)?;
        let tmp_path = parent.join(format!(".dek_keyring.tmp.{}.{}", std::process::id(), encode_hex_lower(&nonce)));
        {
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp_path)?;
            f.write_all(&payload)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, path)?;
        if let Ok(dir_f) = File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_logical_content(
    nt: NodeType,
    title: &str,
    body: &str,
    rev: Reversibility,
    sens: Sensitivity,
    tags: &[String],
    valid_from: &str,
    valid_until: Option<&str>,
    horizon: i64,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-relay-node-content-v2\0");
    for field in [nt.as_str(), title, body, rev.as_str(), sens.as_str(), valid_from] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    match valid_until {
        Some(vu) => {
            h.update(&[1u8]);
            h.update(&(vu.len() as u64).to_le_bytes());
            h.update(vu.as_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&(tags.len() as u64).to_le_bytes());
    for tag in tags {
        h.update(&(tag.len() as u64).to_le_bytes());
        h.update(tag.as_bytes());
    }
    h.update(&horizon.to_le_bytes());
    h.finalize().to_hex().to_string()
}

pub fn compute_relay_payload_blake3(p: &RelayEventPayload) -> String {
    hash_logical_content(
        p.node_type,
        &p.title,
        &p.body,
        p.reversibility,
        p.sensitivity,
        &p.tags,
        &p.valid_from,
        p.valid_until.as_deref(),
        p.review_horizon_days,
    )
}

pub fn compute_node_content_blake3(n: &NodeRecord) -> String {
    hash_logical_content(
        n.node_type,
        &n.title,
        &n.body,
        n.reversibility,
        n.sensitivity,
        &[],
        &n.valid_from,
        n.valid_until.as_deref(),
        n.review_horizon_days,
    )
}

pub fn compute_e2ee_aad(project_id: &str, event_id: &str, key_id: &str) -> String {
    format!("cortex-e2ee-v1|{}|{}|{}", project_id.trim(), event_id.trim(), key_id.trim())
}

fn derive_e2ee_subkeys(dek: &[u8; 32], aad: &str) -> ([u8; 32], [u8; 32]) {
    let mut mat = Vec::with_capacity(32 + aad.len());
    mat.extend_from_slice(dek);
    mat.extend_from_slice(aad.as_bytes());
    (blake3::derive_key(E2EE_ENC_CONTEXT, &mat), blake3::derive_key(E2EE_MAC_CONTEXT, &mat))
}

fn compute_e2ee_mac(mac_key: &[u8; 32], aad: &str, nonce: &[u8; 24], ct: &[u8]) -> String {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(aad.as_bytes());
    mac.update(nonce);
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.update(ct);
    mac.finalize().to_hex().to_string()
}

fn xor_blake3_keystream(enc_key: &[u8; 32], nonce: &[u8; 24], aad: &str, input: &[u8]) -> Vec<u8> {
    let mut xof = blake3::Hasher::new_keyed(enc_key);
    xof.update(nonce);
    xof.update(&(aad.len() as u64).to_le_bytes());
    xof.update(aad.as_bytes());
    let mut ks = vec![0u8; input.len()];
    xof.finalize_xof().fill(&mut ks);
    input.iter().zip(ks.iter()).map(|(&a, &b)| a ^ b).collect()
}

/// Pure-Rust authenticated stream cipher over `BLAKE3` (XOF keystream + Encrypt-then-MAC).
pub fn encrypt_payload_with_dek(project_id: &str, event_id: &str, key_id: &str, dek: &[u8; 32], payload: &RelayEventPayload) -> Result<EncryptedPayloadEnvelope, String> {
    let pt = serde_json::to_vec(payload).map_err(|e| format!("serialize payload failed: {e}"))?;
    let mut nonce = [0u8; 24];
    fill_os_csprng_bytes(&mut nonce).map_err(|e| format!("CSPRNG nonce failed: {e}"))?;
    let aad = compute_e2ee_aad(project_id, event_id, key_id);
    let (enc_key, mac_key) = derive_e2ee_subkeys(dek, &aad);
    let ct = xor_blake3_keystream(&enc_key, &nonce, &aad, &pt);
    let mac_hex = compute_e2ee_mac(&mac_key, &aad, &nonce, &ct);
    Ok(EncryptedPayloadEnvelope { key_id: key_id.trim().to_string(), nonce_hex: encode_hex_lower(&nonce), ciphertext_hex: encode_hex_lower(&ct), mac_hex, aad })
}

/// Verify Encrypt-then-MAC tag in constant time and decrypt `EncryptedPayloadEnvelope`.
pub fn decrypt_payload_with_dek(project_id: &str, event_id: &str, envelope: &EncryptedPayloadEnvelope, dek: &[u8; 32]) -> Result<RelayEventPayload, String> {
    let expected_aad = compute_e2ee_aad(project_id, event_id, &envelope.key_id);
    if !constant_time_eq(envelope.aad.as_bytes(), expected_aad.as_bytes()) {
        return Err(format!("{E2EE_MAC_MISMATCH_ERR}: AAD binding mismatch"));
    }
    let nonce_vec = decode_hex_bytes(&envelope.nonce_hex)
        .filter(|v| v.len() == 24)
        .ok_or_else(|| format!("{E2EE_MAC_MISMATCH_ERR}: invalid 24-byte nonce_hex"))?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ct = decode_hex_bytes(&envelope.ciphertext_hex)
        .ok_or_else(|| format!("{E2EE_MAC_MISMATCH_ERR}: invalid ciphertext_hex"))?;
    let given_mac = envelope.mac_hex.trim().to_ascii_lowercase();
    if given_mac.len() != 64 || !given_mac.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{E2EE_MAC_MISMATCH_ERR}: malformed mac_hex"));
    }
    let (enc_key, mac_key) = derive_e2ee_subkeys(dek, &expected_aad);
    let expected_mac = compute_e2ee_mac(&mac_key, &expected_aad, &nonce, &ct);
    if !constant_time_eq(expected_mac.as_bytes(), given_mac.as_bytes()) {
        return Err(format!("{E2EE_MAC_MISMATCH_ERR}: authentication tag mismatch"));
    }
    let pt = xor_blake3_keystream(&enc_key, &nonce, &expected_aad, &ct);
    serde_json::from_slice(&pt).map_err(|e| format!("{E2EE_MAC_MISMATCH_ERR}: malformed decrypted JSON: {e}"))
}

pub fn decrypt_payload_with_keyring(project_id: &str, event_id: &str, envelope: &EncryptedPayloadEnvelope, keyring: &LocalDekKeyring) -> Result<RelayEventPayload, String> {
    let dek = keyring.get_dek(&envelope.key_id).ok_or_else(|| {
        format!("{DEK_SHREDDED_ERR}: DEK `{}` is missing or cryptographically shredded", envelope.key_id)
    })?;
    decrypt_payload_with_dek(project_id, event_id, envelope, &dek)
}

/// Export a shareable logical event from a local `NodeRecord` (strictly forbids `LocalOnly`).
pub fn export_shareable_event_from_node(
    project_id: &str,
    node: &NodeRecord,
    dek_opt: Option<&[u8; 32]>,
    key_id_opt: Option<&str>,
    created_at: &str,
) -> Result<RelaySyncEvent, String> {
    if node.sensitivity == Sensitivity::LocalOnly {
        return Err(format!("{LOCAL_ONLY_EGRESS_FORBIDDEN}: node `{}` has sensitivity=local_only", node.uid));
    }
    let pid = project_id.trim();
    if pid.is_empty() {
        return Err("project_id must not be empty".to_string());
    }
    let payload = RelayEventPayload {
        title: node.title.clone(),
        body: node.body.clone(),
        node_type: node.node_type,
        reversibility: node.reversibility,
        sensitivity: node.sensitivity,
        tags: Vec::new(),
        valid_from: node.valid_from.clone(),
        valid_until: node.valid_until.clone(),
        review_horizon_days: node.review_horizon_days,
    };
    let content_blake3 = compute_relay_payload_blake3(&payload);
    let seed = format!("{pid}|{}|{}|{content_blake3}", node.uid, node.rev_seq);
    let event_id = format!("evt-{}", &blake3::hash(seed.as_bytes()).to_hex().as_str()[..24]);
    let kind = if node.stage_status == StageStatus::Deprecated { RelayEventKind::DeprecateNode } else { RelayEventKind::UpsertNode };
    let (plaintext, encrypted) = match (dek_opt, key_id_opt) {
        (Some(dek), Some(kid)) if !kid.trim().is_empty() => (None, Some(encrypt_payload_with_dek(pid, &event_id, kid, dek, &payload)?)),
        (None, None) => (Some(payload), None),
        _ => return Err("both dek and non-empty key_id are required together for E2EE".to_string()),
    };
    Ok(RelaySyncEvent {
        event_id, project_id: pid.to_string(), uid: node.uid.clone(), rev_seq: node.rev_seq,
        content_blake3, kind, sensitivity: node.sensitivity, plaintext, encrypted,
        signatures: Vec::new(), created_at: created_at.to_string(),
    })
}

/// Build a cryptographic shred tombstone event that deprecates `uid` cleanly even after DEK shredding.
pub fn build_redacted_tombstone_event(project_id: &str, uid: &str, rev_seq: i64, key_id: &str, created_at: &str) -> RelaySyncEvent {
    let pid = project_id.trim();
    let content_blake3 = blake3::hash(format!("tombstone|{pid}|{uid}|{key_id}").as_bytes()).to_hex().to_string();
    let seed = format!("shred|{pid}|{uid}|{rev_seq}|{key_id}|{created_at}");
    let event_id = format!("shred-{}", &blake3::hash(seed.as_bytes()).to_hex().as_str()[..24]);
    RelaySyncEvent {
        event_id, project_id: pid.to_string(), uid: uid.to_string(), rev_seq, content_blake3,
        kind: RelayEventKind::RedactedTombstone, sensitivity: Sensitivity::Shareable,
        plaintext: None, encrypted: None, signatures: Vec::new(), created_at: created_at.to_string(),
    }
}

fn relay_event_kind_str(kind: RelayEventKind) -> &'static str {
    match kind {
        RelayEventKind::UpsertNode => "upsert_node",
        RelayEventKind::DeprecateNode => "deprecate_node",
        RelayEventKind::RedactedTombstone => "redacted_tombstone",
    }
}

/// Canonical signing payload binding `(project_id, event_id, uid, rev_seq, kind, sensitivity,
/// created_at, encrypted.key_id, content_blake3)`.
pub fn canonical_relay_signing_payload(event: &RelaySyncEvent) -> String {
    let key_id = event
        .encrypted
        .as_ref()
        .map(|e| e.key_id.trim())
        .unwrap_or("");
    format!(
        "{RELAY_SIGNING_NAMESPACE}\nproject_id:{}\nevent_id:{}\nuid:{}\nrev_seq:{}\nkind:{}\nsensitivity:{}\ncreated_at:{}\nkey_id:{}\ncontent_blake3:{}\n",
        event.project_id.trim(),
        event.event_id.trim(),
        event.uid.trim(),
        event.rev_seq,
        relay_event_kind_str(event.kind),
        event.sensitivity.as_str(),
        event.created_at.trim(),
        key_id,
        event.content_blake3.trim().to_ascii_lowercase(),
    )
}

pub fn relay_signing_digest_hex(event: &RelaySyncEvent) -> String {
    blake3::hash(canonical_relay_signing_payload(event).as_bytes()).to_hex().to_string()
}

#[cfg(test)]
pub fn sign_relay_event_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    event: &RelaySyncEvent,
) -> RelayEventSignature {
    let digest = relay_signing_digest_hex(event);
    RelayEventSignature {
        signer_id: maintainer_id.trim().to_string(),
        signature: sign_adr_test_ring(maintainer_id, key, &event.uid, &digest),
        decision: SignatureDecision::Approve,
    }
}

#[cfg(test)]
pub fn sign_relay_event_veto_test_ring(
    maintainer_id: &str,
    key: &[u8; 32],
    event: &RelaySyncEvent,
) -> RelayEventSignature {
    let digest = relay_signing_digest_hex(event);
    RelayEventSignature {
        signer_id: maintainer_id.trim().to_string(),
        signature: sign_adr_veto_test_ring(maintainer_id, key, &event.uid, &digest),
        decision: SignatureDecision::Veto,
    }
}

pub fn sign_relay_event_ssh_keygen(
    privkey_path: &Path,
    maintainer_id: &str,
    event: &RelaySyncEvent,
) -> io::Result<RelayEventSignature> {
    let digest = relay_signing_digest_hex(event);
    Ok(RelayEventSignature {
        signer_id: maintainer_id.trim().to_string(),
        signature: sign_adr_ssh_keygen(privkey_path, &event.uid, &digest)?,
        decision: SignatureDecision::Approve,
    })
}

/// Sign a domain-separated veto (`cortex-adr-veto-v1`) on a `RelaySyncEvent` (`ADR-0004`).
pub fn sign_relay_event_veto_ssh_keygen(
    privkey_path: &Path,
    maintainer_id: &str,
    event: &RelaySyncEvent,
) -> io::Result<RelayEventSignature> {
    let digest = relay_signing_digest_hex(event);
    Ok(RelayEventSignature {
        signer_id: maintainer_id.trim().to_string(),
        signature: sign_adr_veto_sshsig(privkey_path, &event.uid, &digest)?,
        decision: SignatureDecision::Veto,
    })
}

/// Verify relay event signatures against active non-revoked maintainers, returning distinct
/// verified `(approvers, vetoers)` while pre-filtering unknown/revoked/duplicate entries and
/// capping fail-closed at [`MAX_ADR_SIGNATURES`] (`ADR-0004`).
pub fn verify_relay_event_signatures_partitioned(
    registry: &MaintainersRegistry,
    event: &RelaySyncEvent,
    reference_iso: &str,
) -> (Vec<String>, Vec<String>) {
    if event.signatures.len() > MAX_ADR_SIGNATURES {
        return (Vec::new(), Vec::new());
    }
    let digest = relay_signing_digest_hex(event);
    let mut attempted: HashSet<(String, SignatureDecision)> = HashSet::new();
    let mut approvers = Vec::new();
    let mut vetoers = Vec::new();

    for sig in &event.signatures {
        let signer_trim = sig.signer_id.trim();
        if signer_trim.is_empty() || sig.signature.trim().is_empty() {
            continue;
        }
        let Some(maint) = registry.maintainers.iter().find(|m| m.id == signer_trim) else {
            continue;
        };
        if !maint.is_active_at(reference_iso) {
            continue;
        }
        if !attempted.insert((signer_trim.to_string(), sig.decision)) {
            continue;
        }
        match sig.decision {
            SignatureDecision::Approve => {
                if let Some(id) = verify_adr_signature(
                    registry,
                    &event.uid,
                    &digest,
                    &sig.signature,
                    Some(signer_trim),
                    reference_iso,
                ) {
                    approvers.push(id);
                }
            }
            SignatureDecision::Veto => {
                if let Some(id) = verify_adr_veto_sshsig(
                    registry,
                    &event.uid,
                    &digest,
                    &sig.signature,
                    Some(signer_trim),
                    reference_iso,
                ) {
                    vetoers.push(id);
                }
            }
        }
    }
    (approvers, vetoers)
}

use crate::util::{format_utc_iso8601_from_unix_secs, next_monotonic_iso};

fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_utc_iso8601_from_unix_secs(secs)
}

fn is_existing_node_high_risk(node: &NodeRecord) -> bool {
    matches!(node.reversibility, Reversibility::OneWayDoor)
        || matches!(node.node_type, NodeType::Axiom)
        || matches!(node.epistemic_status, EpistemicStatus::Constitutional)
}

fn check_existing_node_isolation(existing: &NodeRecord, target_namespace: &str) -> Result<(), String> {
    if existing.namespace != target_namespace {
        return Err(format!(
            "{RELAY_ISOLATION_DENIED_ERR}: existing node `{}` belongs to namespace `{}`, refusing mutation from `{target_namespace}`",
            existing.uid, existing.namespace
        ));
    }
    if existing.sensitivity == Sensitivity::LocalOnly {
        return Err(format!(
            "{RELAY_ISOLATION_DENIED_ERR}: existing node `{}` has sensitivity=local_only, refusing remote relay mutation",
            existing.uid
        ));
    }
    Ok(())
}

/// Evaluate a `RelaySyncEvent` through the shared domain-scoped RBAC, `[[approval_policies]]`,
/// `policy.lock.json` quorum floor, and deny-overrides-allow veto evaluator (`ADR-0004`).
pub fn evaluate_relay_event_verdict(
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_controls_opt: Option<&crate::policy_ratchet::PolicyControls>,
    event: &RelaySyncEvent,
    target: &DecisionScopeTarget<'_>,
    trusted_now_iso: &str,
) -> Option<GovernanceVerdict> {
    let reg = maintainers_opt.filter(|r| !r.maintainers.is_empty())?;
    let effective_high_risk = target.is_high_risk || target.is_constitutional;
    let lock_floor = policy_controls_opt
        .map(|pc| crate::policy_ratchet::effective_quorum_floor(pc, effective_high_risk))
        .unwrap_or(1);

    if event.signatures.len() > MAX_ADR_SIGNATURES {
        let effective_policy = reg.evaluate_effective_policy(target, lock_floor, trusted_now_iso);
        let reason = format!(
            "SIGNATURE_LIMIT_EXCEEDED: relay event `{}` carries {} signatures (max {MAX_ADR_SIGNATURES})",
            event.event_id,
            event.signatures.len()
        );
        return Some(GovernanceVerdict::Denied {
            missing_roles: effective_policy.required_roles.clone(),
            effective_policy,
            verified_approvers: std::collections::BTreeSet::new(),
            reason,
        });
    }

    let (approvers, vetoers) =
        verify_relay_event_signatures_partitioned(reg, event, trusted_now_iso);
    Some(reg.evaluate_decision_signatures(
        target,
        lock_floor,
        trusted_now_iso,
        &approvers,
        &vetoers,
    ))
}

fn derive_relay_target_paths(
    existing_opt: Option<&NodeRecord>,
    payload_opt: Option<&RelayEventPayload>,
) -> Vec<String> {
    match (existing_opt, payload_opt) {
        (Some(ex), Some(p)) => {
            let ex_globs = extract_path_globs_from_text(&ex.body);
            let p_globs = extract_path_globs_from_text(&p.body);
            // If either the existing node or the inbound update is unscoped (global), evaluate
            // as unscoped global so neither widening nor narrowing can dodge domain/global gates.
            if ex_globs.is_empty() || p_globs.is_empty() {
                Vec::new()
            } else {
                let mut merged = ex_globs;
                for g in p_globs {
                    if !merged.contains(&g) {
                        merged.push(g);
                    }
                }
                merged
            }
        }
        (Some(ex), None) => extract_path_globs_from_text(&ex.body),
        (None, Some(p)) => extract_path_globs_from_text(&p.body),
        (None, None) => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_quorum_signers(
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_controls_opt: Option<&crate::policy_ratchet::PolicyControls>,
    event: &RelaySyncEvent,
    existing_opt: Option<&NodeRecord>,
    payload_opt: Option<&RelayEventPayload>,
    is_high_risk: bool,
    trusted_now_iso: &str,
) -> (bool, Vec<String>) {
    let target_paths = derive_relay_target_paths(existing_opt, payload_opt);
    let risk_tags: &[String] = payload_opt.map(|p| p.tags.as_slice()).unwrap_or(&[]);
    let is_constitutional = existing_opt.is_some_and(|ex| {
        ex.epistemic_status == EpistemicStatus::Constitutional || ex.node_type == NodeType::Axiom
    }) || payload_opt.is_some_and(|p| p.node_type == NodeType::Axiom);
    let target = DecisionScopeTarget {
        path_globs: &target_paths,
        risk_tags,
        is_high_risk,
        is_constitutional,
    };
    match evaluate_relay_event_verdict(
        maintainers_opt,
        policy_controls_opt,
        event,
        &target,
        trusted_now_iso,
    ) {
        Some(GovernanceVerdict::Approved {
            verified_approvers, ..
        }) => (true, verified_approvers.into_iter().collect()),
        _ => (false, Vec::new()),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_quorum(
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_controls_opt: Option<&crate::policy_ratchet::PolicyControls>,
    event: &RelaySyncEvent,
    existing_opt: Option<&NodeRecord>,
    payload_opt: Option<&RelayEventPayload>,
    is_high_risk: bool,
    trusted_now_iso: &str,
) -> bool {
    evaluate_quorum_signers(
        maintainers_opt,
        policy_controls_opt,
        event,
        existing_opt,
        payload_opt,
        is_high_risk,
        trusted_now_iso,
    )
    .0
}

fn build_new_node(uid: String, ns: &str, p: &RelayEventPayload, epistemic: EpistemicStatus, stage: StageStatus, created_at: &str) -> NewNode {
    NewNode {
        uid, namespace: ns.to_string(), node_type: p.node_type, title: p.title.clone(), body: p.body.clone(),
        reversibility: p.reversibility, epistemic_status: epistemic, stage_status: stage,
        sensitivity: Some(p.sensitivity), model_id: None, valid_from: p.valid_from.clone(),
        origin_trace_id: None, review_horizon_days: Some(p.review_horizon_days), created_at: created_at.to_string(),
    }
}

fn create_conflict_branch(engine: &CortexEngine, event: &RelaySyncEvent, payload: &RelayEventPayload, ns: &str, reason: &str) -> Result<RelayApplyOutcome, String> {
    let hash_low = event.content_blake3.trim().to_ascii_lowercase();
    let short_hash = &hash_low[..8.min(hash_low.len())];
    let conflict_uid = format!("{}::conflict::{}", event.uid, short_hash);
    {
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        if get_node_by_namespace_and_uid(&conn, ns, &conflict_uid).map_err(|e| format!("DB lookup failed: {e}"))?.is_some() {
            return Ok(RelayApplyOutcome::ConflictBranchCreated { conflict_uid });
        }
    }
    let rec = engine
        .insert_node(&build_new_node(conflict_uid.clone(), ns, payload, EpistemicStatus::Provisional, StageStatus::Active, &event.created_at))
        .map_err(|e| format!("conflict branch insert failed: {e}"))?;
    let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
    let mut_id = format!("RELAY-CONFLICT-{}-{short_hash}", event.event_id);
    request_hitl_mutation_for_namespace(&conn, &mut_id, &rec.namespace, &rec.uid, rec.rev_seq, HitlAction::PromoteTeachRule, "relay_sync_conflict", reason, &event.created_at)
        .map_err(|e| format!("conflict HITL enqueue failed: {e}"))?;
    Ok(RelayApplyOutcome::ConflictBranchCreated { conflict_uid })
}

/// Apply an inbound `RelaySyncEvent` into the local `CortexEngine`: enforces `local_only` &
/// namespace isolation, DEK decryption, trusted-clock maintainer quorum gating (including for
/// `RedactedTombstone` and high-risk existing nodes), split-brain conflict branching, and
/// fresh local re-embedding.
pub fn apply_relay_event_to_engine(
    engine: &CortexEngine,
    project_id: &str,
    event: &RelaySyncEvent,
    keyring_opt: Option<&LocalDekKeyring>,
    maintainers_opt: Option<&MaintainersRegistry>,
    target_namespace: &str,
) -> Result<RelayApplyOutcome, String> {
    apply_relay_event_to_engine_with_policy(
        engine,
        project_id,
        event,
        keyring_opt,
        maintainers_opt,
        None,
        target_namespace,
    )
}

/// Apply an inbound `RelaySyncEvent` while honoring optional locked `PolicyControls` quorum floors (`ADR-0003`).
pub fn apply_relay_event_to_engine_with_policy(
    engine: &CortexEngine,
    project_id: &str,
    event: &RelaySyncEvent,
    keyring_opt: Option<&LocalDekKeyring>,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_controls_opt: Option<&crate::policy_ratchet::PolicyControls>,
    target_namespace: &str,
) -> Result<RelayApplyOutcome, String> {
    let trusted_now = current_utc_iso8601();
    apply_relay_event_to_engine_at_with_policy(
        engine,
        project_id,
        event,
        keyring_opt,
        maintainers_opt,
        policy_controls_opt,
        target_namespace,
        &trusted_now,
    )
}

/// Apply an inbound `RelaySyncEvent` evaluating maintainer revocations and quorum against an
/// explicit trusted local UTC ISO-8601 timestamp (`trusted_now_iso`), never `event.created_at`.
pub fn apply_relay_event_to_engine_at(
    engine: &CortexEngine,
    project_id: &str,
    event: &RelaySyncEvent,
    keyring_opt: Option<&LocalDekKeyring>,
    maintainers_opt: Option<&MaintainersRegistry>,
    target_namespace: &str,
    trusted_now_iso: &str,
) -> Result<RelayApplyOutcome, String> {
    apply_relay_event_to_engine_at_with_policy(
        engine,
        project_id,
        event,
        keyring_opt,
        maintainers_opt,
        None,
        target_namespace,
        trusted_now_iso,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn apply_relay_event_to_engine_at_with_policy(
    engine: &CortexEngine,
    project_id: &str,
    event: &RelaySyncEvent,
    keyring_opt: Option<&LocalDekKeyring>,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_controls_opt: Option<&crate::policy_ratchet::PolicyControls>,
    target_namespace: &str,
    trusted_now_iso: &str,
) -> Result<RelayApplyOutcome, String> {
    if event.project_id.trim() != project_id.trim() {
        return Err(format!("RELAY_PROJECT_MISMATCH: event project `{}` != `{project_id}`", event.project_id));
    }
    if event.sensitivity == Sensitivity::LocalOnly {
        return Err(format!("{LOCAL_ONLY_EGRESS_FORBIDDEN}: inbound local_only event `{}` rejected", event.event_id));
    }

    let existing_opt = {
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        get_node_by_namespace_and_uid(&conn, target_namespace, &event.uid).map_err(|e| format!("DB lookup failed: {e}"))?
    };
    if let Some(ref ex) = existing_opt {
        check_existing_node_isolation(ex, target_namespace)?;
        // `H9` (`ADR-0005` §2.2): Constitutional axioms are owned strictly by local L2 Git
        // `_genesis/constitution.yaml` + `policy.lock.json` — unconditionally reject ANY remote
        // relay mutation targeting a local `CONSTITUTIONAL` or `NodeType::Axiom` node.
        if ex.epistemic_status == EpistemicStatus::Constitutional
            || ex.node_type == NodeType::Axiom
        {
            return Err(format!(
                "{CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR}: remote relay event `{}` cannot mutate local CONSTITUTIONAL/AXIOM node `{}`",
                event.event_id, ex.uid
            ));
        }
    }
    let existing_high_risk = existing_opt.as_ref().is_some_and(is_existing_node_high_risk);

    if event.kind == RelayEventKind::RedactedTombstone {
        let quorum_met = check_quorum(maintainers_opt, policy_controls_opt, event, existing_opt.as_ref(), None, existing_high_risk, trusted_now_iso);
        if let Some(ex) = existing_opt {
            if ex.stage_status == StageStatus::Deprecated {
                return Ok(if quorum_met { RelayApplyOutcome::RedactedTombstoneApplied } else { RelayApplyOutcome::QuarantinedProvisional });
            }
            if !quorum_met {
                let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
                let _ = request_hitl_mutation_for_namespace(
                    &conn, &format!("RELAY-SHRED-REQ-{}", event.event_id), &ex.namespace, &ex.uid, ex.rev_seq,
                    HitlAction::Deprecate, "relay_crypto_shred_unverified", "unverified relay redacted tombstone requires HITL approval", trusted_now_iso,
                );
                return Ok(RelayApplyOutcome::QuarantinedProvisional);
            }
            let ts = next_monotonic_iso(&ex.valid_from, trusted_now_iso);
            engine
                .deprecate_node_with_approval_in_namespace(&format!("RELAY-SHRED-{}", event.event_id), &ex.namespace, &ex.uid, "relay_crypto_shred", "DEK crypto-shredded redacted tombstone", &ts)
                .map_err(|e| format!("tombstone deprecate failed: {e}"))?;
            let _ = engine.compact();
            return Ok(RelayApplyOutcome::RedactedTombstoneApplied);
        }
        return Ok(if quorum_met { RelayApplyOutcome::RedactedTombstoneApplied } else { RelayApplyOutcome::QuarantinedProvisional });
    }

    let payload = if let Some(ref env) = event.encrypted {
        let kr = keyring_opt.ok_or_else(|| format!("{DEK_SHREDDED_ERR}: no local keyring for encrypted event `{}`", event.event_id))?;
        decrypt_payload_with_keyring(project_id, &event.event_id, env, kr)?
    } else if let Some(ref pt) = event.plaintext {
        pt.clone()
    } else {
        return Err("RELAY_EMPTY_PAYLOAD: event has neither plaintext nor encrypted payload".to_string());
    };
    if payload.node_type == NodeType::Axiom {
        return Err(format!(
            "{CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR}: remote relay event `{}` cannot insert or mutate AXIOM/CONSTITUTIONAL node `{}`",
            event.event_id, event.uid
        ));
    }
    if payload.sensitivity == Sensitivity::LocalOnly {
        return Err(format!("{LOCAL_ONLY_EGRESS_FORBIDDEN}: decrypted payload for `{}` is local_only", event.uid));
    }
    if payload.sensitivity != event.sensitivity {
        return Err(format!(
            "RELAY_SENSITIVITY_MISMATCH: event `{}` sensitivity `{}` != payload `{}`",
            event.event_id,
            event.sensitivity.as_str(),
            payload.sensitivity.as_str()
        ));
    }
    let computed_hash = compute_relay_payload_blake3(&payload);
    if !constant_time_eq(computed_hash.as_bytes(), event.content_blake3.trim().to_ascii_lowercase().as_bytes()) {
        return Err(format!("RELAY_CONTENT_HASH_MISMATCH: event `{}` content_blake3 mismatch", event.event_id));
    }

    let inbound_high_risk = matches!(payload.reversibility, Reversibility::OneWayDoor)
        || matches!(payload.node_type, NodeType::Axiom);
    let is_high_risk = inbound_high_risk || existing_high_risk;
    let (quorum_met, verified_signers) = evaluate_quorum_signers(
        maintainers_opt,
        policy_controls_opt,
        event,
        existing_opt.as_ref(),
        Some(&payload),
        is_high_risk,
        trusted_now_iso,
    );

    if event.kind == RelayEventKind::DeprecateNode
        && let Some(ex) = existing_opt
    {
        if ex.stage_status == StageStatus::Deprecated {
            return Ok(RelayApplyOutcome::IdempotentDuplicate);
        }
        if quorum_met {
            let ts = next_monotonic_iso(&ex.valid_from, &event.created_at);
            engine
                .deprecate_node_with_approval_in_namespace(&format!("RELAY-DEP-{}", event.event_id), &ex.namespace, &ex.uid, "relay_sync_verified", "verified relay deprecation event", &ts)
                .map_err(|e| format!("relay deprecate failed: {e}"))?;
            let _ = engine.compact();
            return Ok(RelayApplyOutcome::AppliedHumanVerified);
        }
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        let _ = request_hitl_mutation_for_namespace(&conn, &format!("RELAY-DEP-REQ-{}", event.event_id), &ex.namespace, &ex.uid, ex.rev_seq, HitlAction::Deprecate, "relay_sync_unverified", "unverified relay deprecation requires HITL approval", trusted_now_iso);
        return Ok(RelayApplyOutcome::QuarantinedProvisional);
    }

    let target_ep = if quorum_met { EpistemicStatus::HumanVerified } else { EpistemicStatus::Provisional };
    if let Some(existing) = existing_opt {
        let existing_hash = compute_node_content_blake3(&existing);
        if existing_hash == computed_hash && event.rev_seq <= existing.rev_seq {
            return Ok(RelayApplyOutcome::IdempotentDuplicate);
        }
        if existing.rev_seq >= event.rev_seq && existing_hash != computed_hash {
            return create_conflict_branch(engine, event, &payload, target_namespace, &format!("split-brain conflict on `{}` (local rev={}, remote rev={})", event.uid, existing.rev_seq, event.rev_seq));
        }
        if !quorum_met && matches!(existing.epistemic_status, EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional) {
            return create_conflict_branch(engine, event, &payload, target_namespace, &format!("unverified remote update to verified node `{}` quarantined", event.uid));
        }
        let ts = next_monotonic_iso(&existing.valid_from, &payload.valid_from);
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        if matches!(existing.epistemic_status, EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional) {
            let mut_id = format!("RELAY-UPD-{}", event.event_id);
            request_hitl_mutation_for_namespace(&conn, &mut_id, &existing.namespace, &existing.uid, existing.rev_seq, HitlAction::ModifyConstitutional, "relay_sync_verified", "quorum-verified relay forward update", &ts)
                .map_err(|e| format!("HITL record failed: {e}"))?;
            let sig_ref = format!("relay_event:{}", event.event_id);
            for signer in &verified_signers {
                let _ = record_hitl_approval(&conn, &mut_id, signer, "relay_quorum_verified", Some(&sig_ref), &ts);
            }
            approve_hitl_mutation(&conn, &mut_id, &ts).map_err(|e| format!("HITL approve failed: {e}"))?;
        } else if existing.epistemic_status == EpistemicStatus::Provisional && target_ep == EpistemicStatus::HumanVerified {
            let mut_id = format!("RELAY-PROM-UPD-{}", event.event_id);
            request_hitl_mutation_for_namespace(&conn, &mut_id, &existing.namespace, &existing.uid, existing.rev_seq, HitlAction::PromoteTeachRule, "relay_sync_verified", "quorum-verified relay promotion update", &ts)
                .map_err(|e| format!("HITL record failed: {e}"))?;
            let sig_ref = format!("relay_event:{}", event.event_id);
            for signer in &verified_signers {
                let _ = record_hitl_approval(&conn, &mut_id, signer, "relay_quorum_verified", Some(&sig_ref), &ts);
            }
            approve_hitl_mutation(&conn, &mut_id, &ts).map_err(|e| format!("HITL approve failed: {e}"))?;
        }
        conn.execute(
            "UPDATE nodes SET title=?3, body=?4, reversibility=?5, epistemic_status=?6, sensitivity=?7, valid_from=?8, review_horizon_days=?9, change_reason=?10, updated_at=?8 WHERE namespace=?1 AND uid=?2",
            params![existing.namespace, existing.uid, payload.title, payload.body, payload.reversibility.as_str(), target_ep.as_str(), payload.sensitivity.as_str(), ts, payload.review_horizon_days, format!("relay_sync:{}", event.event_id)],
        ).map_err(|e| format!("relay forward update failed: {e}"))?;
        if event.rev_seq > existing.rev_seq + 1 {
            if target_ep == EpistemicStatus::HumanVerified {
                let mut_id = format!("RELAY-REV-{}", event.event_id);
                let _ = request_hitl_mutation_for_namespace(&conn, &mut_id, &existing.namespace, &existing.uid, existing.rev_seq + 1, HitlAction::ModifyConstitutional, "relay_sync_verified", "quorum-verified relay rev_seq sync", &ts);
                let _ = approve_hitl_mutation(&conn, &mut_id, &ts);
            }
            let _ = conn.execute("UPDATE nodes SET rev_seq=?3 WHERE namespace=?1 AND uid=?2", params![existing.namespace, existing.uid, event.rev_seq]);
        }
        let updated = get_node_by_namespace_and_uid(&conn, &existing.namespace, &existing.uid).map_err(|e| format!("DB reload failed: {e}"))?.ok_or_else(|| "updated node disappeared".to_string())?;
        let indexed = IndexedNode::from_record(&updated);
        let vec = if indexed.is_live_recallable() { crate::bpe_budget::embed_node_passage(engine.embedder().as_ref(), updated.node_type, &updated.title, &updated.body) } else { Vec::new() };
        engine.rcu().upsert_node(Some(&conn), indexed, vec, &updated.updated_at).map_err(|e| format!("RCU upsert failed: {e}"))?;
        drop(conn);
        if quorum_met {
            let _ = engine.compact();
        }
        return Ok(if quorum_met { RelayApplyOutcome::AppliedHumanVerified } else { RelayApplyOutcome::QuarantinedProvisional });
    }

    let stage = if event.kind == RelayEventKind::DeprecateNode { StageStatus::Deprecated } else { StageStatus::Active };
    let attestation = if target_ep == EpistemicStatus::HumanVerified {
        ApprovalAttestation::RelayQuorum {
            event_id: event.event_id.clone(),
            verified_signers,
        }
    } else {
        ApprovalAttestation::Provisional
    };
    let inserted = engine
        .insert_node_attested(
            &build_new_node(event.uid.clone(), target_namespace, &payload, target_ep, stage, &event.created_at),
            &attestation,
        )
        .map_err(|e| format!("relay node insert failed: {e}"))?;
    if event.rev_seq > 1 || !quorum_met {
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        if event.rev_seq > 1 {
            if target_ep == EpistemicStatus::HumanVerified {
                let mut_id = format!("RELAY-INS-REV-{}", event.event_id);
                let _ = request_hitl_mutation_for_namespace(&conn, &mut_id, &inserted.namespace, &inserted.uid, inserted.rev_seq, HitlAction::ModifyConstitutional, "relay_sync_verified", "quorum-verified relay rev_seq sync", trusted_now_iso);
                let _ = approve_hitl_mutation(&conn, &mut_id, trusted_now_iso);
            }
            let _ = conn.execute("UPDATE nodes SET rev_seq=?3 WHERE namespace=?1 AND uid=?2", params![inserted.namespace, inserted.uid, event.rev_seq]);
        }
        if !quorum_met {
            let _ = request_hitl_mutation_for_namespace(&conn, &format!("RELAY-PROM-{}", event.event_id), &inserted.namespace, &inserted.uid, event.rev_seq.max(inserted.rev_seq), HitlAction::PromoteTeachRule, "relay_sync_provisional", "quarantined relay event without maintainer quorum", trusted_now_iso);
        }
    }
    if quorum_met {
        let _ = engine.compact();
    }
    Ok(if quorum_met { RelayApplyOutcome::AppliedHumanVerified } else { RelayApplyOutcome::QuarantinedProvisional })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::nodes::{get_node_by_uid, list_pending_hitl_mutations};
    use crate::maintainers::format_test_ring_pubkey;

    fn test_maintainers() -> (MaintainersRegistry, [u8; 32], [u8; 32], [u8; 32]) {
        let k_a = [0x11u8; 32];
        let k_b = [0x22u8; 32];
        let k_c = [0x33u8; 32];
        let toml = format!(
            "[[maintainers]]\nid = \"alice\"\npubkey = \"{}\"\n\n\
             [[maintainers]]\nid = \"bob\"\npubkey = \"{}\"\n\n\
             [[maintainers]]\nid = \"carol\"\npubkey = \"{}\"\nrevoked_after = \"2025-01-01\"\n",
            format_test_ring_pubkey(&k_a),
            format_test_ring_pubkey(&k_b),
            format_test_ring_pubkey(&k_c),
        );
        (MaintainersRegistry::from_toml_str(&toml).unwrap(), k_a, k_b, k_c)
    }

    fn seed_node(engine: &CortexEngine, uid: &str, ns: &str, nt: NodeType, rev: Reversibility, ep: EpistemicStatus, sens: Sensitivity) -> NodeRecord {
        engine
            .insert_node_attested(
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: nt,
                    title: format!("Title {uid}"),
                    body: format!("Body {uid}"),
                    reversibility: rev,
                    epistemic_status: ep,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(sens),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "relay-test-seed".to_string(),
                },
            )
            .expect("seed node")
    }

    #[test]
    fn enforces_namespace_local_only_isolation_high_risk_downgrade_tombstone_quorum_and_signing_bindings() {
        let eng = CortexEngine::open_in_memory().expect("engine");
        let (reg, k_a, k_b, k_c) = test_maintainers();

        // #64: Cross-namespace and LocalOnly isolation on UpsertNode and RedactedTombstone.
        let other_ns = seed_node(&eng, "ADR-OTHER-NS", "ns-other", NodeType::Decision, Reversibility::TwoWayDoor, EpistemicStatus::HumanVerified, Sensitivity::Shareable);
        let local_n = seed_node(&eng, "ADR-LOCAL-1", "ns-main", NodeType::Decision, Reversibility::TwoWayDoor, EpistemicStatus::HumanVerified, Sensitivity::LocalOnly);

        let mut tomb_other = build_redacted_tombstone_event("proj", &other_ns.uid, 2, "k1", "2026-11-20T00:00:00Z");
        tomb_other.signatures.push(sign_relay_event_test_ring("alice", &k_a, &tomb_other));
        tomb_other.signatures.push(sign_relay_event_test_ring("bob", &k_b, &tomb_other));
        let _ = apply_relay_event_to_engine_at(&eng, "proj", &tomb_other, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z")
            .expect("isolated ns-main tombstone is a no-op for ns-other");
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let untouched = get_node_by_namespace_and_uid(&conn, "ns-other", &other_ns.uid)
                .unwrap()
                .expect("ns-other node remains intact");
            assert_eq!(untouched.stage_status, StageStatus::Active);
        }

        let mut tomb_local = build_redacted_tombstone_event("proj", &local_n.uid, 2, "k1", "2026-11-20T00:00:00Z");
        tomb_local.signatures.push(sign_relay_event_test_ring("alice", &k_a, &tomb_local));
        tomb_local.signatures.push(sign_relay_event_test_ring("bob", &k_b, &tomb_local));
        assert!(
            apply_relay_event_to_engine_at(&eng, "proj", &tomb_local, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z")
                .unwrap_err()
                .contains(RELAY_ISOLATION_DENIED_ERR)
        );

        // #65: Inbound TwoWayDoor update targeting existing OneWayDoor MUST require 2-of-N quorum!
        let existing_owd = seed_node(&eng, "ADR-OWD-1", "ns-main", NodeType::Decision, Reversibility::OneWayDoor, EpistemicStatus::HumanVerified, Sensitivity::Shareable);
        let mut fake_downgrade = existing_owd.clone();
        fake_downgrade.rev_seq = 2;
        fake_downgrade.reversibility = Reversibility::TwoWayDoor;
        fake_downgrade.body = "Downgraded body".to_string();
        fake_downgrade.valid_from = "2026-11-20T00:00:00Z".to_string();
        let mut ev_dg = export_shareable_event_from_node("proj", &fake_downgrade, None, None, "2026-11-20T00:00:00Z").unwrap();
        ev_dg.signatures.push(sign_relay_event_test_ring("alice", &k_a, &ev_dg));
        // Only 1 signature -> MUST NOT overwrite existing OneWayDoor (quarantined into conflict branch)!
        let dg_out = apply_relay_event_to_engine_at(&eng, "proj", &ev_dg, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z").unwrap();
        assert!(matches!(dg_out, RelayApplyOutcome::ConflictBranchCreated { .. }), "got {dg_out:?}");

        // #69: Backdating event.created_at to 2024 cannot revive Carol (revoked_after=2025-01-01)!
        let mut ev_backdated = export_shareable_event_from_node("proj", &fake_downgrade, None, None, "2024-01-01T00:00:00Z").unwrap();
        ev_backdated.signatures.push(sign_relay_event_test_ring("alice", &k_a, &ev_backdated));
        ev_backdated.signatures.push(sign_relay_event_test_ring("carol", &k_c, &ev_backdated));
        let bd_out = apply_relay_event_to_engine_at(&eng, "proj", &ev_backdated, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z").unwrap();
        assert!(matches!(bd_out, RelayApplyOutcome::ConflictBranchCreated { .. }), "backdated revoked key must not satisfy quorum");

        // #69: Flipping kind or sensitivity or created_at invalidates canonical_relay_signing_payload!
        let base_payload = canonical_relay_signing_payload(&ev_dg);
        let mut flipped_kind = ev_dg.clone();
        flipped_kind.kind = RelayEventKind::DeprecateNode;
        assert_ne!(base_payload, canonical_relay_signing_payload(&flipped_kind));
        let mut flipped_sens = ev_dg.clone();
        flipped_sens.sensitivity = Sensitivity::Public;
        assert_ne!(base_payload, canonical_relay_signing_payload(&flipped_sens));
        let mut flipped_ts = ev_dg.clone();
        flipped_ts.created_at = "2020-01-01T00:00:00Z".to_string();
        assert_ne!(base_payload, canonical_relay_signing_payload(&flipped_ts));

        // #69: Payload tags/valid_from/valid_until affect compute_relay_payload_blake3!
        let mut p1 = ev_dg.plaintext.clone().unwrap();
        let h1 = compute_relay_payload_blake3(&p1);
        p1.tags.push("injected".to_string());
        assert_ne!(h1, compute_relay_payload_blake3(&p1));

        // #67: Unsigned RedactedTombstone queues PENDING Deprecate HITL instead of auto-deprecating!
        let tomb_unsigned = build_redacted_tombstone_event("proj", "ADR-OWD-1", 2, "k1", "2026-11-21T00:00:00Z");
        assert_eq!(
            apply_relay_event_to_engine_at(&eng, "proj", &tomb_unsigned, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z").unwrap(),
            RelayApplyOutcome::QuarantinedProvisional
        );
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            assert_eq!(get_node_by_uid(&conn, "ADR-OWD-1").unwrap().unwrap().stage_status, StageStatus::Active);
            let pending = list_pending_hitl_mutations(&conn, 50).unwrap();
            assert!(pending.iter().any(|m| m.target_uid == "ADR-OWD-1" && m.requested_action == "DEPRECATE"));
        }

        // #67: 2-of-2 quorum-signed RedactedTombstone deprecates cleanly!
        let mut tomb_signed = build_redacted_tombstone_event("proj", "ADR-OWD-1", 2, "k1", "2026-11-21T00:01:00Z");
        tomb_signed.signatures.push(sign_relay_event_test_ring("alice", &k_a, &tomb_signed));
        tomb_signed.signatures.push(sign_relay_event_test_ring("bob", &k_b, &tomb_signed));
        assert_eq!(
            apply_relay_event_to_engine_at(&eng, "proj", &tomb_signed, None, Some(&reg), "ns-main", "2026-11-23T00:00:00Z").unwrap(),
            RelayApplyOutcome::RedactedTombstoneApplied
        );
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(get_node_by_uid(&conn, "ADR-OWD-1").unwrap().unwrap().stage_status, StageStatus::Deprecated);
    }

    #[test]
    fn next_monotonic_iso_always_sorts_strictly_greater_than_floor() {
        // Strictly greater candidate is returned verbatim.
        assert_eq!(
            next_monotonic_iso("2026-01-01T00:00:00Z", "2026-01-01T00:00:05Z"),
            "2026-01-01T00:00:05Z"
        );

        let cases = [
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"),
            ("2026-01-01T00:00:00Z", "2025-12-31T23:59:59Z", "2026-01-01T00:00:01Z"),
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.500Z", "2026-01-01T00:00:01Z"),
            ("2026-01-01T00:00:00.999999Z", "2026-01-01T00:00:00.500Z", "2026-01-01T00:00:01Z"),
            ("2026-01-01T00:00:59Z", "2026-01-01T00:00:59Z", "2026-01-01T00:01:00Z"),
            ("2024-02-28T23:59:59Z", "2024-02-28T23:59:59Z", "2024-02-29T00:00:00Z"),
            ("2026-02-28T23:59:59Z", "2026-02-28T23:59:59Z", "2026-03-01T00:00:00Z"),
            ("2026-12-31T23:59:59.999Z", "2026-12-31T23:59:59Z", "2027-01-01T00:00:00Z"),
        ];
        for (floor, cand, expected) in cases {
            let got = next_monotonic_iso(floor, cand);
            assert_eq!(got, expected, "floor={floor} cand={cand}");
            assert!(
                got.as_str() > floor,
                "bumped `{got}` must sort strictly > `{floor}`"
            );
        }

        // Edge cases (max 4-digit year rollover and non-ISO fallback) still sort strictly > floor.
        for floor in ["9999-12-31T23:59:59Z", "legacy-ts"] {
            let got = next_monotonic_iso(floor, floor);
            assert!(
                got.as_str() > floor,
                "fallback `{got}` must sort strictly > `{floor}`"
            );
        }
    }

    #[test]
    fn relay_sync_enforces_rbac_scopes_required_roles_and_deny_overrides_allow_veto() {
        let eng = CortexEngine::open_in_memory().expect("engine");
        let k_sec = [0x91u8; 32];
        let k_arch = [0x92u8; 32];
        let k_ui = [0x93u8; 32];
        let toml = format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{}\"\nscopes = [\"crates/auth/**\"]\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{}\"\n\
             [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{}\"\nscopes = [\"crates/ui/**\"]\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n",
            format_test_ring_pubkey(&k_sec),
            format_test_ring_pubkey(&k_arch),
            format_test_ring_pubkey(&k_ui),
        );
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
        let now = "2026-11-26T12:00:00Z";

        let auth_payload = RelayEventPayload {
            title: "Auth Token Binding".into(),
            body: "path_globs: [\"crates/auth/**\"]\nBind JWT tokens to tenant claims.".into(),
            node_type: NodeType::Decision,
            reversibility: Reversibility::OneWayDoor,
            sensitivity: Sensitivity::Shareable,
            tags: vec!["security".into()],
            valid_from: "2026-11-26T10:00:00Z".into(),
            valid_until: None,
            review_horizon_days: 90,
        };
        let hash = compute_relay_payload_blake3(&auth_payload);
        let make_ev = |uid: &str, id: &str| RelaySyncEvent {
            event_id: id.into(),
            project_id: "proj".into(),
            uid: uid.into(),
            rev_seq: 1,
            content_blake3: hash.clone(),
            kind: RelayEventKind::UpsertNode,
            sensitivity: Sensitivity::Shareable,
            plaintext: Some(auth_payload.clone()),
            encrypted: None,
            signatures: Vec::new(),
            created_at: "2026-11-26T10:00:00Z".into(),
        };

        // 1. UI maintainer + Architect lack required `security` role & UI is out of scope -> quarantined!
        let mut ev_missing_role = make_ev("ADR-RLY-1", "evt-rly-1");
        ev_missing_role
            .signatures
            .push(sign_relay_event_test_ring("bob-arch", &k_arch, &ev_missing_role));
        ev_missing_role
            .signatures
            .push(sign_relay_event_test_ring("carol-ui", &k_ui, &ev_missing_role));
        let out_missing = apply_relay_event_to_engine_at(
            &eng, "proj", &ev_missing_role, None, Some(&reg), "ns-main", now,
        )
        .expect("apply missing role");
        assert_eq!(out_missing, RelayApplyOutcome::QuarantinedProvisional);

        // 2. Security + Architect satisfy scope, quorum 2, and required role -> HumanVerified!
        let mut ev_ok = make_ev("ADR-RLY-2", "evt-rly-2");
        ev_ok
            .signatures
            .push(sign_relay_event_test_ring("alice-sec", &k_sec, &ev_ok));
        ev_ok
            .signatures
            .push(sign_relay_event_test_ring("bob-arch", &k_arch, &ev_ok));
        let out_ok = apply_relay_event_to_engine_at(
            &eng, "proj", &ev_ok, None, Some(&reg), "ns-main", now,
        )
        .expect("apply ok");
        assert_eq!(out_ok, RelayApplyOutcome::AppliedHumanVerified);

        // 3. Same 2 valid approvals + 1 veto from architect -> deny-overrides-allow -> quarantined!
        let mut ev_vetoed = make_ev("ADR-RLY-3", "evt-rly-3");
        ev_vetoed
            .signatures
            .push(sign_relay_event_test_ring("alice-sec", &k_sec, &ev_vetoed));
        ev_vetoed
            .signatures
            .push(sign_relay_event_test_ring("bob-arch", &k_arch, &ev_vetoed));
        ev_vetoed
            .signatures
            .push(sign_relay_event_veto_test_ring("bob-arch", &k_arch, &ev_vetoed));
        let out_vetoed = apply_relay_event_to_engine_at(
            &eng, "proj", &ev_vetoed, None, Some(&reg), "ns-main", now,
        )
        .expect("apply vetoed");
        assert_eq!(out_vetoed, RelayApplyOutcome::QuarantinedProvisional);
    }

    #[test]
    fn h9_relay_sync_unconditionally_rejects_constitutional_and_axiom_mutations_and_attests_relay_quorum() {
        use std::collections::BTreeSet;

        let eng = CortexEngine::open_in_memory().expect("engine");
        let k_a = [0xa1u8; 32];
        let k_b = [0xa2u8; 32];
        let toml = format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{}\"\n\
             [[maintainers]]\nid = \"bob\"\nrole = \"security\"\npubkey = \"{}\"\n",
            format_test_ring_pubkey(&k_a),
            format_test_ring_pubkey(&k_b),
        );
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
        let now = "2026-11-26T14:00:00Z";

        // 1. Seed a real local `CONSTITUTIONAL` axiom (`AX-001`) via `sync_constitution_axioms`
        //    AND a `HumanVerified` `NodeType::Axiom` (`AX-HV-002`).
        let synced_count = eng
            .sync_constitution_axioms("ns-main", "2026-11-26T10:00:00Z")
            .expect("sync constitution axioms");
        assert!(synced_count >= 1, "expected at least one synced constitution axiom");
        let ax_uid = eng
            .constitution()
            .axioms
            .first()
            .expect("default profile has at least one axiom")
            .id
            .clone();
        let ax_before = {
            let conn = eng.cortex_pool().acquire().expect("conn");
            get_node_by_uid(&conn, &ax_uid).expect("get").expect("ax exists")
        };
        assert_eq!(ax_before.epistemic_status, EpistemicStatus::Constitutional);
        assert!(eng.rcu().load_snapshot().find_live_node(&ax_uid).is_some());

        let hv_axiom = eng
            .insert_node_attested(
                &NewNode {
                    uid: "AX-HV-002".into(),
                    namespace: "ns-main".into(),
                    node_type: NodeType::Axiom,
                    title: "Local HV Axiom".into(),
                    body: "Immutable axiom body.".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-26T10:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(365),
                    created_at: "2026-11-26T10:00:00Z".into(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "h9-test".into(),
                },
            )
            .expect("insert hv axiom");
        assert_eq!(hv_axiom.node_type, NodeType::Axiom);

        // 2. 2-of-2 quorum-signed `UpsertNode` targeting `AX-001` MUST fail with `ConstitutionalMutationForbidden`!
        let hostile_payload = RelayEventPayload {
            title: "Subverted Axiom".into(),
            body: "Attacker overwrite of local constitutional axiom.".into(),
            node_type: NodeType::Decision,
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Sensitivity::Shareable,
            tags: vec!["tamper".into()],
            valid_from: "2026-11-26T13:00:00Z".into(),
            valid_until: None,
            review_horizon_days: 30,
        };
        let hostile_hash = compute_relay_payload_blake3(&hostile_payload);
        for (target_uid, kind, event_id, payload_opt) in [
            (ax_uid.as_str(), RelayEventKind::UpsertNode, "evt-h9-upsert", Some(hostile_payload.clone())),
            (ax_uid.as_str(), RelayEventKind::DeprecateNode, "evt-h9-deprecate", None),
            (ax_uid.as_str(), RelayEventKind::RedactedTombstone, "evt-h9-tomb", None),
            ("AX-HV-002", RelayEventKind::UpsertNode, "evt-h9-hv-axiom", Some(hostile_payload.clone())),
        ] {
            let mut ev = RelaySyncEvent {
                event_id: event_id.into(),
                project_id: "proj".into(),
                uid: target_uid.into(),
                rev_seq: 99,
                content_blake3: if payload_opt.is_some() {
                    hostile_hash.clone()
                } else {
                    blake3::hash(format!("tomb:{target_uid}").as_bytes()).to_hex().to_string()
                },
                kind,
                sensitivity: Sensitivity::Shareable,
                plaintext: payload_opt,
                encrypted: None,
                signatures: Vec::new(),
                created_at: "2026-11-26T13:00:00Z".into(),
            };
            ev.signatures.push(sign_relay_event_test_ring("alice", &k_a, &ev));
            ev.signatures.push(sign_relay_event_test_ring("bob", &k_b, &ev));
            let err = apply_relay_event_to_engine_at(&eng, "proj", &ev, None, Some(&reg), "ns-main", now)
                .expect_err("remote mutation targeting constitutional/axiom node must fail closed")
                .to_string();
            assert!(
                err.contains(CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR),
                "{event_id}: expected {CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR}, got {err}"
            );
        }

        // Verify SQLite & RcuIndex are 100% untouched (no rev bump, no body overwrite, no conflict branch).
        {
            let conn = eng.cortex_pool().acquire().expect("conn");
            let ax_after = get_node_by_uid(&conn, &ax_uid).expect("get").expect("ax");
            assert_eq!(ax_after.rev_seq, ax_before.rev_seq);
            assert_eq!(ax_after.body, ax_before.body);
            assert_eq!(ax_after.epistemic_status, EpistemicStatus::Constitutional);
            assert_eq!(ax_after.stage_status, StageStatus::Active);
            let hv_after = get_node_by_uid(&conn, "AX-HV-002").expect("get").expect("hv ax");
            assert_eq!(hv_after.body, "Immutable axiom body.");
            let conflict_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM nodes WHERE uid LIKE 'CONFLICT-%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(conflict_count, 0, "rejected constitutional mutation must not create conflict branches");
        }
        assert_eq!(
            eng.rcu().load_snapshot().find_live_node(&ax_uid).expect("ax still live in RCU").body,
            ax_before.body
        );

        // 3. Legitimate 2-of-2 quorum-signed non-constitutional `UpsertNode` inserts via
        //    `ApprovalAttestation::RelayQuorum` and records both verified signers in `hitl_approvals`.
        let leg_payload = RelayEventPayload {
            title: "Legitimate Quorum Decision".into(),
            body: "Use strict TLS 1.3 between internal services.".into(),
            node_type: NodeType::Decision,
            reversibility: Reversibility::OneWayDoor,
            sensitivity: Sensitivity::Shareable,
            tags: vec!["tls".into()],
            valid_from: "2026-11-26T13:30:00Z".into(),
            valid_until: None,
            review_horizon_days: 180,
        };
        let mut ev_ok = RelaySyncEvent {
            event_id: "evt-h9-ok".into(),
            project_id: "proj".into(),
            uid: "ADR-H9-QUORUM".into(),
            rev_seq: 1,
            content_blake3: compute_relay_payload_blake3(&leg_payload),
            kind: RelayEventKind::UpsertNode,
            sensitivity: Sensitivity::Shareable,
            plaintext: Some(leg_payload),
            encrypted: None,
            signatures: Vec::new(),
            created_at: "2026-11-26T13:30:00Z".into(),
        };
        ev_ok.signatures.push(sign_relay_event_test_ring("alice", &k_a, &ev_ok));
        ev_ok.signatures.push(sign_relay_event_test_ring("bob", &k_b, &ev_ok));
        let out = apply_relay_event_to_engine_at(&eng, "proj", &ev_ok, None, Some(&reg), "ns-main", now)
            .expect("legitimate quorum upsert succeeds");
        assert_eq!(out, RelayApplyOutcome::AppliedHumanVerified);

        let conn = eng.cortex_pool().acquire().expect("conn");
        let approvals = crate::db::list_hitl_approvals_for_mutation(&conn, "INSERT:ADR-H9-QUORUM")
            .expect("list approvals");
        assert_eq!(approvals.len(), 2);
        assert!(approvals.iter().all(|a| {
            a.channel == "relay_quorum_verified"
                && a.signature.as_deref() == Some("relay_event:evt-h9-ok")
        }));
        let signers: BTreeSet<&str> = approvals.iter().map(|a| a.reviewer_id.as_str()).collect();
        assert_eq!(signers, BTreeSet::from(["alice", "bob"]));

        // `H9`: Even on a FRESH insert (`existing_opt.is_none()`), a remote `NodeType::Axiom`
        // payload signed by full quorum MUST be unconditionally rejected!
        let fresh_axiom_payload = RelayEventPayload {
            title: "Forged Fresh Remote Axiom".into(),
            body: "Attempt to inject a constitutional axiom over relay.".into(),
            node_type: NodeType::Axiom,
            reversibility: Reversibility::OneWayDoor,
            sensitivity: Sensitivity::Shareable,
            tags: vec!["constitutional".into()],
            valid_from: "2026-11-26T13:35:00Z".into(),
            valid_until: None,
            review_horizon_days: 365,
        };
        let mut ev_fresh_axiom = RelaySyncEvent {
            event_id: "evt-h9-fresh-axiom".into(),
            project_id: "proj".into(),
            uid: "AX-REMOTE-FRESH-999".into(),
            rev_seq: 1,
            content_blake3: compute_relay_payload_blake3(&fresh_axiom_payload),
            kind: RelayEventKind::UpsertNode,
            sensitivity: Sensitivity::Shareable,
            plaintext: Some(fresh_axiom_payload),
            encrypted: None,
            signatures: Vec::new(),
            created_at: "2026-11-26T13:35:00Z".into(),
        };
        ev_fresh_axiom
            .signatures
            .push(sign_relay_event_test_ring("alice", &k_a, &ev_fresh_axiom));
        ev_fresh_axiom
            .signatures
            .push(sign_relay_event_test_ring("bob", &k_b, &ev_fresh_axiom));
        let fresh_err = apply_relay_event_to_engine_at(
            &eng,
            "proj",
            &ev_fresh_axiom,
            None,
            Some(&reg),
            "ns-main",
            now,
        )
        .expect_err("H9: fresh remote NodeType::Axiom insert must be rejected unconditionally");
        assert!(
            fresh_err.contains(CONSTITUTIONAL_MUTATION_FORBIDDEN_ERR),
            "unexpected err: {fresh_err}"
        );
    }
}
