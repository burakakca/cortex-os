//! Phase P2: Authenticated E2EE envelope (`BLAKE3` XOF + Encrypt-then-MAC), local `0600` DEK
//! keyring with cryptographic shredding, signed logical event export/verification, split-brain
//! conflict quarantine (never silent LWW), and local re-embedding sync apply.

#![forbid(unsafe_code)]

use crate::db::nodes::{approve_hitl_mutation, get_node_by_uid, request_hitl_mutation};
use crate::ipc_auth::{constant_time_eq, fill_os_csprng_bytes};
use crate::maintainers::{
    MaintainersRegistry, sign_adr_ssh_keygen, sign_adr_test_ring, verify_adr_signature,
};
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

pub const LOCAL_ONLY_EGRESS_FORBIDDEN: &str = "LOCAL_ONLY_EGRESS_FORBIDDEN";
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEventSignature {
    pub signer_id: String,
    pub signature: String,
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
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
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

    pub fn insert_dek(&mut self, key_id: impl Into<String>, key: &[u8; 32]) {
        self.keys.insert(key_id.into(), encode_hex_lower(key));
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

fn hash_logical_content(nt: NodeType, title: &str, body: &str, rev: Reversibility, sens: Sensitivity, horizon: i64) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-relay-node-content-v1\0");
    for field in [nt.as_str(), title, body, rev.as_str(), sens.as_str()] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    h.update(&horizon.to_le_bytes());
    h.finalize().to_hex().to_string()
}

pub fn compute_relay_payload_blake3(p: &RelayEventPayload) -> String {
    hash_logical_content(p.node_type, &p.title, &p.body, p.reversibility, p.sensitivity, p.review_horizon_days)
}

pub fn compute_node_content_blake3(n: &NodeRecord) -> String {
    hash_logical_content(n.node_type, &n.title, &n.body, n.reversibility, n.sensitivity, n.review_horizon_days)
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

/// Canonical signing payload binding `(project_id, event_id, uid, rev_seq, content_blake3)`.
pub fn canonical_relay_signing_payload(event: &RelaySyncEvent) -> String {
    format!(
        "{RELAY_SIGNING_NAMESPACE}\nproject_id:{}\nevent_id:{}\nuid:{}\nrev_seq:{}\ncontent_blake3:{}\n",
        event.project_id.trim(), event.event_id.trim(), event.uid.trim(), event.rev_seq,
        event.content_blake3.trim().to_ascii_lowercase(),
    )
}

pub fn relay_signing_digest_hex(event: &RelaySyncEvent) -> String {
    blake3::hash(canonical_relay_signing_payload(event).as_bytes()).to_hex().to_string()
}

pub fn sign_relay_event_test_ring(maintainer_id: &str, key: &[u8; 32], event: &RelaySyncEvent) -> RelayEventSignature {
    let digest = relay_signing_digest_hex(event);
    RelayEventSignature { signer_id: maintainer_id.trim().to_string(), signature: sign_adr_test_ring(maintainer_id, key, &event.uid, &digest) }
}

pub fn sign_relay_event_ssh_keygen(privkey_path: &Path, maintainer_id: &str, event: &RelaySyncEvent) -> io::Result<RelayEventSignature> {
    let digest = relay_signing_digest_hex(event);
    Ok(RelayEventSignature { signer_id: maintainer_id.trim().to_string(), signature: sign_adr_ssh_keygen(privkey_path, &event.uid, &digest)? })
}

/// Verify all signatures against active non-revoked maintainers, returning distinct verified signer IDs.
pub fn verify_relay_event_signatures(registry: &MaintainersRegistry, event: &RelaySyncEvent, reference_iso: &str) -> Vec<String> {
    let digest = relay_signing_digest_hex(event);
    let mut seen = HashSet::new();
    let mut verified = Vec::new();
    for sig in &event.signatures {
        if let Some(id) = verify_adr_signature(registry, &event.uid, &digest, &sig.signature, Some(&sig.signer_id), reference_iso)
            && seen.insert(id.clone())
        {
            verified.push(id);
        }
    }
    verified
}

fn next_monotonic_iso(floor_iso: &str, candidate_iso: &str) -> String {
    if candidate_iso > floor_iso {
        return candidate_iso.to_string();
    }
    floor_iso.strip_suffix('Z').map(|p| format!("{p}1Z")).unwrap_or_else(|| format!("{floor_iso}.000000001Z"))
}

fn check_quorum(maintainers_opt: Option<&MaintainersRegistry>, event: &RelaySyncEvent, is_high_risk: bool) -> bool {
    let Some(reg) = maintainers_opt.filter(|r| !r.maintainers.is_empty()) else { return false };
    verify_relay_event_signatures(reg, event, &event.created_at).len() >= reg.effective_quorum(is_high_risk, &event.created_at)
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
        if get_node_by_uid(&conn, &conflict_uid).map_err(|e| format!("DB lookup failed: {e}"))?.is_some() {
            return Ok(RelayApplyOutcome::ConflictBranchCreated { conflict_uid });
        }
    }
    let rec = engine
        .insert_node(&build_new_node(conflict_uid.clone(), ns, payload, EpistemicStatus::Provisional, StageStatus::Active, &event.created_at))
        .map_err(|e| format!("conflict branch insert failed: {e}"))?;
    let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
    let mut_id = format!("RELAY-CONFLICT-{}-{short_hash}", event.event_id);
    request_hitl_mutation(&conn, &mut_id, &rec.uid, rec.rev_seq, HitlAction::PromoteTeachRule, "relay_sync_conflict", reason, &event.created_at)
        .map_err(|e| format!("conflict HITL enqueue failed: {e}"))?;
    Ok(RelayApplyOutcome::ConflictBranchCreated { conflict_uid })
}

/// Apply an inbound `RelaySyncEvent` into the local `CortexEngine`: enforces `local_only`
/// rejection, DEK decryption, maintainer quorum gating, split-brain conflict branching
/// (never silent LWW), and fresh local re-embedding.
pub fn apply_relay_event_to_engine(
    engine: &CortexEngine,
    project_id: &str,
    event: &RelaySyncEvent,
    keyring_opt: Option<&LocalDekKeyring>,
    maintainers_opt: Option<&MaintainersRegistry>,
    target_namespace: &str,
) -> Result<RelayApplyOutcome, String> {
    if event.project_id.trim() != project_id.trim() {
        return Err(format!("RELAY_PROJECT_MISMATCH: event project `{}` != `{project_id}`", event.project_id));
    }
    if event.sensitivity == Sensitivity::LocalOnly {
        return Err(format!("{LOCAL_ONLY_EGRESS_FORBIDDEN}: inbound local_only event `{}` rejected", event.event_id));
    }
    if event.kind == RelayEventKind::RedactedTombstone {
        let existing = {
            let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
            get_node_by_uid(&conn, &event.uid).map_err(|e| format!("DB lookup failed: {e}"))?
        };
        if let Some(ex) = existing.filter(|n| n.stage_status != StageStatus::Deprecated) {
            let ts = next_monotonic_iso(&ex.valid_from, &event.created_at);
            engine
                .deprecate_node_with_approval(&format!("RELAY-SHRED-{}", event.event_id), &ex.uid, "relay_crypto_shred", "DEK crypto-shredded redacted tombstone", &ts)
                .map_err(|e| format!("tombstone deprecate failed: {e}"))?;
            let _ = engine.compact();
        }
        return Ok(RelayApplyOutcome::RedactedTombstoneApplied);
    }

    let payload = if let Some(ref env) = event.encrypted {
        let kr = keyring_opt.ok_or_else(|| format!("{DEK_SHREDDED_ERR}: no local keyring for encrypted event `{}`", event.event_id))?;
        decrypt_payload_with_keyring(project_id, &event.event_id, env, kr)?
    } else if let Some(ref pt) = event.plaintext {
        pt.clone()
    } else {
        return Err("RELAY_EMPTY_PAYLOAD: event has neither plaintext nor encrypted payload".to_string());
    };
    if payload.sensitivity == Sensitivity::LocalOnly {
        return Err(format!("{LOCAL_ONLY_EGRESS_FORBIDDEN}: decrypted payload for `{}` is local_only", event.uid));
    }
    let computed_hash = compute_relay_payload_blake3(&payload);
    if !constant_time_eq(computed_hash.as_bytes(), event.content_blake3.trim().to_ascii_lowercase().as_bytes()) {
        return Err(format!("RELAY_CONTENT_HASH_MISMATCH: event `{}` content_blake3 mismatch", event.event_id));
    }

    let is_high_risk = matches!(payload.reversibility, Reversibility::OneWayDoor) || matches!(payload.node_type, NodeType::Axiom);
    let quorum_met = check_quorum(maintainers_opt, event, is_high_risk);
    let existing_opt = {
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        get_node_by_uid(&conn, &event.uid).map_err(|e| format!("DB lookup failed: {e}"))?
    };

    if event.kind == RelayEventKind::DeprecateNode
        && let Some(ex) = existing_opt
    {
        if ex.stage_status == StageStatus::Deprecated {
            return Ok(RelayApplyOutcome::IdempotentDuplicate);
        }
        if quorum_met {
            let ts = next_monotonic_iso(&ex.valid_from, &event.created_at);
            engine
                .deprecate_node_with_approval(&format!("RELAY-DEP-{}", event.event_id), &ex.uid, "relay_sync_verified", "verified relay deprecation event", &ts)
                .map_err(|e| format!("relay deprecate failed: {e}"))?;
            let _ = engine.compact();
            return Ok(RelayApplyOutcome::AppliedHumanVerified);
        }
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        let _ = request_hitl_mutation(&conn, &format!("RELAY-DEP-REQ-{}", event.event_id), &ex.uid, ex.rev_seq, HitlAction::Deprecate, "relay_sync_unverified", "unverified relay deprecation requires HITL approval", &event.created_at);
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
            request_hitl_mutation(&conn, &mut_id, &existing.uid, existing.rev_seq, HitlAction::ModifyConstitutional, "relay_sync_verified", "quorum-verified relay forward update", &ts)
                .map_err(|e| format!("HITL record failed: {e}"))?;
            approve_hitl_mutation(&conn, &mut_id, &ts).map_err(|e| format!("HITL approve failed: {e}"))?;
        }
        conn.execute(
            "UPDATE nodes SET title=?2, body=?3, reversibility=?4, epistemic_status=?5, sensitivity=?6, valid_from=?7, review_horizon_days=?8, change_reason=?9, updated_at=?7 WHERE uid=?1",
            params![existing.uid, payload.title, payload.body, payload.reversibility.as_str(), target_ep.as_str(), payload.sensitivity.as_str(), ts, payload.review_horizon_days, format!("relay_sync:{}", event.event_id)],
        ).map_err(|e| format!("relay forward update failed: {e}"))?;
        if event.rev_seq > existing.rev_seq + 1 {
            let _ = conn.execute("UPDATE nodes SET rev_seq=?2 WHERE uid=?1", params![existing.uid, event.rev_seq]);
        }
        let updated = get_node_by_uid(&conn, &existing.uid).map_err(|e| format!("DB reload failed: {e}"))?.ok_or_else(|| "updated node disappeared".to_string())?;
        let indexed = IndexedNode::from_record(&updated);
        let vec = if indexed.is_live_recallable() { engine.embedder().embed_passage(&updated.title, &updated.body) } else { Vec::new() };
        engine.rcu().upsert_node(Some(&conn), indexed, vec, &updated.updated_at).map_err(|e| format!("RCU upsert failed: {e}"))?;
        drop(conn);
        if quorum_met {
            let _ = engine.compact();
        }
        return Ok(if quorum_met { RelayApplyOutcome::AppliedHumanVerified } else { RelayApplyOutcome::QuarantinedProvisional });
    }

    let stage = if event.kind == RelayEventKind::DeprecateNode { StageStatus::Deprecated } else { StageStatus::Active };
    let inserted = engine
        .insert_node(&build_new_node(event.uid.clone(), target_namespace, &payload, target_ep, stage, &event.created_at))
        .map_err(|e| format!("relay node insert failed: {e}"))?;
    if event.rev_seq > 1 || !quorum_met {
        let conn = engine.cortex_pool().acquire().map_err(|e| format!("DB acquire failed: {e}"))?;
        if event.rev_seq > 1 {
            let _ = conn.execute("UPDATE nodes SET rev_seq=?2 WHERE uid=?1", params![inserted.uid, event.rev_seq]);
        }
        if !quorum_met {
            let _ = request_hitl_mutation(&conn, &format!("RELAY-PROM-{}", event.event_id), &inserted.uid, event.rev_seq.max(inserted.rev_seq), HitlAction::PromoteTeachRule, "relay_sync_provisional", "quarantined relay event without maintainer quorum", &event.created_at);
        }
    }
    if quorum_met {
        let _ = engine.compact();
    }
    Ok(if quorum_met { RelayApplyOutcome::AppliedHumanVerified } else { RelayApplyOutcome::QuarantinedProvisional })
}
