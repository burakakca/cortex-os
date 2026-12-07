//! MAC-protected, anti-rollback local attestation store for legitimate PID-1 / `systemd --user`
//! orphan parent sessions (`ADR-0027` §2).

#![forbid(unsafe_code)]

use crate::grants::cli::{
    generate_audit_entry_id, generate_prefixed_id, is_events_store_tamper_error,
};
use crate::grants::store::{
    GrantStoreError, GrantsFileLock, acquire_grants_lock, load_grants_key_readonly,
    load_or_create_grants_key, read_private_file_nofollow, verify_private_dir_strict,
    write_private_file_atomic,
};
use cortex_core::{
    EventsStore,
    grants::{contains_forbidden_terminal_chars, format_unix_to_rfc3339_utc},
    ipc_auth::constant_time_eq,
};
use cortex_sys::proc::ProcInfo;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Component, Path};

pub const REAUTH_SESSIONS_FILENAME: &str = "reauth_sessions.json";
pub const REAUTH_EPOCH_FILENAME: &str = "reauth_epoch.lock";
pub const MAX_REAUTH_SESSIONS: usize = 8;
pub const MAX_REAUTH_STORE_BYTES: usize = 16_384;
pub const REAUTH_TTL_MIN_SECS: u64 = 60;
pub const REAUTH_TTL_DEFAULT_SECS: u64 = 7_200;
pub const REAUTH_TTL_MAX_SECS: u64 = 28_800;
pub const CLOCK_ROLLBACK_TOLERANCE_SECS: u64 = 5;

const REAUTH_STORE_SCHEMA_VERSION: u32 = 1;
const REAUTH_SESSION_MAC_DOMAIN: &[u8] = b"cortex-grants-v1\0reauth_session\0";
const REAUTH_STORE_MAC_DOMAIN: &[u8] = b"cortex-grants-v1\0reauth_store\0";
const REAUTH_EPOCH_MAC_DOMAIN: &[u8] = b"cortex-grants-v1\0reauth_epoch\0";

/// Kernel-birth-pinned, workspace-scoped orphan parent session attestation (`ADR-0027` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthSessionAttestation {
    pub attestation_id: String,
    pub workspace_ns: String,
    pub pid: u32,
    pub start_time_token: u64,
    pub uid: u32,
    pub canonical_exe_path: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub mac_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthSessionsStore {
    schema_version: u32,
    generation: u64,
    updated_at_unix: u64,
    sessions: Vec<ReauthSessionAttestation>,
    store_mac_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthEpochLock {
    schema_version: u32,
    generation: u64,
    updated_at_unix: u64,
    mac_hex: String,
}

fn tampered(detail: impl std::fmt::Display) -> GrantStoreError {
    GrantStoreError::Tampered(format!("POLICY_TAMPER_DETECTED: {detail}"))
}

fn rollback(detail: impl std::fmt::Display) -> GrantStoreError {
    GrantStoreError::RollbackDetected(format!("POLICY_TAMPER_DETECTED: {detail}"))
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
    hasher.update(b"\0");
}

fn compute_attestation_mac(key: &[u8; 32], att: &ReauthSessionAttestation) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(REAUTH_SESSION_MAC_DOMAIN);
    hash_str(&mut hasher, &att.attestation_id);
    hash_str(&mut hasher, &att.workspace_ns);
    hasher.update(&att.pid.to_le_bytes());
    hasher.update(&att.start_time_token.to_le_bytes());
    hasher.update(&att.uid.to_le_bytes());
    hash_str(&mut hasher, &att.canonical_exe_path);
    hasher.update(&att.created_at_unix.to_le_bytes());
    hasher.update(&att.expires_at_unix.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_store_mac(key: &[u8; 32], store: &ReauthSessionsStore) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(REAUTH_STORE_MAC_DOMAIN);
    hasher.update(&store.schema_version.to_le_bytes());
    hasher.update(&store.generation.to_le_bytes());
    hasher.update(&store.updated_at_unix.to_le_bytes());
    hasher.update(&(store.sessions.len() as u64).to_le_bytes());
    for session in &store.sessions {
        hash_str(&mut hasher, &session.attestation_id);
        hash_str(&mut hasher, &session.mac_hex);
    }
    hasher.finalize().to_hex().to_string()
}

fn compute_epoch_mac(key: &[u8; 32], epoch: &ReauthEpochLock) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(REAUTH_EPOCH_MAC_DOMAIN);
    hasher.update(&epoch.schema_version.to_le_bytes());
    hasher.update(&epoch.generation.to_le_bytes());
    hasher.update(&epoch.updated_at_unix.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

fn validate_exe_syntax(raw_exe: &str) -> Result<(), GrantStoreError> {
    let path = Path::new(raw_exe);
    let has_parent = path.components().any(|comp| comp == Component::ParentDir);
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if !raw_exe.starts_with('/')
        || contains_forbidden_terminal_chars(raw_exe)
        || raw_exe.ends_with(" (deleted)")
        || has_parent
        || base.is_empty()
        || base.eq_ignore_ascii_case("cortex")
    {
        return Err(tampered(format!("disallowed exe_path `{raw_exe}`")));
    }
    Ok(())
}

fn canonicalize_clean_exe(raw_exe: &str) -> Result<String, GrantStoreError> {
    validate_exe_syntax(raw_exe)?;
    let canon = fs::canonicalize(raw_exe)
        .map_err(|err| tampered(format!("failed canonicalizing exe_path `{raw_exe}`: {err}")))?;
    let canon_str = canon
        .to_str()
        .ok_or_else(|| tampered("canonical exe_path is not valid UTF-8"))?;
    validate_exe_syntax(canon_str)?;
    Ok(canon_str.to_string())
}

fn verify_entry(key: &[u8; 32], att: &ReauthSessionAttestation) -> bool {
    let expected = compute_attestation_mac(key, att);
    !att.attestation_id.trim().is_empty()
        && !contains_forbidden_terminal_chars(&att.attestation_id)
        && att.workspace_ns.starts_with("ws:")
        && att.workspace_ns.len() >= 11
        && !contains_forbidden_terminal_chars(&att.workspace_ns)
        && att.pid > 1
        && att.expires_at_unix >= att.created_at_unix
        && (att.expires_at_unix - att.created_at_unix) <= REAUTH_TTL_MAX_SECS
        && validate_exe_syntax(&att.canonical_exe_path).is_ok()
        && constant_time_eq(att.mac_hex.as_bytes(), expected.as_bytes())
}

fn load_verified_store(grants_dir: &Path) -> Result<Option<ReauthSessionsStore>, GrantStoreError> {
    if !verify_private_dir_strict(grants_dir)? {
        return Ok(None);
    }
    let store_raw = read_private_file_nofollow(
        &grants_dir.join(REAUTH_SESSIONS_FILENAME),
        MAX_REAUTH_STORE_BYTES,
    )?;
    let epoch_raw = read_private_file_nofollow(
        &grants_dir.join(REAUTH_EPOCH_FILENAME),
        MAX_REAUTH_STORE_BYTES,
    )?;
    if store_raw.is_none() && epoch_raw.is_none() {
        return Ok(None);
    }
    let key = load_grants_key_readonly(grants_dir)?
        .ok_or_else(|| tampered("reauth store present without grants.key"))?;
    let epoch_bytes = epoch_raw.ok_or_else(|| rollback("reauth_epoch.lock missing"))?;
    let epoch: ReauthEpochLock = serde_json::from_slice(&epoch_bytes)
        .map_err(|err| tampered(format!("malformed reauth_epoch.lock JSON: {err}")))?;
    let epoch_mac = compute_epoch_mac(&key, &epoch);
    if epoch.schema_version != REAUTH_STORE_SCHEMA_VERSION
        || !constant_time_eq(epoch.mac_hex.as_bytes(), epoch_mac.as_bytes())
    {
        return Err(tampered("reauth_epoch.lock MAC mismatch"));
    }
    let Some(store_bytes) = store_raw else {
        if epoch.generation > 0 {
            return Err(rollback(format!(
                "store missing at gen={}",
                epoch.generation
            )));
        }
        return Ok(Some(ReauthSessionsStore::default()));
    };
    let store: ReauthSessionsStore = serde_json::from_slice(&store_bytes)
        .map_err(|err| tampered(format!("malformed reauth_sessions.json JSON: {err}")))?;
    let store_mac = compute_store_mac(&key, &store);
    let valid = store.schema_version == REAUTH_STORE_SCHEMA_VERSION
        && store.sessions.len() <= MAX_REAUTH_SESSIONS
        && !(store.generation == 0 && !store.sessions.is_empty())
        && constant_time_eq(store.store_mac_hex.as_bytes(), store_mac.as_bytes())
        && store.sessions.iter().all(|att| verify_entry(&key, att));
    if !valid {
        return Err(tampered("reauth_sessions.json MAC or invariant failure"));
    }
    if store.generation != epoch.generation {
        return Err(rollback(format!(
            "reauth_sessions generation mismatch ({} != reauth_epoch.lock {})",
            store.generation, epoch.generation
        )));
    }
    Ok(Some(store))
}

fn persist_store_locked(
    grants_dir: &Path,
    key: &[u8; 32],
    store: &mut ReauthSessionsStore,
    now_unix: u64,
) -> Result<(), GrantStoreError> {
    if store.sessions.len() > MAX_REAUTH_SESSIONS {
        return Err(GrantStoreError::ResourceLimit(format!(
            "reauth sessions exceed hard cap ({MAX_REAUTH_SESSIONS})"
        )));
    }
    store.schema_version = REAUTH_STORE_SCHEMA_VERSION;
    store.updated_at_unix = now_unix;
    store.store_mac_hex = compute_store_mac(key, store);
    let mut epoch = ReauthEpochLock {
        schema_version: REAUTH_STORE_SCHEMA_VERSION,
        generation: store.generation,
        updated_at_unix: now_unix,
        mac_hex: String::new(),
    };
    epoch.mac_hex = compute_epoch_mac(key, &epoch);
    let epoch_bytes =
        serde_json::to_vec(&epoch).map_err(|err| GrantStoreError::Io(err.to_string()))?;
    let store_bytes =
        serde_json::to_vec(store).map_err(|err| GrantStoreError::Io(err.to_string()))?;
    if epoch_bytes.len() > MAX_REAUTH_STORE_BYTES || store_bytes.len() > MAX_REAUTH_STORE_BYTES {
        return Err(GrantStoreError::ResourceLimit(format!(
            "reauth store exceeds hard cap ({MAX_REAUTH_STORE_BYTES} bytes)"
        )));
    }
    write_private_file_atomic(&grants_dir.join(REAUTH_EPOCH_FILENAME), &epoch_bytes)?;
    write_private_file_atomic(&grants_dir.join(REAUTH_SESSIONS_FILENAME), &store_bytes)
}

fn map_events_err(context: &str, err: rusqlite::Error) -> GrantStoreError {
    let msg = format!("{context}: {err}");
    if is_events_store_tamper_error(&err) {
        GrantStoreError::Tampered(msg)
    } else {
        GrantStoreError::Io(msg)
    }
}

fn record_audit(
    ev_store: &EventsStore,
    action: &str,
    att_id: &str,
    workspace_ns: &str,
    detail_json: &str,
    now_unix: u64,
) -> Result<(), GrantStoreError> {
    ev_store
        .record_grant_audit_entry(
            &generate_audit_entry_id("AUD-REAUTH"),
            "human_tty_pin",
            action,
            Some(att_id),
            workspace_ns,
            detail_json,
            &format_unix_to_rfc3339_utc(now_unix),
        )
        .map_err(|err| map_events_err(action, err))?;
    Ok(())
}

/// Validate a live candidate target process before minting a [`ReauthSessionAttestation`].
pub fn validate_reauth_target_proc(
    info: &ProcInfo,
    expected_uid: u32,
    self_pid: u32,
) -> Result<(u64, String), GrantStoreError> {
    if info.pid <= 1
        || info.pid == self_pid
        || info.pid > i32::MAX as u32
        || info.uid != expected_uid
    {
        return Err(tampered(format!(
            "disallowed target PID {} / UID {}",
            info.pid, info.uid
        )));
    }
    let (Some(start_token), Some(raw_exe)) = (info.start_time_token, info.exe_path.as_deref())
    else {
        return Err(tampered("missing start_time_token or exe_path"));
    };
    Ok((start_token, canonicalize_clean_exe(raw_exe)?))
}

/// Pure attestation matcher enforcing exact `(pid, start_time_token, uid, canonical_exe_path,
/// workspace_ns)`, TTL bounds (`<= 8h`), expiry, and clock rollback tolerance (`5s`).
pub fn attestation_matches_proc(
    att: &ReauthSessionAttestation,
    info: &ProcInfo,
    canonical_exe: &str,
    workspace_ns: &str,
    now_unix: u64,
) -> bool {
    let Some(proc_start) = info.start_time_token else {
        return false;
    };
    info.pid > 1
        && att.pid == info.pid
        && att.start_time_token == proc_start
        && att.uid == info.uid
        && constant_time_eq(att.canonical_exe_path.as_bytes(), canonical_exe.as_bytes())
        && constant_time_eq(att.workspace_ns.as_bytes(), workspace_ns.as_bytes())
        && att.expires_at_unix >= att.created_at_unix
        && (att.expires_at_unix - att.created_at_unix) <= REAUTH_TTL_MAX_SECS
        && now_unix <= att.expires_at_unix
        && now_unix.saturating_add(CLOCK_ROLLBACK_TOLERANCE_SECS) >= att.created_at_unix
}

/// Read-only load and cryptographic verification of all attestations in `$CORTEX_HOME/grants/`.
pub fn load_verified_reauth_sessions(
    grants_dir: &Path,
) -> Result<Vec<ReauthSessionAttestation>, GrantStoreError> {
    Ok(load_verified_store(grants_dir)?.map_or_else(Vec::new, |store| store.sessions))
}

/// Strictly read-only integrity audit of `reauth_sessions.json` and `reauth_epoch.lock` (`DOC-12`).
pub fn audit_reauth_store_readonly(grants_dir: &Path) -> Result<usize, GrantStoreError> {
    Ok(load_verified_reauth_sessions(grants_dir)?.len())
}

/// Verify store integrity and return the active matching [`ReauthSessionAttestation`] if any.
pub fn find_matching_reauth_attestation(
    grants_dir: &Path,
    workspace_ns: &str,
    candidate_proc: &ProcInfo,
    now_unix: u64,
) -> Result<Option<ReauthSessionAttestation>, GrantStoreError> {
    if candidate_proc.pid <= 1 || candidate_proc.start_time_token.is_none() {
        return Ok(None);
    }
    let Some(canon_exe) = candidate_proc
        .exe_path
        .as_deref()
        .and_then(|raw| canonicalize_clean_exe(raw).ok())
    else {
        return Ok(None);
    };
    let sessions = load_verified_reauth_sessions(grants_dir)?;
    Ok(sessions.into_iter().find(|att| {
        attestation_matches_proc(att, candidate_proc, &canon_exe, workspace_ns, now_unix)
    }))
}

/// Mint and atomically persist a verified [`ReauthSessionAttestation`] under `grants.lock`,
/// writing `reauth_epoch.lock` BEFORE `reauth_sessions.json` and recording `REAUTH_SESSION_MINTED`.
#[allow(clippy::too_many_arguments)]
pub fn mint_reauth_session_in_store(
    grants_dir: &Path,
    events_db_path: &Path,
    workspace_ns: &str,
    candidate_proc: &ProcInfo,
    canonical_exe_path: &str,
    start_time_token: u64,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<ReauthSessionAttestation, GrantStoreError> {
    if !(REAUTH_TTL_MIN_SECS..=REAUTH_TTL_MAX_SECS).contains(&ttl_secs)
        || !workspace_ns.starts_with("ws:")
        || workspace_ns.len() < 11
        || contains_forbidden_terminal_chars(workspace_ns)
        || candidate_proc.pid <= 1
        || candidate_proc.pid > i32::MAX as u32
        || candidate_proc
            .start_time_token
            .is_some_and(|tok| tok != start_time_token)
    {
        return Err(tampered("invalid reauth mint parameters"));
    }
    validate_exe_syntax(canonical_exe_path)?;

    let ev_store = EventsStore::open(events_db_path)
        .map_err(|err| map_events_err("open audit ledger before reauth mint", err))?;
    let _lock = acquire_grants_lock(grants_dir)?;
    let key = load_or_create_grants_key(grants_dir)?;
    let mut store = load_verified_store(grants_dir)?.unwrap_or_default();

    store.sessions.retain(|item| {
        let same_ws = constant_time_eq(item.workspace_ns.as_bytes(), workspace_ns.as_bytes());
        item.expires_at_unix >= now_unix && !(same_ws && item.pid == candidate_proc.pid)
    });
    if store.sessions.len() >= MAX_REAUTH_SESSIONS {
        return Err(GrantStoreError::ResourceLimit(format!(
            "reauth sessions cap reached (max {MAX_REAUTH_SESSIONS}); revoke an existing session first"
        )));
    }

    let mut att_id = generate_prefixed_id("REAUTH").map_err(GrantStoreError::Io)?;
    while store
        .sessions
        .iter()
        .any(|item| item.attestation_id == att_id)
    {
        att_id = generate_prefixed_id("REAUTH").map_err(GrantStoreError::Io)?;
    }

    let mut attestation = ReauthSessionAttestation {
        attestation_id: att_id,
        workspace_ns: workspace_ns.to_string(),
        pid: candidate_proc.pid,
        start_time_token,
        uid: candidate_proc.uid,
        canonical_exe_path: canonical_exe_path.to_string(),
        created_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(ttl_secs),
        mac_hex: String::new(),
    };
    attestation.mac_hex = compute_attestation_mac(&key, &attestation);
    store.generation = store.generation.saturating_add(1);
    store.sessions.push(attestation.clone());
    persist_store_locked(grants_dir, &key, &mut store, now_unix)?;

    let detail = json!({ "attestation": &attestation, "ttl_secs": ttl_secs }).to_string();
    record_audit(
        &ev_store,
        "REAUTH_SESSION_MINTED",
        &attestation.attestation_id,
        workspace_ns,
        &detail,
        now_unix,
    )?;
    Ok(attestation)
}

/// Revoke one attestation (`attestation_id`) or all attestations (`revoke_all`) for `workspace_ns`
/// under caller's active [`GrantsFileLock`], bumping `reauth_epoch.lock` BEFORE writing store.
#[allow(clippy::too_many_arguments)]
pub fn revoke_reauth_sessions_locked(
    grants_dir: &Path,
    _lock: &GrantsFileLock,
    key: &[u8; 32],
    workspace_ns: &str,
    attestation_id: Option<&str>,
    revoke_all: bool,
    now_unix: u64,
    events_store: Option<&EventsStore>,
) -> Result<Vec<String>, GrantStoreError> {
    if !revoke_all && attestation_id.is_none() {
        return Ok(Vec::new());
    }
    let Some(mut store) = load_verified_store(grants_dir)? else {
        return Ok(Vec::new());
    };

    let mut revoked_ids = Vec::new();
    store.sessions.retain(|session| {
        let same_ws = constant_time_eq(session.workspace_ns.as_bytes(), workspace_ns.as_bytes());
        let id_match = attestation_id
            .is_some_and(|tid| session.attestation_id.eq_ignore_ascii_case(tid.trim()));
        if same_ws && (revoke_all || id_match) {
            revoked_ids.push(session.attestation_id.clone());
            false
        } else {
            true
        }
    });
    if revoked_ids.is_empty() {
        return Ok(Vec::new());
    }

    store.generation = store.generation.saturating_add(1);
    persist_store_locked(grants_dir, key, &mut store, now_unix)?;

    if let Some(ev_store) = events_store {
        for revoked_id in &revoked_ids {
            let detail =
                json!({ "attestation_id": revoked_id, "revoke_all": revoke_all }).to_string();
            record_audit(
                ev_store,
                "REAUTH_SESSION_REVOKED",
                revoked_id,
                workspace_ns,
                &detail,
                now_unix,
            )?;
        }
    }
    Ok(revoked_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::store::GRANTS_KEY_FILENAME;
    use crate::ipc::current_euid;
    use crate::xml_envelope::generate_csprng_nonce_128;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn make_reauth_test_env(tag: &str) -> (PathBuf, PathBuf, PathBuf, String) {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-reauth-{tag}-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let cortex_home = base.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let fake_bin = base.join("node-harness");
        fs::create_dir_all(&base).expect("mkdir base");
        fs::write(&fake_bin, "#!/bin/sh\n").expect("write fake bin");
        let canonical_bin = fs::canonicalize(&fake_bin)
            .expect("canonicalize fake bin")
            .to_string_lossy()
            .into_owned();
        (base, grants_dir, events_db, canonical_bin)
    }

    fn make_proc(pid: u32, uid: u32, start_time_token: Option<u64>, exe: Option<&str>) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: 1,
            pgid: pid,
            sid: pid,
            uid,
            exe_path: exe.map(ToOwned::to_owned),
            comm: Some("node-harness".to_string()),
            has_controlling_tty: false,
            start_time_token,
        }
    }

    #[test]
    fn mint_match_pid_reuse_workspace_expiry_clock_rollback_and_audit() {
        let (base, grants_dir, events_db, canonical_bin) = make_reauth_test_env("match");
        let ws_a = "ws:11112222333344445555666677778888";
        let ws_b = "ws:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let uid = current_euid();
        let now = 1_795_000_000u64;
        let proc_info = make_proc(4242, uid, Some(987_654_321), Some(&canonical_bin));

        let (tok, canon) =
            validate_reauth_target_proc(&proc_info, uid, 99999).expect("valid target proc");
        assert_eq!(tok, 987_654_321);
        assert_eq!(canon, canonical_bin);

        let att = mint_reauth_session_in_store(
            &grants_dir,
            &events_db,
            ws_a,
            &proc_info,
            &canon,
            tok,
            7_200,
            now,
        )
        .expect("mint reauth session");
        assert!(att.attestation_id.starts_with("REAUTH-"));
        assert_eq!(audit_reauth_store_readonly(&grants_dir).expect("audit"), 1);

        let found = find_matching_reauth_attestation(&grants_dir, ws_a, &proc_info, now + 10)
            .expect("find")
            .expect("expected match");
        assert_eq!(found.attestation_id, att.attestation_id);

        assert!(attestation_matches_proc(
            &att,
            &proc_info,
            &canon,
            ws_a,
            now - 5
        ));
        assert!(!attestation_matches_proc(
            &att,
            &proc_info,
            &canon,
            ws_a,
            now - 6
        ));
        assert!(attestation_matches_proc(
            &att,
            &proc_info,
            &canon,
            ws_a,
            now + 7_200
        ));
        assert!(!attestation_matches_proc(
            &att,
            &proc_info,
            &canon,
            ws_a,
            now + 7_201
        ));

        let reused_pid = make_proc(4242, uid, Some(987_654_999), Some(&canonical_bin));
        assert!(
            find_matching_reauth_attestation(&grants_dir, ws_a, &reused_pid, now + 10)
                .expect("query reused")
                .is_none()
        );
        let missing_tok = make_proc(4242, uid, None, Some(&canonical_bin));
        assert!(
            find_matching_reauth_attestation(&grants_dir, ws_a, &missing_tok, now + 10)
                .expect("query none tok")
                .is_none()
        );
        let foreign_uid = make_proc(
            4242,
            uid.wrapping_add(1),
            Some(987_654_321),
            Some(&canonical_bin),
        );
        assert!(!attestation_matches_proc(
            &att,
            &foreign_uid,
            &canon,
            ws_a,
            now + 10
        ));
        assert!(!attestation_matches_proc(
            &att,
            &proc_info,
            "/usr/bin/other",
            ws_a,
            now + 10
        ));
        assert!(
            find_matching_reauth_attestation(&grants_dir, ws_b, &proc_info, now + 10)
                .expect("query other ws")
                .is_none()
        );

        let ledger = cortex_core::AuditLedgerStore::open(&events_db).expect("open ledger");
        let report = ledger.verify_chain().expect("verify chain");
        assert!(report.ok);
        assert!(report.total_entries >= 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_reauth_target_proc_rejects_invalid_pids_cortex_deleted_and_traversals() {
        let (base, _, _, canonical_bin) = make_reauth_test_env("validate");
        let uid = current_euid();
        let cortex_bin = base.join("cortex");
        fs::write(&cortex_bin, "#!/bin/sh\n").expect("write cortex bin");
        let cortex_canon = fs::canonicalize(&cortex_bin)
            .expect("canon cortex")
            .to_string_lossy()
            .into_owned();
        let symlink_to_cortex = base.join("wrapper");
        std::os::unix::fs::symlink(&cortex_bin, &symlink_to_cortex).expect("symlink to cortex");
        let symlink_str = symlink_to_cortex.to_string_lossy().into_owned();

        let bad_cases = [
            make_proc(0, uid, Some(100), Some(&canonical_bin)),
            make_proc(1, uid, Some(100), Some(&canonical_bin)),
            make_proc(777, uid, Some(100), Some(&canonical_bin)),
            make_proc(500, uid.wrapping_add(1), Some(100), Some(&canonical_bin)),
            make_proc(500, uid, None, Some(&canonical_bin)),
            make_proc(500, uid, Some(100), None),
            make_proc(500, uid, Some(100), Some("relative/bin")),
            make_proc(500, uid, Some(100), Some("/tmp/../bin/sh")),
            make_proc(500, uid, Some(100), Some("/bin/sh\x1b[31m")),
            make_proc(500, uid, Some(100), Some("/bin/sh (deleted)")),
            make_proc(500, uid, Some(100), Some(&cortex_canon)),
            make_proc(500, uid, Some(100), Some(&symlink_str)),
        ];
        for bad_proc in &bad_cases {
            assert!(
                validate_reauth_target_proc(bad_proc, uid, 777).is_err(),
                "expected validate_reauth_target_proc to reject {bad_proc:?}"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn tamper_rollback_bounds_and_scoped_revocation_matrix() {
        let (base, grants_dir, events_db, canonical_bin) = make_reauth_test_env("tamper");
        let ws_a = "ws:11112222333344445555666677778888";
        let ws_b = "ws:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let uid = current_euid();
        let now = 1_795_000_000u64;

        assert!(
            load_verified_reauth_sessions(&grants_dir)
                .expect("absent")
                .is_empty()
        );
        assert_eq!(
            audit_reauth_store_readonly(&grants_dir).expect("absent audit"),
            0
        );

        let p0 = make_proc(2000, uid, Some(10), Some(&canonical_bin));
        assert!(
            mint_reauth_session_in_store(
                &grants_dir,
                &events_db,
                ws_a,
                &p0,
                &canonical_bin,
                10,
                59,
                now
            )
            .is_err()
        );
        assert!(
            mint_reauth_session_in_store(
                &grants_dir,
                &events_db,
                ws_a,
                &p0,
                &canonical_bin,
                10,
                REAUTH_TTL_MAX_SECS + 1,
                now
            )
            .is_err()
        );

        let mut first_att = None;
        for idx in 0..MAX_REAUTH_SESSIONS {
            let pid = 3000 + idx as u32;
            let tok = 500 + idx as u64;
            let ws = if idx == MAX_REAUTH_SESSIONS - 1 {
                ws_b
            } else {
                ws_a
            };
            let proc_i = make_proc(pid, uid, Some(tok), Some(&canonical_bin));
            let minted = mint_reauth_session_in_store(
                &grants_dir,
                &events_db,
                ws,
                &proc_i,
                &canonical_bin,
                tok,
                3_600,
                now,
            )
            .expect("mint within cap");
            if idx == 0 {
                first_att = Some(minted);
            }
        }
        let first_att = first_att.expect("first att");

        let overflow_proc = make_proc(4000, uid, Some(999), Some(&canonical_bin));
        assert!(matches!(
            mint_reauth_session_in_store(
                &grants_dir,
                &events_db,
                ws_a,
                &overflow_proc,
                &canonical_bin,
                999,
                3_600,
                now + 1
            ),
            Err(GrantStoreError::ResourceLimit(_))
        ));

        let refresh_proc = make_proc(3000, uid, Some(500), Some(&canonical_bin));
        let refreshed = mint_reauth_session_in_store(
            &grants_dir,
            &events_db,
            ws_a,
            &refresh_proc,
            &canonical_bin,
            500,
            3_600,
            now + 2,
        )
        .expect("upsert existing pid");
        assert_ne!(refreshed.attestation_id, first_att.attestation_id);

        let sessions_file = grants_dir.join(REAUTH_SESSIONS_FILENAME);
        let epoch_file = grants_dir.join(REAUTH_EPOCH_FILENAME);
        let pre_revoke_store = fs::read(&sessions_file).expect("read pre-revoke store");

        {
            let ev_store = EventsStore::open(&events_db).expect("open ev");
            let lock = acquire_grants_lock(&grants_dir).expect("lock");
            let key = load_grants_key_readonly(&grants_dir)
                .expect("key")
                .expect("key present");
            let revoked = revoke_reauth_sessions_locked(
                &grants_dir,
                &lock,
                &key,
                ws_a,
                None,
                true,
                now + 10,
                Some(&ev_store),
            )
            .expect("revoke ws_a");
            assert_eq!(revoked.len(), MAX_REAUTH_SESSIONS - 1);
        }
        let remaining = load_verified_reauth_sessions(&grants_dir).expect("remaining");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].workspace_ns, ws_b);

        let post_revoke_store = fs::read(&sessions_file).expect("read post-revoke");
        fs::write(&sessions_file, &pre_revoke_store).expect("write old store");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::RollbackDetected(_))
        ));
        fs::write(&sessions_file, &post_revoke_store).expect("restore post-revoke");

        let epoch_backup = fs::read(&epoch_file).expect("read epoch");
        fs::remove_file(&epoch_file).expect("rm epoch");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::RollbackDetected(_))
        ));
        fs::write(&epoch_file, &epoch_backup).expect("restore epoch");
        fs::set_permissions(&epoch_file, fs::Permissions::from_mode(0o600)).expect("chmod epoch");

        fs::remove_file(&sessions_file).expect("rm sessions");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::RollbackDetected(_))
        ));
        fs::write(&sessions_file, &post_revoke_store).expect("restore sessions");
        fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o600))
            .expect("chmod sessions");

        let mut tampered_bytes = post_revoke_store.clone();
        if let Some(pos) = tampered_bytes.windows(6).position(|win| win == b"REAUTH") {
            tampered_bytes[pos] = b'X';
        }
        fs::write(&sessions_file, &tampered_bytes).expect("write tampered");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::Tampered(_))
        ));
        fs::write(&sessions_file, &post_revoke_store).expect("restore sessions");

        fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::Tampered(_))
        ));
        fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
        let key_backup = fs::read(&key_path).expect("read key");
        fs::remove_file(&key_path).expect("rm key");
        assert!(matches!(
            load_verified_reauth_sessions(&grants_dir),
            Err(GrantStoreError::Tampered(_))
        ));
        fs::write(&key_path, &key_backup).expect("restore key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
        assert_eq!(
            audit_reauth_store_readonly(&grants_dir).expect("clean audit"),
            1
        );

        let _ = fs::remove_dir_all(&base);
    }
}
