//! `cortex serve` administrative read-only RPC handlers (`admin_*`) and
//! non-subagent human-present HITL promotion challenge/commit handlers (`promote_*`).

#![forbid(unsafe_code)]

use super::{
    monotonic_iso8601_after, monotonic_iso8601_utc, AuthenticatedSession, CortexCoreBackend,
    DaemonState,
};
use crate::ipc::peer_process::{verify_privileged_human_peer, PeerCredentials};
use crate::ipc::{constant_time_eq, current_euid, resolve_authorized_namespace};
use crate::tty_challenge::generate_csprng_4digit_pin;
use crate::ui::webauthn::verify_webauthn_against_store;
use cortex_admin::{
    AdminFinOpsReport, AdminGovernanceEventItem, AdminNodeItem, AdminOverviewSnapshot,
    AdminPendingHitlItem, AdminReadStore, AdminRuleItem, AdminViolationHeatmapRow,
};
use cortex_core::db::{
    approve_hitl_mutation, count_hitl_approvals_for_mutation, deprecate_node, get_node_by_uid,
    record_hitl_approval, reject_hitl_mutation,
};
use cortex_core::{
    EpistemicStatus, IndexedNode, MaintainersRegistry, NodeRecord, Reversibility, Sensitivity,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const PROMOTE_CHALLENGE_TTL_SECS: u64 = 60;
pub const MAX_PROMOTE_CHALLENGES: usize = 128;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminNodesRequest {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub epistemic_status: Option<String>,
    #[serde(default)]
    pub stage_status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminEventsRequest {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub days: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminTokenStatsRequest {
    #[serde(default)]
    pub days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminEventsPayload {
    pub events: Vec<AdminGovernanceEventItem>,
    pub heatmap: Vec<AdminViolationHeatmapRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoteChallengeRequest {
    pub mutation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoteChallengeResponse {
    pub challenge_hex: String,
    pub mutation_id: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub expires_in_secs: u64,
    pub tty_pin_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoteCommitRequest {
    pub mutation_id: String,
    pub challenge_hex: String,
    pub reviewer_id: String,
    pub auth_kind: String,
    pub proof_payload: String,
    #[serde(default)]
    pub target_sensitivity: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoteCommitResponse {
    pub status: String,
    pub mutation_id: String,
    pub target_uid: String,
    pub approvals_count: usize,
    pub required_quorum: usize,
    pub epistemic_status: String,
    pub sensitivity: String,
    pub stage_status: String,
}

#[derive(Debug, Clone)]
pub struct PendingPromoteChallenge {
    pub challenge_hex: String,
    pub mutation_id: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub peer_pid: Option<u32>,
    pub tty_pin: String,
    pub issued_at: Instant,
}

/// Bounded (`<= 128`), `60s` TTL, single-use CSPRNG challenge store bound to
/// `(mutation_id, target_rev_seq, peer_pid)`.
#[derive(Default)]
pub struct PromoteChallengeStore {
    entries: Mutex<HashMap<String, PendingPromoteChallenge>>,
}

impl PromoteChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(
        &self,
        mutation_id: &str,
        target_uid: &str,
        target_rev_seq: i64,
        peer_pid: Option<u32>,
    ) -> io::Result<PendingPromoteChallenge> {
        let challenge_hex = generate_csprng_256_hex()?;
        let tty_pin = generate_csprng_4digit_pin()?;
        let now = Instant::now();
        let entry = PendingPromoteChallenge {
            challenge_hex: challenge_hex.clone(),
            mutation_id: mutation_id.to_string(),
            target_uid: target_uid.to_string(),
            target_rev_seq,
            peer_pid,
            tty_pin,
            issued_at: now,
        };

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let ttl = Duration::from_secs(PROMOTE_CHALLENGE_TTL_SECS);
        guard.retain(|_, v| now.saturating_duration_since(v.issued_at) < ttl);
        if guard.len() >= MAX_PROMOTE_CHALLENGES
            && let Some(oldest) = guard.iter().min_by_key(|(_, v)| v.issued_at).map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(challenge_hex, entry.clone());
        Ok(entry)
    }

    pub fn consume(
        &self,
        challenge_hex: &str,
        mutation_id: &str,
        target_rev_seq: i64,
        peer_pid: Option<u32>,
    ) -> Result<PendingPromoteChallenge, String> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.remove(challenge_hex.trim()) else {
            return Err("unknown or already-consumed promote challenge".to_string());
        };
        if entry.issued_at.elapsed() >= Duration::from_secs(PROMOTE_CHALLENGE_TTL_SECS) {
            return Err("promote challenge expired (60s TTL)".to_string());
        }
        if entry.mutation_id != mutation_id || entry.target_rev_seq != target_rev_seq {
            return Err("promote challenge target mismatch".to_string());
        }
        if entry.peer_pid != peer_pid {
            return Err("promote challenge peer PID binding mismatch".to_string());
        }
        Ok(entry)
    }
}

fn generate_csprng_256_hex() -> io::Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")?;
    let mut bytes = [0u8; 32];
    f.read_exact(&mut bytes)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn backend_from_state(state: &DaemonState) -> Result<&CortexCoreBackend, (String, String)> {
    state.backend.as_cortex_backend().ok_or_else(|| {
        ("ADMIN_UNSUPPORTED".to_string(), "daemon backend does not expose CortexCoreBackend".to_string())
    })
}

fn open_store(state: &DaemonState, session: &AuthenticatedSession) -> Result<AdminReadStore, (String, String)> {
    let creds = PeerCredentials {
        uid: current_euid(),
        pid: session.peer_pid,
    };
    verify_privileged_human_peer(&creds, session.origin_trace_id.as_deref())
        .map_err(|m| ("PERMISSION_DENIED".to_string(), m))?;
    let backend = backend_from_state(state)?;
    open_admin_read_store_for_backend(backend, Some(&session.canonical_workspace_root))
}

pub fn open_admin_read_store_for_backend(
    backend: &CortexCoreBackend,
    workspace_root: Option<&Path>,
) -> Result<AdminReadStore, (String, String)> {
    let conn = backend.engine().cortex_pool().acquire().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut stmt = conn.prepare("PRAGMA database_list;").map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut rows = stmt.query([]).map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let mut main_file = None;
    while let Some(row) = rows.next().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))? {
        if row.get::<_, String>(1).unwrap_or_default() == "main" {
            let f: String = row.get(2).unwrap_or_default();
            if !f.trim().is_empty() {
                main_file = Some(PathBuf::from(f));
                break;
            }
        }
    }
    let cortex_db = main_file.ok_or_else(|| ("ADMIN_DB_ERROR".to_string(), "file-backed cortex.sqlite required".to_string()))?;
    let events_db = cortex_db
        .parent()
        .map(|p| p.join("events.sqlite"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| backend.resolve_effective_cortex_home().join("events.sqlite"));
    AdminReadStore::open(&cortex_db, Some(&events_db), workspace_root)
        .map_err(|e| ("ADMIN_READ_STORE_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_overview(state: &DaemonState, session: &AuthenticatedSession) -> Result<AdminOverviewSnapshot, (String, String)> {
    open_store(state, session)?.overview().map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_pending_hitl(state: &DaemonState, session: &AuthenticatedSession, limit: usize) -> Result<Vec<AdminPendingHitlItem>, (String, String)> {
    open_store(state, session)?.list_pending_hitl(limit).map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_nodes(state: &DaemonState, session: &AuthenticatedSession, req: &AdminNodesRequest) -> Result<Vec<AdminNodeItem>, (String, String)> {
    let store = open_store(state, session)?;
    let auth_ns = resolve_authorized_namespace(&session.bound_namespace, req.namespace.as_deref())
        .map_err(|m| ("NAMESPACE_BOLA_DENIED".to_string(), m.to_string()))?;
    store
        .list_nodes(Some(&auth_ns), req.epistemic_status.as_deref(), req.stage_status.as_deref(), req.limit.unwrap_or(100))
        .map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_rules(state: &DaemonState, session: &AuthenticatedSession) -> Result<Vec<AdminRuleItem>, (String, String)> {
    open_store(state, session)?.list_rules().map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_admin_events(state: &DaemonState, session: &AuthenticatedSession, req: &AdminEventsRequest) -> Result<AdminEventsPayload, (String, String)> {
    let store = open_store(state, session)?;
    let events = store.list_governance_events(req.limit.unwrap_or(100)).map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))?;
    let heatmap = store.violation_heatmap(req.days.unwrap_or(30), 50).map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))?;
    Ok(AdminEventsPayload { events, heatmap })
}

pub fn handle_admin_token_stats(state: &DaemonState, session: &AuthenticatedSession, req: &AdminTokenStatsRequest) -> Result<AdminFinOpsReport, (String, String)> {
    open_store(state, session)?.finops_report(req.days.unwrap_or(30)).map_err(|e| ("ADMIN_QUERY_ERROR".to_string(), e.to_string()))
}

pub fn handle_promote_challenge(
    state: &DaemonState,
    session: &AuthenticatedSession,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    req: &PromoteChallengeRequest,
) -> Result<PromoteChallengeResponse, (String, String)> {
    let backend = backend_from_state(state)?;
    handle_promote_challenge_with_backend(backend, &session.canonical_workspace_root, session.origin_trace_id.as_deref(), peer_pid, challenges, req)
}

pub fn handle_promote_challenge_with_backend(
    backend: &CortexCoreBackend,
    _workspace_root: &Path,
    origin_trace_id: Option<&str>,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    req: &PromoteChallengeRequest,
) -> Result<PromoteChallengeResponse, (String, String)> {
    let creds = PeerCredentials { uid: current_euid(), pid: peer_pid };
    verify_privileged_human_peer(&creds, origin_trace_id).map_err(|m| ("PERMISSION_DENIED".to_string(), m))?;

    let conn = backend.engine().cortex_pool().acquire().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let (target_uid, target_rev_seq, status): (String, i64, String) = conn
        .query_row(
            "SELECT target_uid, target_rev_seq, status FROM pending_hitl_mutations WHERE mutation_id = ?1",
            params![req.mutation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .ok_or_else(|| ("MUTATION_NOT_FOUND".to_string(), format!("unknown mutation_id '{}'", req.mutation_id)))?;
    if status != "PENDING" {
        return Err(("MUTATION_NOT_PENDING".to_string(), format!("mutation '{}' status is '{status}'", req.mutation_id)));
    }

    let entry = challenges
        .issue(&req.mutation_id, &target_uid, target_rev_seq, peer_pid)
        .map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?;
    // Print the 4-digit TTY PIN ONLY to operator stderr; NEVER in RPC/HTTP JSON.
    eprintln!("[CORTEX-OS HITL Challenge] mutation={} uid={} rev={} PIN={}", entry.mutation_id, entry.target_uid, entry.target_rev_seq, entry.tty_pin);

    Ok(PromoteChallengeResponse {
        challenge_hex: entry.challenge_hex,
        mutation_id: entry.mutation_id,
        target_uid: entry.target_uid,
        target_rev_seq: entry.target_rev_seq,
        expires_in_secs: PROMOTE_CHALLENGE_TTL_SECS,
        tty_pin_required: true,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_commit(
    state: &DaemonState,
    session: &AuthenticatedSession,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<PromoteCommitResponse, (String, String)> {
    let backend = backend_from_state(state)?;
    handle_promote_commit_with_backend(backend, &session.canonical_workspace_root, session.origin_trace_id.as_deref(), peer_pid, challenges, webauthn_store_opt, expected_origins, req)
}

fn load_pending_mutation_and_node(
    backend: &CortexCoreBackend,
    mutation_id: &str,
) -> Result<(String, i64, String, NodeRecord), (String, String)> {
    let conn = backend.engine().cortex_pool().acquire().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let (t_uid, t_rev, act, st): (String, i64, String, String) = conn
        .query_row(
            "SELECT target_uid, target_rev_seq, requested_action, status FROM pending_hitl_mutations WHERE mutation_id = ?1",
            params![mutation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .ok_or_else(|| ("MUTATION_NOT_FOUND".to_string(), format!("unknown mutation_id '{mutation_id}'")))?;
    if st != "PENDING" {
        return Err(("MUTATION_NOT_PENDING".to_string(), format!("mutation '{mutation_id}' status is '{st}'")));
    }
    let node = get_node_by_uid(&conn, &t_uid)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        .ok_or_else(|| ("NODE_NOT_FOUND".to_string(), format!("target node '{t_uid}' missing")))?;
    Ok((t_uid, t_rev, act, node))
}

fn verify_challenge_and_proof(
    backend: &CortexCoreBackend,
    origin_trace_id: Option<&str>,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<(String, i64, String, NodeRecord, PendingPromoteChallenge, String), (String, String)> {
    let creds = PeerCredentials { uid: current_euid(), pid: peer_pid };
    verify_privileged_human_peer(&creds, origin_trace_id).map_err(|m| ("PERMISSION_DENIED".to_string(), m))?;
    if req.reviewer_id.trim().is_empty() {
        return Err(("INVALID_REQUEST".to_string(), "reviewer_id must not be empty".to_string()));
    }
    let (target_uid, target_rev_seq, action_raw, existing) = load_pending_mutation_and_node(backend, &req.mutation_id)?;
    let challenge = challenges
        .consume(&req.challenge_hex, &req.mutation_id, target_rev_seq, peer_pid)
        .map_err(|m| ("CHALLENGE_INVALID".to_string(), m))?;

    let verified_channel = match req.auth_kind.trim() {
        "tty_pin" => {
            if !constant_time_eq(req.proof_payload.trim().as_bytes(), challenge.tty_pin.as_bytes()) {
                return Err(("AUTH_FAILED".to_string(), "invalid 4-digit TTY PIN".to_string()));
            }
            "tty_pin_verified".to_string()
        }
        "webauthn" => {
            let store_path = webauthn_store_opt
                .map(Path::to_path_buf)
                .unwrap_or_else(|| backend.resolve_effective_cortex_home().join("webauthn_creds.json"));
            verify_webauthn_against_store(&store_path, &req.proof_payload, &challenge.challenge_hex, "localhost", expected_origins)
                .or_else(|_| verify_webauthn_against_store(&store_path, &req.proof_payload, &challenge.challenge_hex, "127.0.0.1", expected_origins))
                .map_err(|m| ("WEBAUTHN_FAILED".to_string(), m))?;
            "webauthn_verified".to_string()
        }
        other => {
            return Err(("UNSUPPORTED_AUTH_KIND".to_string(), format!("unsupported auth_kind '{other}'")));
        }
    };
    Ok((target_uid, target_rev_seq, action_raw, existing, challenge, verified_channel))
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_commit_with_backend(
    backend: &CortexCoreBackend,
    workspace_root: &Path,
    origin_trace_id: Option<&str>,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<PromoteCommitResponse, (String, String)> {
    let (target_uid, _rev, action_raw, existing, challenge, verified_channel) = verify_challenge_and_proof(
        backend, origin_trace_id, peer_pid, challenges, webauthn_store_opt, expected_origins, req,
    )?;
    let reviewer = req.reviewer_id.trim();
    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let is_high_risk = existing.reversibility == Reversibility::OneWayDoor
        || existing.epistemic_status == EpistemicStatus::Constitutional
        || action_raw == "MODIFY_CONSTITUTIONAL";
    let required_quorum = match MaintainersRegistry::load_from_workspace_nofollow(workspace_root) {
        Ok(Some(reg)) => reg.effective_quorum(is_high_risk, &now_iso),
        _ => 1,
    };

    let conn = backend.engine().cortex_pool().acquire().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let sig_digest = blake3::hash(challenge.challenge_hex.as_bytes()).to_hex().to_string();
    if !record_hitl_approval(&conn, &req.mutation_id, reviewer, &verified_channel, Some(&sig_digest), &now_iso)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        return Err(("DUPLICATE_REVIEWER".to_string(), format!("reviewer '{reviewer}' already approved '{}'", req.mutation_id)));
    }
    let approvals_count = count_hitl_approvals_for_mutation(&conn, &req.mutation_id)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    if approvals_count < required_quorum {
        return Ok(PromoteCommitResponse {
            status: "quorum_pending".to_string(),
            mutation_id: req.mutation_id.clone(),
            target_uid,
            approvals_count,
            required_quorum,
            epistemic_status: existing.epistemic_status.as_str().to_string(),
            sensitivity: existing.sensitivity.as_str().to_string(),
            stage_status: existing.stage_status.as_str().to_string(),
        });
    }
    drop(conn);

    let reason = req.note.clone().unwrap_or_else(|| format!("approved via admin RPC by {reviewer} ({})", req.mutation_id));
    let target_sens = req
        .target_sensitivity
        .as_deref()
        .map(|s| s.parse::<Sensitivity>())
        .transpose()
        .map_err(|e| ("INVALID_REQUEST".to_string(), format!("invalid sensitivity: {e}")))?
        .unwrap_or(Sensitivity::Shareable);

    let updated = apply_hitl_action(backend, &req.mutation_id, &target_uid, &action_raw, target_sens, &now_iso, &reason)
        .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
    let _ = backend.engine().persist_snapshot();

    Ok(PromoteCommitResponse {
        status: "applied".to_string(),
        mutation_id: req.mutation_id.clone(),
        target_uid: updated.uid,
        approvals_count,
        required_quorum,
        epistemic_status: updated.epistemic_status.as_str().to_string(),
        sensitivity: updated.sensitivity.as_str().to_string(),
        stage_status: updated.stage_status.as_str().to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_reject_with_backend(
    backend: &CortexCoreBackend,
    origin_trace_id: Option<&str>,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
    reject_reason: &str,
) -> Result<PromoteCommitResponse, (String, String)> {
    let (target_uid, _rev, _act, node, _ch, _chan) = verify_challenge_and_proof(
        backend, origin_trace_id, peer_pid, challenges, webauthn_store_opt, expected_origins, req,
    )?;
    let conn = backend.engine().cortex_pool().acquire().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let now_iso = monotonic_iso8601_utc();
    if !reject_hitl_mutation(&conn, &req.mutation_id, &now_iso, reject_reason)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        return Err(("MUTATION_NOT_PENDING".to_string(), "mutation could not be rejected".to_string()));
    }
    Ok(PromoteCommitResponse {
        status: "rejected".to_string(),
        mutation_id: req.mutation_id.clone(),
        target_uid,
        approvals_count: 0,
        required_quorum: 1,
        epistemic_status: node.epistemic_status.as_str().to_string(),
        sensitivity: node.sensitivity.as_str().to_string(),
        stage_status: node.stage_status.as_str().to_string(),
    })
}

fn apply_hitl_action(
    backend: &CortexCoreBackend,
    mutation_id: &str,
    target_uid: &str,
    action_raw: &str,
    target_sens: Sensitivity,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let engine = backend.engine();
    match action_raw {
        "PROMOTE_TEACH_RULE" if target_sens == Sensitivity::LocalOnly => {
            engine.approve_teach_rule(mutation_id, now_iso, reason)
        }
        "PROMOTE_TEACH_RULE" => {
            let conn = engine.cortex_pool().acquire()?;
            approve_hitl_mutation(&conn, mutation_id, now_iso)?;
            conn.execute(
                "UPDATE nodes SET epistemic_status = 'HUMAN_VERIFIED', sensitivity = ?2,
                 valid_from = ?3, change_reason = ?4, updated_at = ?3
                 WHERE uid = ?1 AND epistemic_status = 'PROVISIONAL'",
                params![target_uid, target_sens.as_str(), now_iso, reason],
            )?;
            let updated = get_node_by_uid(&conn, target_uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
            engine.rcu().upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, now_iso)?;
            Ok(updated)
        }
        "DEPRECATE" => {
            let conn = engine.cortex_pool().acquire()?;
            approve_hitl_mutation(&conn, mutation_id, now_iso)?;
            let updated = deprecate_node(&conn, target_uid, now_iso, reason)?;
            engine.rcu().mark_deprecated(Some(&conn), &updated.uid, updated.rowid_id, updated.wal_seq.max(0) as u64, now_iso)?;
            Ok(updated)
        }
        "MODIFY_CONSTITUTIONAL" => {
            let conn = engine.cortex_pool().acquire()?;
            approve_hitl_mutation(&conn, mutation_id, now_iso)?;
            let updated = get_node_by_uid(&conn, target_uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
            engine.rcu().upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, now_iso)?;
            Ok(updated)
        }
        other => Err(rusqlite::Error::InvalidParameterName(format!("unsupported HITL action '{other}'"))),
    }
}
