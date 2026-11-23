//! Admin RPC wire DTOs, controlling `/dev/tty` PIN emission (`#8`), and bound single-use
//! `PromoteChallengeStore` (`#10`).

#![forbid(unsafe_code)]

use crate::tty_challenge::generate_csprng_4digit_pin;
use cortex_admin::{AdminGovernanceEventItem, AdminViolationHeatmapRow};
use cortex_core::Sensitivity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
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
    #[serde(default)]
    pub action_kind: Option<String>,
    #[serde(default)]
    pub target_sensitivity: Option<String>,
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
pub struct PromoteRejectRequest {
    pub mutation_id: String,
    pub challenge_hex: String,
    pub reviewer_id: String,
    pub auth_kind: String,
    pub proof_payload: String,
    pub reason: String,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeCallerBinding {
    UdsPeer(u32),
    HttpUiSession,
}

#[derive(Debug, Clone)]
pub struct PendingPromoteChallenge {
    pub challenge_hex: String,
    pub mutation_id: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub action_kind: String,
    pub target_sensitivity: Sensitivity,
    pub authorized_namespace: String,
    pub caller_binding: ChallengeCallerBinding,
    pub tty_pin: Option<String>,
    pub issued_at: Instant,
}

/// Bounded (`<= 128`), `60s` TTL, single-use CSPRNG challenge store bound to
/// `(mutation_id, target_rev_seq, action_kind, target_sensitivity, authorized_namespace, caller_binding)` (`#10`).
#[derive(Default)]
pub struct PromoteChallengeStore {
    entries: Mutex<HashMap<String, PendingPromoteChallenge>>,
}

impl PromoteChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_bound(
        &self,
        mutation_id: &str,
        target_uid: &str,
        target_rev_seq: i64,
        action_kind: &str,
        target_sensitivity: Sensitivity,
        authorized_namespace: &str,
        caller_binding: ChallengeCallerBinding,
        include_tty_pin: bool,
    ) -> io::Result<PendingPromoteChallenge> {
        let challenge_hex = generate_csprng_256_hex()?;
        let tty_pin = if include_tty_pin {
            Some(generate_csprng_4digit_pin()?)
        } else {
            None
        };
        let now = Instant::now();
        let entry = PendingPromoteChallenge {
            challenge_hex: challenge_hex.clone(),
            mutation_id: mutation_id.to_string(),
            target_uid: target_uid.to_string(),
            target_rev_seq,
            action_kind: action_kind.to_string(),
            target_sensitivity,
            authorized_namespace: authorized_namespace.to_string(),
            caller_binding,
            tty_pin,
            issued_at: now,
        };

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let ttl = Duration::from_secs(PROMOTE_CHALLENGE_TTL_SECS);
        guard.retain(|_, v| now.saturating_duration_since(v.issued_at) < ttl);
        if guard.len() >= MAX_PROMOTE_CHALLENGES
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, v)| v.issued_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(challenge_hex, entry.clone());
        Ok(entry)
    }

    /// Clear `tty_pin` on an issued challenge if `/dev/tty` emission failed (`#8`).
    pub fn clear_tty_pin(&self, challenge_hex: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(challenge_hex.trim()) {
            entry.tty_pin = None;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_bound(
        &self,
        challenge_hex: &str,
        mutation_id: &str,
        target_rev_seq: i64,
        action_kind: &str,
        target_sensitivity: Sensitivity,
        authorized_namespace: &str,
        caller_binding: ChallengeCallerBinding,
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
        if entry.action_kind != action_kind {
            return Err("promote challenge action_kind binding mismatch".to_string());
        }
        if entry.target_sensitivity != target_sensitivity {
            return Err("promote challenge target_sensitivity binding mismatch".to_string());
        }
        if entry.authorized_namespace != authorized_namespace {
            return Err("promote challenge namespace binding mismatch".to_string());
        }
        if entry.caller_binding != caller_binding {
            return Err("promote challenge caller binding mismatch".to_string());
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

/// Return `true` iff a real character-device `/dev/tty` controlling terminal can be opened with `O_NOFOLLOW`.
pub fn has_controlling_tty() -> bool {
    let Ok(f) = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/tty")
    else {
        return false;
    };
    f.metadata().is_ok_and(|m| m.file_type().is_char_device())
}

/// Write a 4-digit HITL challenge PIN EXCLUSIVELY to a verified character-device `/dev/tty`.
/// NEVER writes to stderr or RPC/HTTP JSON (`#8`).
pub fn emit_hitl_pin_to_controlling_tty(
    mutation_id: &str,
    target_uid: &str,
    target_rev_seq: i64,
    pin: &str,
) -> io::Result<()> {
    let mut tty = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/tty")?;
    let meta = tty.metadata()?;
    if !meta.file_type().is_char_device() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "/dev/tty is not a character device",
        ));
    }
    writeln!(
        tty,
        "[CORTEX-OS HITL Challenge] mutation={mutation_id} uid={target_uid} rev={target_rev_seq} PIN={pin}"
    )?;
    tty.flush()
}
