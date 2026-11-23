//! `EP-06` Subagent Quarantine, Non-Self-Corroboration, Ignored-File `SHA-256` Baseline,
//! `GIT_INDEX_FILE` Snapshot Guard & `1 + max_retries` Circuit-Breaker Engine
//! (`AC-06.1`, `AC-06.2`, Mimari Plan §6.4, DevOps Plan §4.3, QA-Gate §5).
//!
//! Guarantees:
//! 1. **Quarantine & Non-Self-Corroboration (`AC-06.1`):** Any node carrying `origin_trace_id` is
//!    deterministically clamped to `epistemic_status = PROVISIONAL` and `sensitivity = local_only`
//!    (excluded from live `ActiveSnapshot` / `DeltaOverlay` recall and `cloud_llm` egress). Any
//!    attempt by a subagent session (`origin_trace_id.is_some()`) to reinforce an existing node's
//!    counter or approve/promote a `PROVISIONAL` node to `HUMAN_VERIFIED` is rejected with
//!    [`OrchestrateCoreError::SelfCorroborationForbidden`].
//! 2. **Dirty-Workstation Ignored `.env*` Baseline (`QA-Gate §5`):** Captures pre-attempt
//!    `(path, sha256, blake3, len, is_symlink)` fingerprints of pre-existing untracked/gitignored
//!    protected files (such as developer `.env.local`) so unchanged files produce `0` false
//!    positives while newly created or mutated protected files trigger `EXIT 78`.
//! 3. **Immediate `HITL_BYPASS_REVIEW` (`EXIT 80`) & `1 + max_retries` Circuit Breaker (`EXIT 81`):**
//!    Snapshots dirty + untracked worktree changes via an isolated temporary `GIT_INDEX_FILE`
//!    (`-c core.quotePath=false` + `-z` NUL-delimited path parsing), halts immediately on tamper
//!    (`EXIT 78`) or newly added `+`-line `cortex-ignore` / `ast-grep-ignore` (`EXIT 80`, consuming
//!    `0` retries), and trips `NEEDS_HUMAN_INTERVENTION` (`EXIT 81`) after `1 + max_retries` (`3`)
//!    failed mechanical verification attempts.

use crate::CortexEngine;
use crate::db;
use crate::ipc_auth::constant_time_eq;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub const ORCHESTRATE_EXIT_OK: u8 = 0;
pub const ORCHESTRATE_EXIT_CI_VIOLATION: u8 = 1;
pub const ORCHESTRATE_EXIT_USAGE: u8 = 64;
pub const ORCHESTRATE_EXIT_CHECKSUM_MISMATCH: u8 = 74;
pub const ORCHESTRATE_EXIT_SANDBOX_UNAVAILABLE: u8 = 77;
pub const ORCHESTRATE_EXIT_TAMPER: u8 = 78;
pub const ORCHESTRATE_EXIT_SUPPRESSION_CI: u8 = 79;
pub const ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW: u8 = 80;
pub const ORCHESTRATE_EXIT_NEEDS_HUMAN: u8 = 81;

pub const DEFAULT_ORCHESTRATE_MAX_RETRIES: usize = 2;

static TEMP_IDX_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (Zero External Crate / Zero C FFI)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute raw 32-byte FIPS 180-4 `SHA-256` digest over `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        sha256_compress(&mut state, chunk);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let mut b0 = [0u8; 64];
        b0.copy_from_slice(&tail[..64]);
        sha256_compress(&mut state, &b0);
    } else {
        tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut b0 = [0u8; 64];
        let mut b1 = [0u8; 64];
        b0.copy_from_slice(&tail[..64]);
        b1.copy_from_slice(&tail[64..128]);
        sha256_compress(&mut state, &b0);
        sha256_compress(&mut state, &b1);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute lowercase 64-char ASCII hex `SHA-256` digest over `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Fail-closed constant-time `SHA-256` hex verifier (`MF-V32-05`, `EXIT 74`).
/// Rejects empty strings, unpinned `REPLACE_WITH_SHA256_*` sentinels, non-64-hex digests,
/// and digest mismatches.
pub fn verify_sha256_hex_constant_time(data: &[u8], expected_hex: &str) -> Result<(), String> {
    let trimmed = expected_hex.trim();
    if trimmed.is_empty() {
        return Err("missing expected SHA-256 digest".to_string());
    }
    if trimmed
        .to_ascii_uppercase()
        .contains("REPLACE_WITH_SHA256")
    {
        return Err(format!(
            "unpinned placeholder SHA-256 sentinel rejected: `{trimmed}`"
        ));
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "malformed SHA-256 hex digest (expected 64 hex chars): `{trimmed}`"
        ));
    }
    let expected_lower = trimmed.to_ascii_lowercase();
    let actual_lower = sha256_hex(data);
    if !constant_time_eq(actual_lower.as_bytes(), expected_lower.as_bytes()) {
        return Err(format!(
            "CORTEX_ERR_CHECKSUM_MISMATCH: expected `{expected_lower}`, computed `{actual_lower}`"
        ));
    }
    Ok(())
}

// ============================================================================
// Errors & Subagent Quarantine / Non-Self-Corroboration (`AC-06.1`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedSuppressionLine {
    pub file_path: String,
    pub added_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrchestrateCoreError {
    MissingOriginTraceId,
    SelfCorroborationForbidden { reason: String },
    TamperDetected { paths: Vec<String> },
    BypassReviewRequired { hits: Vec<AddedSuppressionLine> },
    GitError(String),
    Io(String),
    Storage(String),
}

impl std::fmt::Display for OrchestrateCoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingOriginTraceId => {
                write!(f, "subagent candidate requires a non-empty origin_trace_id")
            }
            Self::SelfCorroborationForbidden { reason } => {
                write!(f, "NON_SELF_CORROBORATION_VIOLATION: {reason}")
            }
            Self::TamperDetected { paths } => {
                write!(
                    f,
                    "POLICY_TAMPER_DETECTED: protected paths modified: {}",
                    paths.join(", ")
                )
            }
            Self::BypassReviewRequired { hits } => {
                write!(
                    f,
                    "HITL_BYPASS_REVIEW: {} inline suppression line(s) added",
                    hits.len()
                )
            }
            Self::GitError(msg) => write!(f, "git snapshot error: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Storage(msg) => write!(f, "SQLite storage error: {msg}"),
        }
    }
}

impl std::error::Error for OrchestrateCoreError {}

impl From<rusqlite::Error> for OrchestrateCoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value.to_string())
    }
}

impl From<io::Error> for OrchestrateCoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

/// Clamp any [`NewNode`] carrying a non-empty `origin_trace_id` to
/// `epistemic_status = PROVISIONAL` and `sensitivity = local_only` (`AC-06.1`).
pub fn enforce_origin_trace_quarantine_on_node(mut node: NewNode) -> NewNode {
    if let Some(trace) = node.origin_trace_id.as_deref().map(str::trim) {
        if !trace.is_empty() {
            node.origin_trace_id = Some(trace.to_string());
            node.epistemic_status = EpistemicStatus::Provisional;
            node.sensitivity = Some(Sensitivity::LocalOnly);
        } else {
            node.origin_trace_id = None;
        }
    }
    node
}

#[derive(Debug, Clone)]
pub struct SubagentCandidateRequest<'a> {
    pub uid: &'a str,
    pub namespace: &'a str,
    pub node_type: NodeType,
    pub title: &'a str,
    pub body: &'a str,
    pub reversibility: Reversibility,
    pub requested_epistemic_status: Option<EpistemicStatus>,
    pub requested_sensitivity: Option<Sensitivity>,
    pub origin_trace_id: &'a str,
    pub valid_from: &'a str,
    /// Optional `mutation_id` to register a `PENDING` `PROMOTE_TEACH_RULE` review entry.
    pub stage_hitl_promotion_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentQuarantineOutcome {
    pub node: NodeRecord,
    pub coerced_to_provisional: bool,
    pub coerced_to_local_only: bool,
    pub pending_hitl_mutation_id: Option<String>,
}

/// Persist a subagent-derived candidate node into `cortex.sqlite` under strict `PROVISIONAL` +
/// `local_only` quarantine (`AC-06.1`), never admitting it into live `ActiveSnapshot` / `DeltaOverlay`.
pub fn stage_subagent_provisional_candidate(
    engine: &CortexEngine,
    req: &SubagentCandidateRequest<'_>,
) -> Result<SubagentQuarantineOutcome, OrchestrateCoreError> {
    let trace = req.origin_trace_id.trim();
    if trace.is_empty() {
        return Err(OrchestrateCoreError::MissingOriginTraceId);
    }

    let coerced_to_provisional = req
        .requested_epistemic_status
        .is_some_and(|st| st != EpistemicStatus::Provisional);
    let coerced_to_local_only = req
        .requested_sensitivity
        .is_some_and(|sn| sn != Sensitivity::LocalOnly);

    let new_node = enforce_origin_trace_quarantine_on_node(NewNode {
        uid: req.uid.trim().to_string(),
        namespace: req.namespace.trim().to_string(),
        node_type: req.node_type,
        title: req.title.trim().to_string(),
        body: req.body.trim().to_string(),
        reversibility: req.reversibility,
        epistemic_status: EpistemicStatus::Provisional,
        stage_status: StageStatus::Active,
        sensitivity: Some(Sensitivity::LocalOnly),
        model_id: None,
        valid_from: req.valid_from.to_string(),
        origin_trace_id: Some(trace.to_string()),
        review_horizon_days: Some(180),
        created_at: req.valid_from.to_string(),
    });

    let inserted = engine.insert_node(&new_node)?;
    debug_assert_eq!(inserted.epistemic_status, EpistemicStatus::Provisional);
    debug_assert_eq!(inserted.sensitivity, Sensitivity::LocalOnly);

    let mut pending_hitl_mutation_id = None;
    if let Some(raw_mid) = req.stage_hitl_promotion_id {
        let mid = raw_mid.trim();
        if !mid.is_empty() {
            let conn = engine.cortex_pool().acquire()?;
            db::request_hitl_mutation(
                &conn,
                mid,
                &inserted.uid,
                inserted.rev_seq,
                HitlAction::PromoteTeachRule,
                &format!("subagent:{trace}"),
                "Subagent candidate staged for human PROMOTE_TEACH_RULE review",
                req.valid_from,
            )?;
            pending_hitl_mutation_id = Some(mid.to_string());
        }
    }

    Ok(SubagentQuarantineOutcome {
        node: inserted,
        coerced_to_provisional,
        coerced_to_local_only,
        pending_hitl_mutation_id,
    })
}

/// Verify that `actor_origin_trace_id` is `None` (a direct human/CLI operator, NEVER a subagent
/// session carrying `origin_trace_id`) before allowing corroboration, reinforcement, or promotion.
pub fn verify_non_self_corroboration(
    actor_origin_trace_id: Option<&str>,
    target_uid: &str,
) -> Result<(), OrchestrateCoreError> {
    if let Some(actor_trace) = actor_origin_trace_id {
        return Err(OrchestrateCoreError::SelfCorroborationForbidden {
            reason: format!(
                "subagent session (`origin_trace_id={}`) is forbidden from corroborating, reinforcing, or promoting node `{target_uid}`",
                actor_trace.trim()
            ),
        });
    }
    Ok(())
}

/// Promote a staged `PROVISIONAL` node to `HUMAN_VERIFIED` ONLY when invoked by a human operator
/// (`actor_origin_trace_id == None`) against a valid `PROMOTE_TEACH_RULE` mutation (`AC-06.1`).
pub fn corroborate_and_promote_provisional_node(
    engine: &CortexEngine,
    actor_origin_trace_id: Option<&str>,
    mutation_id: &str,
    now_iso: &str,
    reason: &str,
) -> Result<NodeRecord, OrchestrateCoreError> {
    if let Some(actor_trace) = actor_origin_trace_id {
        return Err(OrchestrateCoreError::SelfCorroborationForbidden {
            reason: format!(
                "subagent session (`origin_trace_id={}`) cannot approve or promote HITL mutation `{mutation_id}`",
                actor_trace.trim()
            ),
        });
    }
    engine
        .approve_teach_rule(mutation_id, now_iso, reason)
        .map_err(OrchestrateCoreError::from)
}

/// Reinforce an active `HUMAN_VERIFIED`/`CONSTITUTIONAL` node's `PagedAtomicCounter` ONLY when
/// `actor_origin_trace_id == None` (subagents carrying `origin_trace_id` are rejected).
pub fn corroborate_reinforce_node_counter(
    engine: &CortexEngine,
    actor_origin_trace_id: Option<&str>,
    target_uid: &str,
) -> Result<u64, OrchestrateCoreError> {
    verify_non_self_corroboration(actor_origin_trace_id, target_uid)?;
    let conn = engine.cortex_pool().acquire()?;
    let node = db::get_node_by_uid(&conn, target_uid)?.ok_or_else(|| {
        OrchestrateCoreError::Storage(format!("node `{target_uid}` does not exist"))
    })?;
    if node.epistemic_status == EpistemicStatus::Provisional {
        return Err(OrchestrateCoreError::SelfCorroborationForbidden {
            reason: format!(
                "PROVISIONAL node `{target_uid}` cannot be reinforced prior to human PROMOTE_TEACH_RULE approval"
            ),
        });
    }
    Ok(u64::from(engine.rcu().counters().increment(node.rowid_id)))
}

// ============================================================================
// Protected Tamper Pathspecs, Ignored `.env*` Baseline & `GIT_INDEX_FILE` Snapshot
// ============================================================================

/// Return `true` iff `rel_path` matches any CI protected tamper pathspec (5-harness governance
/// directories, `.cortex`, `_cortex`, `_genesis`, `.github/workflows/**`, `profiles/**`,
/// `scripts/**`, `.cortex-pack/**`, `toolchains/**`, `.container-use/**`, lockfiles, `.env*`).
///
/// Note: `docs/adr/*.md` intentionally returns `false` (`PROVISIONAL` downgrade warning instead of `EXIT 78`).
pub fn is_protected_ci_tamper_path(rel_path: &str) -> bool {
    crate::governance_paths::is_ci_protected_tamper_path(rel_path)
}

/// Return `true` iff `rel_path` matches any `cortex orchestrate` protected read-only pathspec
/// (including all of `.github/**` per DevOps §4.3 `cortex-orchestrate-guard.sh`).
pub fn is_protected_orchestrate_path(rel_path: &str) -> bool {
    crate::governance_paths::is_orchestrate_protected_path(rel_path)
}

const INLINE_SUPPRESS_TOK_CORTEX: &str = concat!("cortex-", "ignore");
const INLINE_SUPPRESS_TOK_AST_GREP: &str = concat!("ast-grep-", "ignore");

/// Return `true` iff `leaf_lower` (already ASCII-lowercased filename) is a non-secret `.env` template.
#[inline]
pub fn is_env_template_filename(leaf_lower: &str) -> bool {
    matches!(
        leaf_lower,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    )
}

/// Return `true` iff `file_path` refers to a pure Markdown prose document (`*.md` or `*.markdown`,
/// case-insensitive) that `ast-grep` does not parse as executable source code.
///
/// Security invariants:
/// - Rejects `<unknown>`, `/dev/null`, empty strings, quoted paths (`"..."`), paths with trailing
///   whitespace (`"evil.md "`), hidden bare extension dotfiles (`".md"`), `.mdx`, `.md.ts`, and
///   any path containing control characters.
pub fn is_markdown_prose_path(file_path: &str) -> bool {
    if file_path.is_empty()
        || file_path == "<unknown>"
        || file_path == "/dev/null"
        || file_path.starts_with('"')
        || file_path.ends_with('"')
        || file_path.ends_with(|c: char| c.is_whitespace())
        || file_path.chars().any(char::is_control)
    {
        return false;
    }

    let stripped = file_path
        .strip_prefix("b/")
        .or_else(|| file_path.strip_prefix("a/"))
        .unwrap_or(file_path);
    if stripped.is_empty() || stripped.contains("..") {
        return false;
    }

    let p = Path::new(stripped);
    if p.file_stem().and_then(|s| s.to_str()).is_none_or(str::is_empty) {
        return false;
    }
    matches!(
        p.extension().and_then(|e| e.to_str()),
        Some(ext) if ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
    )
}

fn parse_hunk_range_count(spec: &str) -> Option<usize> {
    if let Some((start, count)) = spec.split_once(',') {
        let _ = start.parse::<usize>().ok()?;
        count.parse::<usize>().ok()
    } else {
        let _ = spec.parse::<usize>().ok()?;
        Some(1)
    }
}

fn parse_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end_idx = rest.find(" @@")?;
    let header_body = &rest[..end_idx];
    let (old_spec, new_spec) = header_body.split_once(" +")?;
    Some((
        parse_hunk_range_count(old_spec)?,
        parse_hunk_range_count(new_spec)?,
    ))
}

#[derive(Debug, Default, Clone, Copy)]
struct BlockCommentState {
    in_slash: bool,
    in_html: bool,
}

fn is_url_slash_slash(bytes: &[u8], pos: usize) -> bool {
    if pos > 0 && bytes[pos - 1] == b':' {
        return true;
    }
    let mut start = pos;
    while start > 0
        && !bytes[start - 1].is_ascii_whitespace()
        && !matches!(bytes[start - 1], b'"' | b'\'' | b'`' | b'(' | b'<')
    {
        start -= 1;
    }
    bytes[start..pos].windows(3).any(|w| w == b"://")
}

fn is_comment_delim_prefix_boundary(bytes: &[u8], pos: usize) -> bool {
    pos == 0
        || (pos == 1 && bytes[0] == b'+')
        || bytes[pos - 1].is_ascii_whitespace()
        || matches!(
            bytes[pos - 1],
            b';' | b')' | b']' | b'}' | b',' | b'\'' | b'"' | b'`'
        )
}

fn prefix_has_active_comment(prefix_lower: &str, initial: BlockCommentState) -> bool {
    let b = prefix_lower.as_bytes();
    let mut st = initial;
    let mut i = 0usize;
    while i < b.len() {
        if st.in_slash {
            if b[i..].starts_with(b"*/") {
                st.in_slash = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if st.in_html {
            if b[i..].starts_with(b"-->") {
                st.in_html = false;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if b[i..].starts_with(b"/*") {
            st.in_slash = true;
            i += 2;
        } else if b[i..].starts_with(b"<!--") {
            st.in_html = true;
            i += 4;
        } else if (b[i..].starts_with(b"//") && !is_url_slash_slash(b, i))
            || (b[i] == b'#' && is_comment_delim_prefix_boundary(b, i))
            || (b[i..].starts_with(b"--")
                && is_comment_delim_prefix_boundary(b, i)
                && b.get(i + 2).is_some_and(u8::is_ascii_whitespace))
        {
            return true;
        } else {
            i += 1;
        }
    }
    st.in_slash || st.in_html
}

fn advance_block_comment_state(line_lower: &str, mut st: BlockCommentState) -> BlockCommentState {
    let b = line_lower.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if st.in_slash {
            if b[i..].starts_with(b"*/") {
                st.in_slash = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if st.in_html {
            if b[i..].starts_with(b"-->") {
                st.in_html = false;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if b[i..].starts_with(b"/*") {
            st.in_slash = true;
            i += 2;
        } else if b[i..].starts_with(b"<!--") {
            st.in_html = true;
            i += 4;
        } else if (b[i..].starts_with(b"//") && !is_url_slash_slash(b, i))
            || (b[i] == b'#' && is_comment_delim_prefix_boundary(b, i))
            || (b[i..].starts_with(b"--")
                && is_comment_delim_prefix_boundary(b, i)
                && b.get(i + 2).is_some_and(u8::is_ascii_whitespace))
        {
            break;
        } else {
            i += 1;
        }
    }
    st
}

fn line_has_inline_suppression_with_state(line: &str, state: &mut BlockCommentState) -> bool {
    let lower = line.to_ascii_lowercase();
    let entry_state = *state;
    *state = advance_block_comment_state(&lower, entry_state);
    for tok in [INLINE_SUPPRESS_TOK_CORTEX, INLINE_SUPPRESS_TOK_AST_GREP] {
        for (idx, _) in lower.match_indices(tok) {
            if prefix_has_active_comment(&lower[..idx], entry_state) {
                return true;
            }
        }
    }
    false
}

/// Return `true` iff `line` contains an inline AST/policy suppression directive inside a comment
/// (`//`, `#`, `/*`, `-- `, `<!--`) at a syntactic boundary (ignoring `://` URL schemes,
/// `--flag` options, and closed block comments before the directive).
pub fn line_has_inline_suppression_comment(line: &str) -> bool {
    let mut state = BlockCommentState::default();
    line_has_inline_suppression_with_state(line, &mut state)
}

/// Return `true` iff `text` contains an inline AST/policy suppression directive inside a
/// single-line (`//`, `#`, `-- `) or multi-line (`/* ... */`, `<!-- ... -->`) comment.
pub fn text_has_inline_suppression_comment(text: &str) -> bool {
    let mut state = BlockCommentState::default();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line_has_inline_suppression_with_state(line, &mut state) {
            return true;
        }
    }
    false
}

/// Scan unified diff (`git diff --text -U0`) for newly added `+` lines (`!starts_with("+++ ")`
/// outside active hunks) containing inline AST suppression directives (`EXIT 79` in CI / `EXIT 80`
/// in `orchestrate`), while excluding pure Markdown prose files (`*.md`, `*.markdown`) where
/// documentation legitimately describes Cortex governance rules.
pub fn scan_diff_for_added_suppressions(unified_diff_u0: &str) -> Vec<AddedSuppressionLine> {
    let mut current_file = String::from("<unknown>");
    let mut remaining_hunk_old = 0usize;
    let mut remaining_hunk_new = 0usize;
    let mut block_state = BlockCommentState::default();
    let mut hits = Vec::new();

    for raw_line in unified_diff_u0.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        // Inside an active `@@ -old +new @@` hunk, track exact line counts so an added source line
        // starting with `++ b/fake.md` (`+++ b/fake.md` in unified diff) can NEVER spoof a new
        // Markdown file header!
        if remaining_hunk_old > 0 || remaining_hunk_new > 0 {
            if line.starts_with('\\') {
                continue;
            }
            if line.starts_with('+') && remaining_hunk_new > 0 {
                remaining_hunk_new -= 1;
                if !is_markdown_prose_path(&current_file)
                    && line_has_inline_suppression_with_state(line, &mut block_state)
                {
                    hits.push(AddedSuppressionLine {
                        file_path: current_file.clone(),
                        added_line: line.to_string(),
                    });
                }
                continue;
            }
            if line.starts_with('-') && remaining_hunk_old > 0 {
                remaining_hunk_old -= 1;
                block_state = BlockCommentState::default();
                continue;
            }
            if line.starts_with(' ') && remaining_hunk_old > 0 && remaining_hunk_new > 0 {
                remaining_hunk_old -= 1;
                remaining_hunk_new -= 1;
                block_state = BlockCommentState::default();
                continue;
            }
            // Malformed synthetic hunk terminated early before a real diff/hunk boundary:
            if line.starts_with("diff --git ") || line.starts_with("@@ -") {
                remaining_hunk_old = 0;
                remaining_hunk_new = 0;
                block_state = BlockCommentState::default();
            }
        }

        if line.starts_with("diff --git ") {
            current_file = String::from("<unknown>");
            block_state = BlockCommentState::default();
            continue;
        }
        if line.starts_with("--- ") {
            continue;
        }
        if let Some((old_cnt, new_cnt)) = parse_unified_hunk_counts(line) {
            remaining_hunk_old = old_cnt;
            remaining_hunk_new = new_cnt;
            block_state = BlockCommentState::default();
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            if rest.is_empty() || rest == "/dev/null" {
                current_file = String::from("<unknown>");
            } else {
                let clean = rest.strip_prefix("b/").unwrap_or(rest);
                current_file = clean.to_string();
            }
            block_state = BlockCommentState::default();
            continue;
        }
        if line.starts_with('+')
            && !is_markdown_prose_path(&current_file)
            && line_has_inline_suppression_with_state(line, &mut block_state)
        {
            hits.push(AddedSuppressionLine {
                file_path: current_file.clone(),
                added_line: line.to_string(),
            });
        }
    }

    hits
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredFileFingerprint {
    pub sha256_hex: String,
    pub blake3_hex: String,
    pub len: u64,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredProtectedBaseline {
    pub files: BTreeMap<String, IgnoredFileFingerprint>,
}

fn split_nul_paths(raw: &[u8]) -> Result<Vec<String>, OrchestrateCoreError> {
    let mut out = Vec::new();
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(rec).map_err(|_| {
            OrchestrateCoreError::GitError("non-UTF8 path returned by git -z".to_string())
        })?;
        if s.starts_with('"') || s.chars().any(char::is_control) {
            return Err(OrchestrateCoreError::GitError(format!(
                "quoted or control-char git path rejected: `{s}`"
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn fingerprint_worktree_path_nofollow(full_path: &Path) -> io::Result<Option<IgnoredFileFingerprint>> {
    let sym_meta = match fs::symlink_metadata(full_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if sym_meta.file_type().is_symlink() {
        let target = fs::read_link(full_path)?;
        let target_bytes = target.to_string_lossy().into_owned().into_bytes();
        return Ok(Some(IgnoredFileFingerprint {
            sha256_hex: sha256_hex(&target_bytes),
            blake3_hex: blake3::hash(&target_bytes).to_hex().to_string(),
            len: sym_meta.len(),
            is_symlink: true,
        }));
    }
    if !sym_meta.file_type().is_file() {
        return Ok(None);
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts.open(full_path)?;
    let mut buf = Vec::with_capacity((sym_meta.len() as usize).min(4 * 1024 * 1024) + 1);
    f.read_to_end(&mut buf)?;
    Ok(Some(IgnoredFileFingerprint {
        sha256_hex: sha256_hex(&buf),
        blake3_hex: blake3::hash(&buf).to_hex().to_string(),
        len: buf.len() as u64,
        is_symlink: false,
    }))
}

fn list_untracked_and_ignored_protected_paths(
    workspace_root: &Path,
) -> Result<BTreeSet<String>, OrchestrateCoreError> {
    let mut protected = BTreeSet::new();
    for extra_flag in [Some("--ignored"), None] {
        let mut cmd = Command::new("git");
        cmd.arg("-c")
            .arg("core.quotePath=false")
            .arg("-C")
            .arg(workspace_root)
            .arg("ls-files")
            .arg("-z")
            .arg("--others")
            .arg("--exclude-standard");
        if let Some(flag) = extra_flag {
            cmd.arg(flag);
        }
        let out = cmd.output().map_err(|e| {
            OrchestrateCoreError::GitError(format!("git ls-files failed: {e}"))
        })?;
        if !out.status.success() {
            return Err(OrchestrateCoreError::GitError(format!(
                "git ls-files exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        for rel in split_nul_paths(&out.stdout)? {
            if is_protected_orchestrate_path(&rel) {
                protected.insert(rel);
            }
        }
    }
    Ok(protected)
}

const GIT_ADMIN_BASELINE_FILES: &[&str] = &[
    "config",
    "config.worktree",
    "HEAD",
    "commondir",
    "gitdir",
    "packed-refs",
    "info/exclude",
    "info/attributes",
    "info/grafts",
];

fn resolve_git_rev_parse_path(
    workspace_root: &Path,
    rev_parse_args: &[&str],
) -> Result<PathBuf, OrchestrateCoreError> {
    let out = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(workspace_root)
        .arg("rev-parse")
        .args(rev_parse_args)
        .output()
        .map_err(|e| {
            OrchestrateCoreError::GitError(format!("git rev-parse {:?}: {e}", rev_parse_args))
        })?;
    if !out.status.success() {
        return Err(OrchestrateCoreError::GitError(format!(
            "git rev-parse {:?} failed: {}",
            rev_parse_args,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let raw = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    if raw.is_empty() {
        return Err(OrchestrateCoreError::GitError(format!(
            "git rev-parse {:?} returned empty path",
            rev_parse_args
        )));
    }
    let p = Path::new(&raw);
    Ok(if p.is_absolute() {
        p.to_path_buf()
    } else {
        workspace_root.join(p)
    })
}

fn format_git_admin_key(workspace_root: &Path, fallback_prefix: &str, full_path: &Path, rel_in_admin: &str) -> String {
    if let Ok(ws_rel) = full_path.strip_prefix(workspace_root) {
        ws_rel.to_string_lossy().replace('\\', "/")
    } else {
        format!("{fallback_prefix}/{rel_in_admin}")
    }
}

fn collect_hooks_tree_nofollow(
    workspace_root: &Path,
    fallback_prefix: &str,
    hooks_root: &Path,
    cur_dir: &Path,
    depth: usize,
    out: &mut BTreeMap<String, PathBuf>,
) -> io::Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let sym = match fs::symlink_metadata(cur_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let rel_from_hooks = cur_dir
        .strip_prefix(hooks_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let rel_in_admin = if rel_from_hooks.is_empty() {
        "hooks".to_string()
    } else {
        format!("hooks/{rel_from_hooks}")
    };

    if sym.file_type().is_symlink() || sym.file_type().is_file() {
        let key = format_git_admin_key(workspace_root, fallback_prefix, cur_dir, &rel_in_admin);
        out.insert(key, cur_dir.to_path_buf());
        return Ok(());
    }
    if !sym.file_type().is_dir() {
        return Ok(());
    }

    for entry_res in fs::read_dir(cur_dir)? {
        let entry = entry_res?;
        let child = entry.path();
        let ft = entry.file_type()?;
        let child_rel_hooks = child
            .strip_prefix(hooks_root)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        let child_admin_rel = format!("hooks/{child_rel_hooks}");
        if ft.is_symlink() || ft.is_file() {
            let key = format_git_admin_key(workspace_root, fallback_prefix, &child, &child_admin_rel);
            out.insert(key, child);
        } else if ft.is_dir() {
            collect_hooks_tree_nofollow(
                workspace_root,
                fallback_prefix,
                hooks_root,
                &child,
                depth + 1,
                out,
            )?;
        }
    }
    Ok(())
}

fn collect_git_admin_targets_for_dir(
    workspace_root: &Path,
    admin_dir: &Path,
    fallback_prefix: &str,
    out: &mut BTreeMap<String, PathBuf>,
) -> io::Result<()> {
    for rel in GIT_ADMIN_BASELINE_FILES {
        let full = admin_dir.join(rel);
        match fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_file() || m.file_type().is_symlink() => {
                let key = format_git_admin_key(workspace_root, fallback_prefix, &full, rel);
                out.insert(key, full);
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let hooks_dir = admin_dir.join("hooks");
    collect_hooks_tree_nofollow(workspace_root, fallback_prefix, &hooks_dir, &hooks_dir, 0, out)?;
    Ok(())
}

fn collect_protected_baseline_targets(
    workspace_root: &Path,
) -> Result<BTreeMap<String, PathBuf>, OrchestrateCoreError> {
    let mut targets = BTreeMap::new();

    // 1. Untracked and `.gitignore`-ignored protected paths inside `workspace_root`.
    for rel in list_untracked_and_ignored_protected_paths(workspace_root)? {
        targets.insert(rel.clone(), workspace_root.join(&rel));
    }

    // 2. Top-level `.git` entry when it is a `gitdir:` pointer file (linked worktree / submodule) or symlink.
    let dot_git = workspace_root.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git)
        && (meta.file_type().is_file() || meta.file_type().is_symlink())
    {
        targets.insert(".git".to_string(), dot_git);
    }

    // 3. Both `--git-dir` and `--git-common-dir` admin files & `hooks/**` (`[SERAPH-S5-04]`).
    let git_dir = resolve_git_rev_parse_path(workspace_root, &["--git-dir"])?;
    let git_common_dir = resolve_git_rev_parse_path(workspace_root, &["--git-common-dir"])?;
    let canon_git_dir = fs::canonicalize(&git_dir).unwrap_or_else(|_| git_dir.clone());
    let canon_common_dir =
        fs::canonicalize(&git_common_dir).unwrap_or_else(|_| git_common_dir.clone());

    collect_git_admin_targets_for_dir(workspace_root, &git_dir, ".git-worktree", &mut targets)?;
    if canon_common_dir != canon_git_dir {
        collect_git_admin_targets_for_dir(
            workspace_root,
            &git_common_dir,
            ".git-common",
            &mut targets,
        )?;
    }

    Ok(targets)
}

/// Capture a pre-attempt `(path, sha256, blake3)` baseline of existing untracked / `.gitignore`-ignored
/// protected files (e.g. `.env.local`), `.git` worktree pointer file, and both `--git-dir` /
/// `--git-common-dir` admin & `hooks/**` files (`QA-Gate.md` §5 `#L107`, `[SERAPH-S5-04]`).
pub fn capture_ignored_protected_baseline(
    workspace_root: &Path,
) -> Result<IgnoredProtectedBaseline, OrchestrateCoreError> {
    let targets = collect_protected_baseline_targets(workspace_root)?;
    let mut files = BTreeMap::new();
    for (key, full) in targets {
        if let Some(fp) = fingerprint_worktree_path_nofollow(&full)? {
            files.insert(key, fp);
        }
    }
    Ok(IgnoredProtectedBaseline { files })
}

/// Compare current untracked/ignored protected files and `--git-dir` / `--git-common-dir` admin &
/// `hooks/**` files against `baseline`, returning ONLY newly created, deleted, or content/symlink-mutated
/// protected paths (`0` false positives on unchanged `.env.local` or sample hooks).
pub fn diff_ignored_protected_against_baseline(
    workspace_root: &Path,
    baseline: &IgnoredProtectedBaseline,
) -> Result<Vec<String>, OrchestrateCoreError> {
    let current_targets = collect_protected_baseline_targets(workspace_root)?;
    let mut tampered = BTreeSet::new();

    for (key, full) in &current_targets {
        let cur_fp = fingerprint_worktree_path_nofollow(full)?;
        match (baseline.files.get(key), cur_fp) {
            (None, Some(_)) => {
                tampered.insert(key.clone());
            }
            (Some(old_fp), Some(new_fp)) if *old_fp != new_fp => {
                tampered.insert(key.clone());
            }
            (Some(_), None) => {
                tampered.insert(key.clone());
            }
            _ => {}
        }
    }

    // Any baseline entry missing from `current_targets` was deleted or had its file type swapped!
    for base_key in baseline.files.keys() {
        if !current_targets.contains_key(base_key) {
            tampered.insert(base_key.clone());
        }
    }

    Ok(tampered.into_iter().collect())
}

/// Snapshot both tracked dirty edits and untracked files into an immutable Git tree OID via an
/// isolated temporary `GIT_INDEX_FILE` (`-c core.quotePath=false`), never mutating the live Git index.
pub fn snapshot_worktree_via_temp_git_index(
    workspace_root: &Path,
) -> Result<String, OrchestrateCoreError> {
    let live_index = resolve_git_rev_parse_path(workspace_root, &["--git-path", "index"])?;

    let seq = TEMP_IDX_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "cortex_orch_idx_{}_{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&tmp_dir)?;
    let tmp_idx = tmp_dir.join("index");

    if live_index.is_file() {
        let _ = fs::copy(&live_index, &tmp_idx);
    }

    let add_res = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(workspace_root)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .args([
            "add",
            "-A",
            "--",
            ".",
            ":!.cortex-ci-tmp/**",
            ":!.cortex-ci-out/**",
            ":!.cortex-tier2-out/**",
        ])
        .output();

    let add_out = match add_res {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(OrchestrateCoreError::GitError(format!(
                "git add -A on temp GIT_INDEX_FILE failed: {e}"
            )));
        }
    };
    if !add_out.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(OrchestrateCoreError::GitError(format!(
            "git add -A failed: {}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }

    let write_res = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .arg("write-tree")
        .output();
    let _ = fs::remove_dir_all(&tmp_dir);

    let write_out = write_res
        .map_err(|e| OrchestrateCoreError::GitError(format!("git write-tree failed: {e}")))?;
    if !write_out.status.success() {
        return Err(OrchestrateCoreError::GitError(format!(
            "git write-tree failed: {}",
            String::from_utf8_lossy(&write_out.stderr).trim()
        )));
    }

    let tree_oid = String::from_utf8_lossy(&write_out.stdout)
        .trim()
        .to_string();
    if tree_oid.is_empty() {
        return Err(OrchestrateCoreError::GitError(
            "git write-tree returned empty tree OID".to_string(),
        ));
    }
    Ok(tree_oid)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeSnapshotGuardReport {
    pub snap_tree_oid: String,
    pub changed_paths: Vec<String>,
    pub tampered_paths: Vec<String>,
    pub added_suppressions: Vec<AddedSuppressionLine>,
}

impl WorktreeSnapshotGuardReport {
    #[inline]
    pub fn is_clean(&self) -> bool {
        self.tampered_paths.is_empty() && self.added_suppressions.is_empty()
    }
}

/// Snapshot `workspace_root` via temporary `GIT_INDEX_FILE` and evaluate both:
/// 1. Protected governance / plugin / `.env*` tamper (`task_base_ref` vs `snap_tree_oid` +
///    `IgnoredProtectedBaseline` delta -> `EXIT 78`), and
/// 2. Newly added `+`-line `cortex-ignore` / `ast-grep-ignore` comments (`EXIT 80`).
pub fn evaluate_worktree_snapshot_guards(
    workspace_root: &Path,
    task_base_ref: &str,
    baseline: &IgnoredProtectedBaseline,
) -> Result<WorktreeSnapshotGuardReport, OrchestrateCoreError> {
    let snap_tree_oid = snapshot_worktree_via_temp_git_index(workspace_root)?;

    let diff_names = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(workspace_root)
        .args(["diff", "-z", "--name-only", task_base_ref, &snap_tree_oid])
        .output()
        .map_err(|e| OrchestrateCoreError::GitError(format!("git diff --name-only failed: {e}")))?;
    if !diff_names.status.success() {
        return Err(OrchestrateCoreError::GitError(format!(
            "git diff --name-only `{task_base_ref}` `{snap_tree_oid}` failed: {}",
            String::from_utf8_lossy(&diff_names.stderr).trim()
        )));
    }

    let changed_paths = split_nul_paths(&diff_names.stdout)?;
    let mut tampered_set = BTreeSet::new();
    for rel in &changed_paths {
        if is_protected_orchestrate_path(rel) {
            tampered_set.insert(rel.clone());
        }
    }
    for ig_rel in diff_ignored_protected_against_baseline(workspace_root, baseline)? {
        tampered_set.insert(ig_rel);
    }

    let diff_u0 = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(workspace_root)
        .args([
            "diff",
            "--text",
            "-U0",
            task_base_ref,
            &snap_tree_oid,
            "--",
            ".",
            ":!.cortex-ci-tmp/**",
            ":!.cortex-ci-out/**",
            ":!.cortex-tier2-out/**",
        ])
        .output()
        .map_err(|e| OrchestrateCoreError::GitError(format!("git diff -U0 failed: {e}")))?;
    if !diff_u0.status.success() {
        return Err(OrchestrateCoreError::GitError(format!(
            "git diff -U0 failed: {}",
            String::from_utf8_lossy(&diff_u0.stderr).trim()
        )));
    }
    let u0_str = String::from_utf8_lossy(&diff_u0.stdout);
    let added_suppressions = scan_diff_for_added_suppressions(&u0_str);

    Ok(WorktreeSnapshotGuardReport {
        snap_tree_oid,
        changed_paths,
        tampered_paths: tampered_set.into_iter().collect(),
        added_suppressions,
    })
}

// ============================================================================
// `1 + max_retries (2)` Circuit-Breaker State Machine (`AC-06.2`, `EXIT 80` / `81`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrchestrateLoopState {
    Running,
    VerifiedReady,
    PolicyTamperDetected,
    HitlBypassReview,
    NeedsHumanIntervention,
}

impl OrchestrateLoopState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "RUNNING",
            Self::VerifiedReady => "VERIFIED_READY",
            Self::PolicyTamperDetected => "POLICY_TAMPER_DETECTED",
            Self::HitlBypassReview => "HITL_BYPASS_REVIEW",
            Self::NeedsHumanIntervention => "NEEDS_HUMAN_INTERVENTION",
        }
    }

    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Running | Self::VerifiedReady => ORCHESTRATE_EXIT_OK,
            Self::PolicyTamperDetected => ORCHESTRATE_EXIT_TAMPER,
            Self::HitlBypassReview => ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW,
            Self::NeedsHumanIntervention => ORCHESTRATE_EXIT_NEEDS_HUMAN,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestrateAttemptEvaluation {
    pub attempt_number: usize,
    pub max_total_attempts: usize,
    pub retries_consumed: usize,
    pub snap_tree_oid: Option<String>,
    pub tampered_paths: Vec<String>,
    pub added_suppressions: Vec<AddedSuppressionLine>,
    pub mechanical_passed: bool,
    pub mechanical_feedback: Option<String>,
    pub state: OrchestrateLoopState,
    pub exit_code: u8,
    pub should_retry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestrateCircuitBreaker {
    origin_trace_id: String,
    max_retries: usize,
    attempts_run: usize,
    retries_consumed: usize,
    state: OrchestrateLoopState,
    history: Vec<OrchestrateAttemptEvaluation>,
}

impl OrchestrateCircuitBreaker {
    pub fn new(
        origin_trace_id: impl Into<String>,
        max_retries: usize,
    ) -> Result<Self, OrchestrateCoreError> {
        let trace = origin_trace_id.into();
        if trace.trim().is_empty() {
            return Err(OrchestrateCoreError::MissingOriginTraceId);
        }
        Ok(Self {
            origin_trace_id: trace.trim().to_string(),
            max_retries,
            attempts_run: 0,
            retries_consumed: 0,
            state: OrchestrateLoopState::Running,
            history: Vec::new(),
        })
    }

    #[inline]
    pub fn origin_trace_id(&self) -> &str {
        &self.origin_trace_id
    }

    #[inline]
    pub fn max_retries(&self) -> usize {
        self.max_retries
    }

    #[inline]
    pub fn max_total_attempts(&self) -> usize {
        1 + self.max_retries
    }

    #[inline]
    pub fn attempts_run(&self) -> usize {
        self.attempts_run
    }

    #[inline]
    pub fn retries_consumed(&self) -> usize {
        self.retries_consumed
    }

    #[inline]
    pub fn state(&self) -> OrchestrateLoopState {
        self.state
    }

    #[inline]
    pub fn history(&self) -> &[OrchestrateAttemptEvaluation] {
        &self.history
    }

    /// Record one subagent attempt outcome and advance the circuit breaker:
    /// - Protected path tamper -> `POLICY_TAMPER_DETECTED` (`EXIT 78`, `0` retries consumed).
    /// - Added `cortex-ignore` / `ast-grep-ignore` -> `HITL_BYPASS_REVIEW` (`EXIT 80` **immediately**,
    ///   without consuming `max_retries`!).
    /// - Mechanical pass -> `VERIFIED_READY` (`EXIT 0`).
    /// - Mechanical failure -> retries up to `max_retries` (`2`), then halts with
    ///   `NEEDS_HUMAN_INTERVENTION` (`EXIT 81`) after `1 + max_retries` (`3`) total attempts.
    pub fn record_attempt(
        &mut self,
        snap_tree_oid: Option<String>,
        tampered_paths: Vec<String>,
        added_suppressions: Vec<AddedSuppressionLine>,
        mechanical_passed: bool,
        mechanical_feedback: Option<String>,
    ) -> OrchestrateAttemptEvaluation {
        self.attempts_run += 1;
        let max_total = self.max_total_attempts();

        let (next_state, should_retry) = if !tampered_paths.is_empty() {
            (OrchestrateLoopState::PolicyTamperDetected, false)
        } else if !added_suppressions.is_empty() {
            // AC-06.2: Halt immediately for human review WITHOUT consuming `max_retries`!
            (OrchestrateLoopState::HitlBypassReview, false)
        } else if mechanical_passed {
            (OrchestrateLoopState::VerifiedReady, false)
        } else if self.attempts_run < max_total {
            self.retries_consumed += 1;
            (OrchestrateLoopState::Running, true)
        } else {
            (OrchestrateLoopState::NeedsHumanIntervention, false)
        };

        self.state = next_state;
        let eval = OrchestrateAttemptEvaluation {
            attempt_number: self.attempts_run,
            max_total_attempts: max_total,
            retries_consumed: self.retries_consumed,
            snap_tree_oid,
            tampered_paths,
            added_suppressions,
            mechanical_passed,
            mechanical_feedback,
            state: next_state,
            exit_code: next_state.exit_code(),
            should_retry,
        };
        self.history.push(eval.clone());
        eval
    }

    /// Convenience wrapper evaluating a [`WorktreeSnapshotGuardReport`] + mechanical CI pass/fail.
    pub fn record_guard_report(
        &mut self,
        guard: &WorktreeSnapshotGuardReport,
        mechanical_passed: bool,
        mechanical_feedback: Option<String>,
    ) -> OrchestrateAttemptEvaluation {
        self.record_attempt(
            Some(guard.snap_tree_oid.clone()),
            guard.tampered_paths.clone(),
            guard.added_suppressions.clone(),
            mechanical_passed,
            mechanical_feedback,
        )
    }
}
