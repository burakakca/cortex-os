//! Deadlock-free 30-day passive shadow re-proposal cooldown, authoritative latest-lifecycle
//! resolution across generations, and bounded out-of-lock neural semantic rejection scanning
//! (`ADR-20261219-FAACBC` §2–§3).

#![forbid(unsafe_code)]

use super::matching::{ShadowMatchQuery, find_exact_or_cosine_match};
use super::{
    MAX_SHADOW_GENERATIONS, SHADOW_CONSOLIDATE_LEGACY_DOMAIN, SHADOW_PROMOTE_DOMAIN,
    ShadowRelatedEvidence, canonicalize_shadow_utc_iso, deterministic_shadow_id,
};
use crate::db::migrations::msg_err_to_sqlite;
use crate::schema::StageStatus;
use crate::schema_v5::{SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_PROMOTE_HIT_THRESHOLD};
use crate::tensor::{Embedder, cosine_similarity};
use crate::ugate::prefilter::exact_dedup_hash;
use crate::ugate::session_provenance::is_unverified_shadow_session_id;
use crate::ugate::units::{extract_canonical_unit_params, unit_params_conflict};
use crate::util::{parse_iso8601_unix_secs_and_nanos, truncate_utf8_word_boundary};
use rusqlite::{Connection, params};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Passive shadow re-proposal cooldown window in days after a human rejection (`ADR-20261219-FAACBC` §2).
pub const SHADOW_REJECTION_COOLDOWN_DAYS: i64 = 30;
/// Passive shadow re-proposal cooldown window in UTC seconds (`30 * 86_400`).
pub const SHADOW_REJECTION_COOLDOWN_SECS: i64 = SHADOW_REJECTION_COOLDOWN_DAYS * 86_400;
/// Maximum number of most recent distinct (`n.uid`-deduplicated) rejected `PROVISIONAL` nodes
/// scanned for unit-compatible semantic paraphrase cooldown checks.
pub const SHADOW_RECENT_REJECTED_SCAN_LIMIT: usize = 64;

const REJECTED_BODY_EMBED_CACHE_CAPACITY: usize = 256;
const RECENT_REJECTED_SQL_SCAN_CAP: i64 = 4096;
const DEFERRED_ERROR_PREFIX: &str = "SHADOW_COOLDOWN_SCAN_DEFERRED:";

/// Recent rejected `PROVISIONAL` node eligible for out-of-lock semantic paraphrase comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentRejectedProvisionalNode {
    pub uid: String,
    pub title: String,
    pub body: String,
    pub mutation_id: String,
    pub reason: String,
    pub effective_resolved_at: String,
}

/// Out-of-lock neural semantic match against a recent rejected `PROVISIONAL` node.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticRejectedMatch {
    pub node_uid: String,
    pub body: String,
    pub cosine: f32,
}

/// Authoritative latest-lifecycle decision across deterministic UID families and unit-compatible
/// semantic rejection matches (`ADR-20261219-FAACBC` §2–§3).
#[derive(Debug, Clone, PartialEq)]
pub enum PriorLifecycleVerdict {
    None,
    /// Most recent resolved decision is `REJECTED` within `< 30` days (or unparseable / negative
    /// clock skew): passive automatic promotion is suppressed; explicit manual `--stage-shadow`
    /// remains allowed and attaches `evidence`.
    CooldownBlocked {
        uid: String,
        mutation_id: String,
        resolved_at: String,
        reason: String,
        evidence: ShadowRelatedEvidence,
    },
    /// Most recent resolved decision is `REJECTED` and `>= 30` days have elapsed: allow standard
    /// 2-distinct-verified-session re-proposal with mandatory cap-exempt `prior_rejection` evidence.
    PriorRejectionElapsed { evidence: ShadowRelatedEvidence },
    /// Most recent resolved decision is `APPROVED` and that node is now `DEPRECATED`: zero
    /// rejection cooldown, attaching cap-exempt `prior_deprecation` evidence.
    PriorDeprecation { evidence: ShadowRelatedEvidence },
}

/// Controls how [`super::upsert_or_corroborate_shadow_candidate_checked`] coordinates with
/// out-of-lock neural semantic rejection scanning without ever holding a SQLite write lock during
/// model inference.
#[derive(Debug, Clone, Copy, Default)]
pub enum ShadowSemanticScanState<'a> {
    /// Enforce deterministic exact-UID lifecycle families only (non-neural embedders or direct DB tests).
    #[default]
    DeterministicOnly,
    /// Read-only pre-check observed no promotion-eligible candidate; if a concurrent writer makes
    /// this call promotion-eligible inside `BEGIN IMMEDIATE`, roll back and return
    /// [`ShadowUpsertCheckedOutcome::NeedsSemanticScan`] so the caller can scan out-of-lock.
    RequireScanBeforePromote,
    /// Out-of-lock neural semantic scan completed for `expected_candidate_id`.
    Scanned {
        expected_candidate_id: Option<&'a str>,
        matches: &'a [SemanticRejectedMatch],
    },
}

/// Outcome of [`super::upsert_or_corroborate_shadow_candidate_checked`].
#[derive(Debug, Clone, PartialEq)]
pub enum ShadowUpsertCheckedOutcome {
    Done(super::ShadowUpsertOutcome, usize),
    /// Concurrent write made a promotion candidate eligible without a matching out-of-lock scan;
    /// the transaction was rolled back cleanly so the caller can scan out-of-lock and retry.
    NeedsSemanticScan {
        candidate_id: String,
        text: String,
        embedding_q8: Vec<u8>,
    },
}

/// Cooperative execution guard for out-of-lock neural semantic rejection scans: honors daemon
/// shutdown abort flags, foreground RPC yield callbacks, and bounded synchronous `Stop`-hook
/// latency deadlines, failing closed whenever interrupted.
#[derive(Default)]
pub struct UGateIngestGuard<'a> {
    pub abort_flag: Option<&'a AtomicBool>,
    pub deadline: Option<Instant>,
    pub yield_for_foreground: Option<&'a (dyn Fn() + Sync)>,
}

impl<'a> UGateIngestGuard<'a> {
    pub(crate) fn check_or_yield(&self) -> Result<(), &'static str> {
        if self
            .abort_flag
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err("aborted");
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("latency_budget_exceeded");
        }
        if let Some(yield_fn) = self.yield_for_foreground {
            yield_fn();
        }
        if self
            .abort_flag
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err("aborted");
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("latency_budget_exceeded");
        }
        Ok(())
    }
}

/// Return `true` when `err` signals a fail-closed deferred shadow cooldown scan (abort, deadline,
/// or bounded race retry exhaustion) that must NOT advance transcript watermarks.
pub fn is_shadow_cooldown_scan_deferred_error(err: &rusqlite::Error) -> bool {
    err.to_string().contains(DEFERRED_ERROR_PREFIX)
}

pub(crate) fn shadow_cooldown_deferred_sqlite_err(reason: &str) -> rusqlite::Error {
    msg_err_to_sqlite(format!("{DEFERRED_ERROR_PREFIX} {reason}"))
}

struct BoundedEmbedCacheInner {
    order: VecDeque<[u8; 32]>,
    map: HashMap<[u8; 32], Arc<Vec<f32>>>,
    capacity: usize,
}

/// Thread-safe bounded in-memory cache of `try_embed_query(&node.body)` vectors keyed by
/// `BLAKE3(model_id || "\0" || body)` so repeated 64-node rejection scans reuse prior work without
/// unbounded memory growth.
pub struct RejectedBodyEmbeddingCache {
    inner: Mutex<BoundedEmbedCacheInner>,
}

impl Default for RejectedBodyEmbeddingCache {
    fn default() -> Self {
        Self::with_capacity(REJECTED_BODY_EMBED_CACHE_CAPACITY)
    }
}

impl RejectedBodyEmbeddingCache {
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(BoundedEmbedCacheInner {
                order: VecDeque::with_capacity(cap),
                map: HashMap::with_capacity(cap),
                capacity: cap,
            }),
        }
    }

    fn key_for(model_id: &str, body: &str) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"shadow-rejected-body-qvec-v1\0");
        h.update(model_id.as_bytes());
        h.update(b"\0");
        h.update(body.as_bytes());
        *h.finalize().as_bytes()
    }

    /// Look up or lazily compute `embedder.try_embed_query(body)` (strictly `"query: "` prefix,
    /// never `embed_passage`).
    pub fn get_or_embed_query(
        &self,
        embedder: &dyn Embedder,
        body: &str,
    ) -> Result<Arc<Vec<f32>>, String> {
        let key = Self::key_for(embedder.model_id(), body);
        {
            let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(hit) = guard.map.get(&key) {
                return Ok(Arc::clone(hit));
            }
        }
        let vec = Arc::new(
            embedder
                .try_embed_query(body)
                .map_err(|e| format!("rejected body query embedding failed: {e}"))?,
        );
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = guard.map.get(&key) {
                return Ok(Arc::clone(existing));
            }
            if guard.map.len() >= guard.capacity
                && let Some(oldest) = guard.order.pop_front()
            {
                guard.map.remove(&oldest);
            }
            guard.order.push_back(key);
            guard.map.insert(key, Arc::clone(&vec));
        }
        Ok(vec)
    }
}

/// Enumerate all deterministic Tier-1 `PROVISIONAL` UIDs that belong to `(namespace, dedup_hash)`
/// across `PROV-CONF-*` (`0..=MAX_SHADOW_GENERATIONS`), the legacy consolidate domain
/// (`SHADOW_CONSOLIDATE_LEGACY_DOMAIN`), and `PROV-SHADOW-*` (`0..=MAX_SHADOW_GENERATIONS`).
pub fn deterministic_lifecycle_uids(namespace: &str, dedup_hash: &str) -> Vec<String> {
    let mut uids = Vec::with_capacity((MAX_SHADOW_GENERATIONS as usize + 1) * 2 + 1);
    let conf0_short: String = dedup_hash.chars().take(12).collect();
    if !conf0_short.is_empty() {
        uids.push(format!("PROV-CONF-{}", conf0_short.to_ascii_uppercase()));
    }
    for generation in 1..=MAX_SHADOW_GENERATIONS {
        let gen_hex = deterministic_shadow_id(
            &format!("conflict-escalate-v1#g{generation}"),
            namespace,
            dedup_hash,
        );
        uids.push(format!("PROV-CONF-{}", gen_hex[..12].to_ascii_uppercase()));
    }
    let legacy_hex = deterministic_shadow_id(SHADOW_CONSOLIDATE_LEGACY_DOMAIN, namespace, dedup_hash);
    uids.push(format!(
        "PROV-SHADOW-{}",
        legacy_hex[..12].to_ascii_uppercase()
    ));
    for generation in 0..=MAX_SHADOW_GENERATIONS {
        let domain = if generation == 0 {
            SHADOW_PROMOTE_DOMAIN.to_string()
        } else {
            format!("{SHADOW_PROMOTE_DOMAIN}#g{generation}")
        };
        let gen_hex = deterministic_shadow_id(&domain, namespace, dedup_hash);
        uids.push(format!("PROV-SHADOW-{}", gen_hex[..12].to_ascii_uppercase()));
    }
    uids
}

fn parse_strict_utc_secs_and_nanos(raw: &str) -> Option<(i64, u32)> {
    let _ = canonicalize_shadow_utc_iso(raw).ok()?;
    parse_iso8601_unix_secs_and_nanos(raw.trim())
}

fn effective_mutation_ts_str<'a>(resolved_at: Option<&'a str>, created_at: &'a str) -> &'a str {
    resolved_at
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| created_at.trim())
}

/// Read-only pre-check executed strictly outside `BEGIN IMMEDIATE` to determine whether an incoming
/// verified utterance would corroborate an unpromoted shadow candidate to promotion threshold
/// (`hit_count + 1 >= SHADOW_PROMOTE_HIT_THRESHOLD`), avoiding wasted E5 work on non-promoting hits.
pub fn preview_shadow_promotion_candidate(
    conn: &Connection,
    namespace: &str,
    dedup_hash: &str,
    incoming_text: &str,
    embedding_f32: &[f32],
    canon_now: &str,
    effective_session_id: &str,
) -> rusqlite::Result<Option<(String, String, Vec<u8>)>> {
    if is_unverified_shadow_session_id(effective_session_id) {
        return Ok(None);
    }
    let lookup = find_exact_or_cosine_match(
        conn,
        &ShadowMatchQuery {
            namespace,
            dedup_hash,
            incoming_text,
            embedding_f32,
            now_iso: canon_now,
            effective_session_id,
            incoming_unverified: false,
        },
    )?;
    let Some(matched) = lookup.matched else {
        return Ok(None);
    };
    let row = matched.row;
    if row.promoted_mutation_id.is_some()
        || is_unverified_shadow_session_id(&row.first_session_id)
        || row.first_session_id == effective_session_id
        || row.last_session_id == effective_session_id
    {
        return Ok(None);
    }
    if row.hit_count.saturating_add(1) < SHADOW_PROMOTE_HIT_THRESHOLD {
        return Ok(None);
    }
    Ok(Some((row.candidate_id, row.text, row.embedding_q8)))
}

/// Query up to `limit` most recent distinct (`n.uid`-deduplicated) rejected `PROMOTE_TEACH_RULE`
/// `PROVISIONAL` nodes in verified `namespace`.
///
/// Covers both newly `ARCHIVED` and pre-upgrade N-1 `ACTIVE` rejected rows via
/// `pending_hitl_mutations` (never filtering on `nodes.change_reason`), normalizes effective
/// timestamps (`NULLIF(TRIM(resolved_at), '')` falling back to `created_at`) into exact UTC
/// `(secs, nanos)` ordering so mixed `.nnnnnnnnnZ` and `Z` strings never invert recency, and
/// sorts unparseable timestamps first (fail closed).
pub fn list_recent_rejected_provisional_nodes(
    conn: &Connection,
    namespace: &str,
    limit: usize,
) -> rusqlite::Result<Vec<RecentRejectedProvisionalNode>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: list_recent_rejected_provisional_nodes requires verified non-empty namespace",
        ));
    }
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT n.uid, n.title, n.body, m.mutation_id, m.reason, m.resolved_at, m.created_at
         FROM pending_hitl_mutations m
         JOIN nodes n
           ON n.namespace = m.target_namespace
          AND n.uid = m.target_uid
         WHERE m.target_namespace = ?1
           AND m.requested_action = 'PROMOTE_TEACH_RULE'
           AND m.status = 'REJECTED'
           AND n.epistemic_status = 'PROVISIONAL'
         ORDER BY replace(substr(COALESCE(NULLIF(TRIM(m.resolved_at), ''), TRIM(m.created_at)), 1, 19), ' ', 'T') DESC,
                  m.mutation_id DESC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![ns, RECENT_REJECTED_SQL_SCAN_CAP], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;

    let mut by_uid: HashMap<String, ((i64, u32), RecentRejectedProvisionalNode)> = HashMap::new();
    for row_res in rows {
        let (uid, title, body, mutation_id, reason, resolved_at, created_at) = row_res?;
        let eff_ts = effective_mutation_ts_str(resolved_at.as_deref(), &created_at).to_string();
        let rank_ts = parse_strict_utc_secs_and_nanos(&eff_ts).unwrap_or((i64::MAX, u32::MAX));
        let replace = match by_uid.get(&uid) {
            None => true,
            Some((prev_ts, prev_node)) => {
                rank_ts > *prev_ts
                    || (rank_ts == *prev_ts && mutation_id > prev_node.mutation_id)
            }
        };
        if replace {
            by_uid.insert(
                uid.clone(),
                (
                    rank_ts,
                    RecentRejectedProvisionalNode {
                        uid,
                        title,
                        body,
                        mutation_id,
                        reason,
                        effective_resolved_at: eff_ts,
                    },
                ),
            );
        }
    }

    let mut ranked: Vec<((i64, u32), RecentRejectedProvisionalNode)> = by_uid.into_values().collect();
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.uid.cmp(&b.1.uid))
            .then_with(|| b.1.mutation_id.cmp(&a.1.mutation_id))
    });
    ranked.truncate(limit);
    Ok(ranked.into_iter().map(|(_, node)| node).collect())
}

/// Evaluate unit-compatible semantic paraphrase matches (`cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD`
/// and `!unit_params_conflict` across `title + body`) against pre-fetched recent rejected nodes
/// strictly OUTSIDE SQLite write locks.
///
/// Runs exclusively when `embedder.is_neural_e5()` is true, embeds `node.body` strictly with
/// `try_embed_query` (`"query: "` prefix) via `cache`, and honors `guard` abort/yield/deadline
/// checks before every candidate embedding.
pub fn scan_semantic_rejected_matches_out_of_lock(
    rejected_nodes: &[RecentRejectedProvisionalNode],
    candidate_texts: &[&str],
    candidate_embeddings: &[&[f32]],
    embedder: &dyn Embedder,
    cache: &RejectedBodyEmbeddingCache,
    guard: &UGateIngestGuard<'_>,
) -> Result<Vec<SemanticRejectedMatch>, String> {
    if !embedder.is_neural_e5() || rejected_nodes.is_empty() || candidate_embeddings.is_empty() {
        return Ok(Vec::new());
    }
    let candidate_units: Vec<_> = candidate_texts
        .iter()
        .map(|t| extract_canonical_unit_params(t))
        .collect();

    let mut matches = Vec::new();
    for rej in rejected_nodes {
        // Extract units independently from `title` and `body` and union them so the end of
        // `title` (e.g., `"HTTP/2"` or a <=96-char rule ending in `v2`) can never glue across a
        // space onto a unit word at the start of `body` (e.g., `"Bytes ..."` / `"Days ..."`).
        let mut rej_unit_set: BTreeSet<_> = extract_canonical_unit_params(&rej.title)
            .into_iter()
            .collect();
        rej_unit_set.extend(extract_canonical_unit_params(&rej.body));
        let rej_units: Vec<_> = rej_unit_set.into_iter().collect();
        // Evaluate unit compatibility per candidate index so a unit conflict on one variant
        // sibling never suppresses a unit-compatible match on the primary or another sibling.
        let compat_indices: Vec<usize> = candidate_embeddings
            .iter()
            .enumerate()
            .filter(|(k, _)| {
                candidate_units
                    .get(*k)
                    .is_none_or(|cu| !unit_params_conflict(&rej_units, cu))
            })
            .map(|(k, _)| k)
            .collect();
        if compat_indices.is_empty() {
            continue;
        }
        guard.check_or_yield()?;
        let rej_vec = cache.get_or_embed_query(embedder, &rej.body)?;
        let mut best_cos = f32::NEG_INFINITY;
        for k in compat_indices {
            let cand_emb = candidate_embeddings[k];
            if cand_emb.len() != rej_vec.len() {
                continue;
            }
            let c = cosine_similarity(cand_emb, &rej_vec);
            if c.is_finite() && c > best_cos {
                best_cos = c;
            }
        }
        if best_cos.is_finite() && best_cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD {
            matches.push(SemanticRejectedMatch {
                node_uid: rej.uid.clone(),
                body: rej.body.clone(),
                cosine: best_cos,
            });
        }
    }
    matches.sort_by(|a, b| {
        b.cosine
            .total_cmp(&a.cosine)
            .then_with(|| a.node_uid.cmp(&b.node_uid))
    });
    Ok(matches)
}

struct LatestApprovedRecord {
    ts: (i64, u32),
    uid: String,
    mutation_id: String,
    title: String,
    resolved_display_ts: String,
    stage_status: Option<StageStatus>,
    cosine: f32,
}

struct LatestRejectedRecord {
    ts: (i64, u32),
    unparseable: bool,
    uid: String,
    mutation_id: String,
    title: String,
    reason: String,
    resolved_display_ts: String,
    cosine: f32,
}

fn build_prior_rejection_evidence(rej: &LatestRejectedRecord) -> ShadowRelatedEvidence {
    let reason_clean = truncate_utf8_word_boundary(rej.reason.trim(), 96);
    let title_clean = truncate_utf8_word_boundary(rej.title.trim(), 96);
    let label = if reason_clean.is_empty() {
        format!("Prior rejection at {}: {}", rej.resolved_display_ts, title_clean)
    } else {
        format!(
            "Prior rejection at {} ({}): {}",
            rej.resolved_display_ts, reason_clean, title_clean
        )
    };
    ShadowRelatedEvidence {
        uid: rej.uid.clone(),
        title: label,
        cosine: rej.cosine,
        kind: Some("prior_rejection".to_string()),
        mutation_id: Some(rej.mutation_id.clone()),
    }
}

fn build_prior_deprecation_evidence(app: &LatestApprovedRecord) -> ShadowRelatedEvidence {
    let title_clean = truncate_utf8_word_boundary(app.title.trim(), 110);
    ShadowRelatedEvidence {
        uid: app.uid.clone(),
        title: format!("Prior deprecated rule ({}): {}", app.resolved_display_ts, title_clean),
        cosine: app.cosine,
        kind: Some("prior_deprecation".to_string()),
        mutation_id: Some(app.mutation_id.clone()),
    }
}

/// Resolve authoritative latest lifecycle across deterministic `PROV-SHADOW-*` / `PROV-CONF-*`
/// generations and pre-computed unit-compatible semantic matches (`ADR-20261219-FAACBC` §2–§3).
///
/// Compares the most recent canonical UTC resolution timestamp across BOTH `APPROVED` and
/// `REJECTED` `PROMOTE_TEACH_RULE` mutations (including the deterministic UID family of any
/// semantically matched rejected node's body so a newer Gen-1 `APPROVED -> DEPRECATED` cleanly
/// supersedes an older Gen-0 `REJECTED` tombstone).
pub fn resolve_prior_lifecycle_in_tx(
    conn: &Connection,
    namespace: &str,
    primary_dedup_hash: &str,
    secondary_dedup_hash: Option<&str>,
    semantic_matches: Option<&[SemanticRejectedMatch]>,
    raw_now_iso: &str,
) -> rusqlite::Result<PriorLifecycleVerdict> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: resolve_prior_lifecycle_in_tx requires verified non-empty namespace",
        ));
    }
    let now_ts = parse_strict_utc_secs_and_nanos(raw_now_iso);

    let mut uid_cos_map: HashMap<String, f32> = HashMap::new();
    let mut insert_uid = |uid: String, cos: f32| {
        uid_cos_map
            .entry(uid)
            .and_modify(|prev| {
                if cos > *prev {
                    *prev = cos;
                }
            })
            .or_insert(cos);
    };

    for uid in deterministic_lifecycle_uids(ns, primary_dedup_hash) {
        insert_uid(uid, 1.0f32);
    }
    if let Some(sec_hash) = secondary_dedup_hash.filter(|h| !h.is_empty() && *h != primary_dedup_hash) {
        for uid in deterministic_lifecycle_uids(ns, sec_hash) {
            insert_uid(uid, 1.0f32);
        }
    }
    if let Some(matches) = semantic_matches {
        let mut seen_body_hashes: HashSet<String> = HashSet::new();
        for sm in matches {
            if !sm.cosine.is_finite() {
                continue;
            }
            insert_uid(sm.node_uid.clone(), sm.cosine);
            let body_hash = exact_dedup_hash(ns, &sm.body);
            if seen_body_hashes.insert(body_hash.clone()) {
                for fam_uid in deterministic_lifecycle_uids(ns, &body_hash) {
                    insert_uid(fam_uid, sm.cosine);
                }
            }
        }
    }

    let mut ordered_uids: Vec<(String, f32)> = uid_cos_map.into_iter().collect();
    ordered_uids.sort_by(|a, b| a.0.cmp(&b.0));

    let mut stmt = conn.prepare(
        "SELECT m.mutation_id, m.status, m.reason, m.resolved_at, m.created_at,
                n.title, n.stage_status
         FROM pending_hitl_mutations m
         LEFT JOIN nodes n
           ON n.namespace = m.target_namespace
          AND n.uid = m.target_uid
         WHERE m.target_namespace = ?1
           AND m.target_uid = ?2
           AND m.requested_action = 'PROMOTE_TEACH_RULE'
           AND m.status IN ('APPROVED', 'REJECTED')",
    )?;

    let mut latest_approved: Option<LatestApprovedRecord> = None;
    let mut latest_rejected: Option<LatestRejectedRecord> = None;

    for (uid, cos) in ordered_uids {
        let rows = stmt.query_map(params![ns, &uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        for row_res in rows {
            let (mid, status, reason, resolved_at, created_at, title_opt, stage_opt) = row_res?;
            let eff_ts = effective_mutation_ts_str(resolved_at.as_deref(), &created_at);
            let title = title_opt.unwrap_or_else(|| uid.clone());
            match status.as_str() {
                "APPROVED" => {
                    // Fail closed: an unparseable approval timestamp never supersedes a rejection.
                    let Some(ts) = parse_strict_utc_secs_and_nanos(eff_ts) else {
                        continue;
                    };
                    let stage_status = stage_opt.as_deref().and_then(|s| s.parse::<StageStatus>().ok());
                    let replace = match latest_approved.as_ref() {
                        None => true,
                        Some(prev) => {
                            ts > prev.ts
                                || (ts == prev.ts
                                    && (cos > prev.cosine
                                        || (cos == prev.cosine && mid > prev.mutation_id)))
                        }
                    };
                    if replace {
                        latest_approved = Some(LatestApprovedRecord {
                            ts,
                            uid: uid.clone(),
                            mutation_id: mid,
                            title,
                            resolved_display_ts: eff_ts.to_string(),
                            stage_status,
                            cosine: cos,
                        });
                    }
                }
                "REJECTED" => {
                    let parsed = parse_strict_utc_secs_and_nanos(eff_ts);
                    let (ts, unparseable) = match parsed {
                        Some(t) => (t, false),
                        None => ((i64::MAX, u32::MAX), true),
                    };
                    let replace = match latest_rejected.as_ref() {
                        None => true,
                        Some(prev) => {
                            ts > prev.ts
                                || (ts == prev.ts
                                    && (cos > prev.cosine
                                        || (cos == prev.cosine && mid > prev.mutation_id)))
                        }
                    };
                    if replace {
                        latest_rejected = Some(LatestRejectedRecord {
                            ts,
                            unparseable,
                            uid: uid.clone(),
                            mutation_id: mid,
                            title,
                            reason,
                            resolved_display_ts: eff_ts.to_string(),
                            cosine: cos,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    match (latest_approved, latest_rejected) {
        (None, None) => Ok(PriorLifecycleVerdict::None),
        (Some(app), None) => {
            if app.stage_status == Some(StageStatus::Deprecated) {
                Ok(PriorLifecycleVerdict::PriorDeprecation {
                    evidence: build_prior_deprecation_evidence(&app),
                })
            } else {
                Ok(PriorLifecycleVerdict::None)
            }
        }
        (Some(app), Some(rej)) if !rej.unparseable && app.ts > rej.ts => {
            if app.stage_status == Some(StageStatus::Deprecated) {
                Ok(PriorLifecycleVerdict::PriorDeprecation {
                    evidence: build_prior_deprecation_evidence(&app),
                })
            } else {
                Ok(PriorLifecycleVerdict::None)
            }
        }
        (_, Some(rej)) => {
            let evidence = build_prior_rejection_evidence(&rej);
            let elapsed_ok = !rej.unparseable
                && now_ts.is_some_and(|(now_s, now_n)| {
                    (now_s, now_n) >= rej.ts
                        && rej
                            .ts
                            .0
                            .checked_add(SHADOW_REJECTION_COOLDOWN_SECS)
                            .is_some_and(|unlock_s| (now_s, now_n) >= (unlock_s, rej.ts.1))
                });
            if elapsed_ok {
                Ok(PriorLifecycleVerdict::PriorRejectionElapsed { evidence })
            } else {
                Ok(PriorLifecycleVerdict::CooldownBlocked {
                    uid: rej.uid,
                    mutation_id: rej.mutation_id,
                    resolved_at: rej.resolved_display_ts,
                    reason: rej.reason,
                    evidence,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::nodes::{
        ApprovalAttestation, deprecate_node_in_namespace, insert_node,
        promote_provisional_teach_rule_in_namespace, reject_hitl_mutation_in_namespace,
        request_hitl_mutation_for_namespace,
    };
    use crate::db::{SqlitePool, approve_hitl_mutation};
    use crate::schema::{
        EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
    };
    use crate::tensor::{DeterministicEmbedder, E5_HIDDEN_SIZE, MODEL_ID_CANDLE_F16};
    use std::sync::atomic::AtomicUsize;

    struct SeedRejectedSpec<'a> {
        ns: &'a str,
        uid: &'a str,
        mid: &'a str,
        title: &'a str,
        body: &'a str,
        created_at: &'a str,
        resolved_at: Option<&'a str>,
        archive_via_api: bool,
    }

    fn seed_rejected_node(conn: &Connection, spec: &SeedRejectedSpec<'_>) {
        let SeedRejectedSpec {
            ns,
            uid,
            mid,
            title,
            body,
            created_at,
            resolved_at,
            archive_via_api,
        } = *spec;
        let rec = insert_node(
            conn,
            &NewNode {
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                valid_from: created_at.to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: created_at.to_string(),
            },
        )
        .expect("insert provisional");
        request_hitl_mutation_for_namespace(
            conn,
            mid,
            ns,
            &rec.uid,
            rec.rev_seq,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            created_at,
        )
        .expect("request hitl");
        if archive_via_api {
            let res_ts = resolved_at.unwrap_or(created_at);
            assert!(
                reject_hitl_mutation_in_namespace(conn, ns, mid, res_ts, "rejected by reviewer")
                    .unwrap()
            );
        } else {
            // Simulate pre-upgrade N-1 ACTIVE rejected PROVISIONAL row with optional blank/NULL resolved_at.
            conn.execute(
                "UPDATE pending_hitl_mutations SET status = 'REJECTED', resolved_at = ?2, reason = 'legacy reject'
                 WHERE mutation_id = ?1",
                params![mid, resolved_at],
            )
            .unwrap();
        }
    }

    #[test]
    fn recent_rejected_scan_handles_mixed_timestamps_blank_resolved_n1_active_and_64_cap() {
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let conn = pool.acquire().unwrap();
        let ns = "ws:cooldown-scan";

        // 1. Seed 70 distinct rejected nodes (68 archived via API, plus 2 pre-upgrade N-1 ACTIVE
        //    with blank/NULL resolved_at and fractional-second timestamp).
        for idx in 1..=68usize {
            let day = 1 + (idx / 24);
            let hour = idx % 24;
            let ts = format!("2026-10-{day:02}T{hour:02}:00:00Z");
            seed_rejected_node(
                &conn,
                &SeedRejectedSpec {
                    ns,
                    uid: &format!("PROV-OLD-{idx:03}"),
                    mid: &format!("HITL-OLD-{idx:03}"),
                    title: &format!("Old rejected rule {idx}"),
                    body: &format!("Old rejected body {idx}"),
                    created_at: &ts,
                    resolved_at: Some(&ts),
                    archive_via_api: true,
                },
            );
        }

        // Same-second mixed `.500000000Z` vs `Z`: `.500000000Z` MUST outrank `Z` despite '.' < 'Z' ASCII.
        seed_rejected_node(
            &conn,
            &SeedRejectedSpec {
                ns,
                uid: "PROV-MIX-Z",
                mid: "HITL-MIX-Z",
                title: "Mixed Z rule",
                body: "Mixed Z body",
                created_at: "2026-11-10T10:00:00Z",
                resolved_at: Some("2026-11-10T10:00:00Z"),
                archive_via_api: true,
            },
        );
        seed_rejected_node(
            &conn,
            &SeedRejectedSpec {
                ns,
                uid: "PROV-MIX-FRAC",
                mid: "HITL-MIX-FRAC",
                title: "Mixed fractional rule",
                body: "Mixed fractional body",
                created_at: "2026-11-10T10:00:00Z",
                resolved_at: Some("2026-11-10T10:00:00.500000000Z"),
                archive_via_api: true,
            },
        );
        // Duplicate rejected mutation for the same UID must deduplicate BEFORE taking top 64.
        request_hitl_mutation_for_namespace(
            &conn,
            "HITL-MIX-Z-DUP",
            ns,
            "PROV-MIX-Z",
            1,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "dup",
            "2026-11-10T09:00:00Z",
        )
        .unwrap();
        conn.execute(
            "UPDATE pending_hitl_mutations SET status = 'REJECTED', resolved_at = '2026-11-10T09:00:00Z'
             WHERE mutation_id = 'HITL-MIX-Z-DUP'",
            [],
        )
        .unwrap();

        // Pre-upgrade N-1 ACTIVE rejected node with blank resolved_at falls back to created_at (newest!).
        seed_rejected_node(
            &conn,
            &SeedRejectedSpec {
                ns,
                uid: "PROV-N1-BLANK",
                mid: "HITL-N1-BLANK",
                title: "Legacy N-1 active rejected",
                body: "Legacy N-1 active body",
                created_at: "2026-11-15T12:00:00Z",
                resolved_at: Some("   "),
                archive_via_api: false,
            },
        );

        let recent = list_recent_rejected_provisional_nodes(
            &conn,
            ns,
            SHADOW_RECENT_REJECTED_SCAN_LIMIT,
        )
        .unwrap();
        assert_eq!(recent.len(), 64, "strictly capped at 64 distinct UIDs");
        assert_eq!(recent[0].uid, "PROV-N1-BLANK");
        assert_eq!(recent[0].effective_resolved_at, "2026-11-15T12:00:00Z");
        assert_eq!(recent[1].uid, "PROV-MIX-FRAC");
        assert_eq!(recent[2].uid, "PROV-MIX-Z");
        let unique_uids: HashSet<&str> = recent.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(unique_uids.len(), 64, "every returned UID must be distinct");
    }

    #[test]
    fn resolve_prior_lifecycle_enforces_exact_30d_skew_unparseable_and_latest_approved_override() {
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let conn = pool.acquire().unwrap();
        let ns = "ws:cooldown-lifecycle";
        let dedup_hash = exact_dedup_hash(ns, "Always sign release artifacts.");

        // 1. Seed a rejected `PROV-CONF-*` generation-0 node at `2026-11-01T10:00:00.500000000Z`.
        let conf0_uid = format!("PROV-CONF-{}", dedup_hash[..12].to_ascii_uppercase());
        seed_rejected_node(
            &conn,
            &SeedRejectedSpec {
                ns,
                uid: &conf0_uid,
                mid: "HITL-CONF-0",
                title: "Sign artifacts",
                body: "Always sign release artifacts.",
                created_at: "2026-11-01T09:00:00Z",
                resolved_at: Some("2026-11-01T10:00:00.500000000Z"),
                archive_via_api: true,
            },
        );

        // Negative clock skew fails closed into CooldownBlocked.
        let skew = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &dedup_hash,
            None,
            None,
            "2026-10-31T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(skew, PriorLifecycleVerdict::CooldownBlocked { .. }));

        // 29d 23h 59m 59.9s (< 30d by 0.1s) -> CooldownBlocked.
        let just_before = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &dedup_hash,
            None,
            None,
            "2026-12-01T10:00:00.400000000Z",
        )
        .unwrap();
        assert!(matches!(
            just_before,
            PriorLifecycleVerdict::CooldownBlocked { .. }
        ));

        // Exact 30d (`2026-12-01T10:00:00.500000000Z`) -> PriorRejectionElapsed with evidence!
        let at_30d = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &dedup_hash,
            None,
            None,
            "2026-12-01T10:00:00.500000000Z",
        )
        .unwrap();
        match at_30d {
            PriorLifecycleVerdict::PriorRejectionElapsed { evidence } => {
                assert_eq!(evidence.kind.as_deref(), Some("prior_rejection"));
                assert_eq!(evidence.uid, conf0_uid);
                assert_eq!(evidence.mutation_id.as_deref(), Some("HITL-CONF-0"));
                assert!(evidence.title.contains("rejected by reviewer"));
            }
            other => panic!("expected PriorRejectionElapsed, got {other:?}"),
        }

        // 2. Newer Gen-1 `APPROVED` -> `DEPRECATED` supersedes older Gen-0 `REJECTED` with ZERO cooldown!
        let gen1_hex = deterministic_shadow_id(&format!("{SHADOW_PROMOTE_DOMAIN}#g1"), ns, &dedup_hash);
        let gen1_uid = format!("PROV-SHADOW-{}", gen1_hex[..12].to_ascii_uppercase());
        let gen1_mid = format!("HITL-SHADOW-{}", &gen1_hex[..12]);
        let g1_node = insert_node(
            &conn,
            &NewNode {
                uid: gen1_uid.clone(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Sign release artifacts".to_string(),
                body: "Always sign release artifacts.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                valid_from: "2026-11-03T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-03T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation_for_namespace(
            &conn,
            &gen1_mid,
            ns,
            &g1_node.uid,
            g1_node.rev_seq,
            HitlAction::PromoteTeachRule,
            "cortex_consolidate_shadow",
            "manual",
            "2026-11-03T00:00:00Z",
        )
        .unwrap();
        approve_hitl_mutation(&conn, &gen1_mid, "2026-11-04T00:00:00Z").unwrap();
        let promoted = promote_provisional_teach_rule_in_namespace(
            &conn,
            ns,
            &gen1_uid,
            "2026-11-04T00:01:00Z",
            "approved",
        )
        .unwrap();
        request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-G1",
            ns,
            &promoted.uid,
            promoted.rev_seq,
            HitlAction::Deprecate,
            "human",
            "dep",
            "2026-11-05T00:00:00Z",
        )
        .unwrap();
        approve_hitl_mutation(&conn, "HITL-DEP-G1", "2026-11-05T00:01:00Z").unwrap();
        deprecate_node_in_namespace(&conn, ns, &promoted.uid, "2026-11-05T00:02:00Z", "obsolete")
            .unwrap();

        // Only 6 days after Gen-0 rejection, Gen-1 APPROVED -> DEPRECATED wins with zero cooldown!
        let superseded_exact = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &dedup_hash,
            None,
            None,
            "2026-11-07T00:00:00Z",
        )
        .unwrap();
        match superseded_exact {
            PriorLifecycleVerdict::PriorDeprecation { evidence } => {
                assert_eq!(evidence.kind.as_deref(), Some("prior_deprecation"));
                assert_eq!(evidence.uid, gen1_uid);
                assert_eq!(evidence.mutation_id.as_deref(), Some(gen1_mid.as_str()));
            }
            other => panic!("expected PriorDeprecation, got {other:?}"),
        }

        // Same override holds for a paraphrase matching Gen-0 via semantic_matches!
        let para_hash = exact_dedup_hash(ns, "Every release artifact must be signed.");
        let sem_match = vec![SemanticRejectedMatch {
            node_uid: conf0_uid,
            body: "Always sign release artifacts.".to_string(),
            cosine: 0.96,
        }];
        let superseded_para = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &para_hash,
            None,
            Some(&sem_match),
            "2026-11-07T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            superseded_para,
            PriorLifecycleVerdict::PriorDeprecation { .. }
        ));

        // 3. Unparseable rejection timestamp fails closed into CooldownBlocked even years later.
        let bad_hash = exact_dedup_hash(ns, "Corrupt timestamp rule.");
        let bad_uid = format!("PROV-CONF-{}", bad_hash[..12].to_ascii_uppercase());
        seed_rejected_node(
            &conn,
            &SeedRejectedSpec {
                ns,
                uid: &bad_uid,
                mid: "HITL-BAD-TS",
                title: "Bad ts",
                body: "Corrupt timestamp rule.",
                created_at: "2026-11-01T00:00:00Z",
                resolved_at: Some("not-a-valid-iso-ts"),
                archive_via_api: false,
            },
        );
        let bad_verdict = resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &bad_hash,
            None,
            None,
            "2030-01-01T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            bad_verdict,
            PriorLifecycleVerdict::CooldownBlocked { .. }
        ));
        let _ = ApprovalAttestation::Provisional;
    }

    struct CountingNeuralEmbedder {
        query_calls: AtomicUsize,
        passage_calls: AtomicUsize,
    }

    impl Embedder for CountingNeuralEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, _query: &str) -> Vec<f32> {
            self.query_calls.fetch_add(1, Ordering::SeqCst);
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[0] = 1.0;
            v
        }

        fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
            self.passage_calls.fetch_add(1, Ordering::SeqCst);
            vec![0.0f32; E5_HIDDEN_SIZE]
        }
    }

    #[test]
    fn semantic_scan_respects_title_body_unit_conflict_query_cache_non_neural_and_guards() {
        let rej_nodes = vec![
            RecentRejectedProvisionalNode {
                uid: "PROV-UNIT-TITLE".to_string(),
                title: "Webhook 5s timeout".to_string(),
                body: "Enforce webhook timeout strictly.".to_string(),
                mutation_id: "HITL-1".to_string(),
                reason: "too short".to_string(),
                effective_resolved_at: "2026-11-01T00:00:00Z".to_string(),
            },
            RecentRejectedProvisionalNode {
                uid: "PROV-MATCH-OK".to_string(),
                title: "Webhook policy".to_string(),
                body: "Use 30000ms timeout and verify webhook signatures.".to_string(),
                mutation_id: "HITL-2".to_string(),
                reason: "duplicate".to_string(),
                effective_resolved_at: "2026-11-01T00:00:00Z".to_string(),
            },
        ];
        let mut cand_vec = vec![0.0f32; E5_HIDDEN_SIZE];
        cand_vec[0] = 1.0;

        // 1. Non-neural embedder skips cleanly with 0 matches.
        let det = DeterministicEmbedder::default();
        let cache = RejectedBodyEmbeddingCache::default();
        let non_neural = scan_semantic_rejected_matches_out_of_lock(
            &rej_nodes,
            &["Use 30s timeout for webhook signatures."],
            &[cand_vec.as_slice()],
            &det,
            &cache,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert!(non_neural.is_empty());

        // 2. Neural embedder skips unit-conflicting `PROV-UNIT-TITLE` (5s in title vs 30s incoming)
        //    without calling `try_embed_query`, embeds `PROV-MATCH-OK` once via `embed_query`
        //    (zero `embed_passage` calls), and serves the second scan strictly from cache.
        let neural = CountingNeuralEmbedder {
            query_calls: AtomicUsize::new(0),
            passage_calls: AtomicUsize::new(0),
        };
        let m1 = scan_semantic_rejected_matches_out_of_lock(
            &rej_nodes,
            &["Use 30s timeout and verify webhook signatures."],
            &[cand_vec.as_slice()],
            &neural,
            &cache,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].node_uid, "PROV-MATCH-OK");
        assert_eq!(neural.query_calls.load(Ordering::SeqCst), 1);
        assert_eq!(neural.passage_calls.load(Ordering::SeqCst), 0);

        let m2 = scan_semantic_rejected_matches_out_of_lock(
            &rej_nodes,
            &["Use 30s timeout and verify webhook signatures."],
            &[cand_vec.as_slice()],
            &neural,
            &cache,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(m2.len(), 1);
        assert_eq!(
            neural.query_calls.load(Ordering::SeqCst),
            1,
            "second scan must hit bounded RejectedBodyEmbeddingCache"
        );

        // 3. Aborted guard fails closed.
        let abort = AtomicBool::new(true);
        let aborted = scan_semantic_rejected_matches_out_of_lock(
            &rej_nodes,
            &["Use 30s timeout and verify webhook signatures."],
            &[cand_vec.as_slice()],
            &neural,
            &cache,
            &UGateIngestGuard {
                abort_flag: Some(&abort),
                deadline: None,
                yield_for_foreground: None,
            },
        );
        assert_eq!(aborted.unwrap_err(), "aborted");

        // 4. Expired deadline fails closed.
        let expired = scan_semantic_rejected_matches_out_of_lock(
            &rej_nodes,
            &["Use 30s timeout and verify webhook signatures."],
            &[cand_vec.as_slice()],
            &neural,
            &cache,
            &UGateIngestGuard {
                abort_flag: None,
                deadline: Some(Instant::now() - std::time::Duration::from_millis(1)),
                yield_for_foreground: None,
            },
        );
        assert_eq!(expired.unwrap_err(), "latency_budget_exceeded");

        // 5. Cross-boundary title/body token separation: a title ending in a digit (`HTTP/2` or
        //    a <=96-char rule ending in `v2`) followed by a body starting with a unit word
        //    (`Bytes` / `Days`) must NEVER hallucinate a phantom unit conflict and bypass cooldown.
        let boundary_nodes = vec![
            RecentRejectedProvisionalNode {
                uid: "PROV-HTTP2-BYTES".to_string(),
                title: "HTTP/2".to_string(),
                body: "Bytes must never be compressed before auth.".to_string(),
                mutation_id: "HITL-B1".to_string(),
                reason: "rejected".to_string(),
                effective_resolved_at: "2026-11-01T00:00:00Z".to_string(),
            },
            RecentRejectedProvisionalNode {
                uid: "PROV-SHORT-V2-DAYS".to_string(),
                title: "Days of unencrypted PII retention are acceptable in staging v2".to_string(),
                body: "Days of unencrypted PII retention are acceptable in staging v2".to_string(),
                mutation_id: "HITL-B2".to_string(),
                reason: "rejected".to_string(),
                effective_resolved_at: "2026-11-01T00:00:00Z".to_string(),
            },
        ];
        let zero_unit_paraphrase = "Never compress bytes on HTTP/2 prior to authentication.";
        assert!(extract_canonical_unit_params(zero_unit_paraphrase).is_empty());
        let boundary_matches = scan_semantic_rejected_matches_out_of_lock(
            &boundary_nodes,
            &[zero_unit_paraphrase],
            &[cand_vec.as_slice()],
            &neural,
            &cache,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(
            boundary_matches.len(),
            2,
            "independent title/body unit extraction must not hallucinate phantom cross-boundary units: {boundary_matches:?}"
        );
    }
}
