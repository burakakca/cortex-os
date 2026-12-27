//! MCP `cortex_teach_rule` primary capture and unified atomic `approve_teach_rule` execution
//! (`ADR-0009` §3–§4, `AC-03.2`).
//!
//! - Rejects any subagent session carrying `origin_trace_id.is_some()` with `PermissionDenied`.
//! - Supports optional `supersedes_uid` (fail-closed same-namespace `ACTIVE` `HUMAN_VERIFIED`,
//!   non-`CONSTITUTIONAL`, non-self) and `polarity_hint` (`affirmative|negative|revocation`).
//! - Scans top-3 similar active `HUMAN_VERIFIED` rules via `RcuIndex`, persists
//!   `related_candidates_json` on `pending_hitl_mutations`, and returns `related_candidates`.
//! - Freezes `pending_hitl_mutations` as sole HITL SSOT with ZERO `outbox_queue` dual-writes.
//! - Wires `execute_approve_teach_rule` through `db::promote_tx` + live `RcuIndex` upsert/tombstone.

#![forbid(unsafe_code)]

use crate::db::promote_tx::{
    PromoteTeachRuleOutcome, PromoteTeachRuleRequest, apply_promotion_outcome_to_rcu,
    promote_teach_rule_atomic, validate_supersedes_target_for_node_type_in_namespace,
};
use crate::db::{
    ApprovalAttestation, SqlitePool, get_hitl_mutation_row, insert_node,
    request_hitl_mutation_for_namespace_v5,
};
use crate::rcu::{IndexedNode, NodeTypeFilter, RcuIndex};
pub(crate) use crate::adr_health::unit_scan::{
    scan_active_adr_unit_conflicts, scan_active_adr_unit_conflicts_for_texts,
};
pub use crate::adr_health::unit_scan::{
    scan_active_adr_unit_conflicts_for_texts_in_sqlite, scan_active_adr_unit_conflicts_in_sqlite,
};
use crate::retrieval::{generate_csprng_nonce_hex, normalize_retrieval_egress};
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::schema_v5::MAX_RELATED_RULE_CANDIDATES;
use crate::tensor::Embedder;
use serde::{Deserialize, Serialize};
use std::io;

/// Calibrated minimum cosine floor for `cortex_teach_rule` similarity checks under neural
/// `multilingual-e5-small` embeddings (`DF-314-30`).
pub const NEURAL_TEACH_RELATED_COSINE_FLOOR: f32 = 0.84;
/// Calibrated minimum cosine floor for `cortex_teach_rule` similarity checks under
/// `DeterministicEmbedder` fallback (`DF-314-30`).
pub const DETERMINISTIC_TEACH_RELATED_COSINE_FLOOR: f32 = 0.24;
/// Default `review_horizon_days` when the workspace constitution does not specify a positive horizon.
pub const DEFAULT_TEACH_REVIEW_HORIZON_DAYS: i64 = 180;

#[derive(Debug)]
pub enum TeachRuleError {
    PermissionDenied(String),
    InvalidInput(String),
    Storage(rusqlite::Error),
    Io(io::Error),
}

impl std::fmt::Display for TeachRuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied(msg) => write!(f, "PermissionDenied: {msg}"),
            Self::InvalidInput(msg) => write!(f, "InvalidInput: {msg}"),
            Self::Storage(e) => write!(f, "SQLite error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for TeachRuleError {}

impl TeachRuleError {
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::PermissionDenied(msg) => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            Self::InvalidInput(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            Self::Storage(e) => io::Error::other(e.to_string()),
            Self::Io(e) => e,
        }
    }
}

impl From<rusqlite::Error> for TeachRuleError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

impl From<io::Error> for TeachRuleError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Active verified ADR physical-unit conflict hint returned by `cortex_teach_rule`
/// (`ADR-20261223-63CB25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeachAdrUnitConflict {
    pub uid: String,
    pub title: String,
    pub dimension: String,
    pub detail: String,
}

/// Top-K verified rule similarity hint returned by `cortex_teach_rule` and stored in
/// `pending_hitl_mutations.related_candidates_json` (`ADR-0009` §3.1, §4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedRuleCandidate {
    pub uid: String,
    pub title: String,
    pub cosine: f32,
}

#[derive(Debug, Clone)]
pub struct TeachRuleRequest<'a> {
    pub uid_opt: Option<&'a str>,
    pub title: &'a str,
    pub body: &'a str,
    pub reversibility: Reversibility,
    pub namespace: &'a str,
    pub actor: &'a str,
    pub origin_trace_id: Option<&'a str>,
    pub now_iso: &'a str,
}

/// Optional Schema v5 extensions for `cortex_teach_rule` (`ADR-0009` §4.1).
#[derive(Debug, Clone, Default)]
pub struct TeachRuleOptions<'a> {
    pub supersedes_uid: Option<&'a str>,
    pub polarity_hint: Option<&'a str>,
}

/// Extended execution context for [`execute_teach_rule_with_context`] (`DF-314-30`), preserving
/// source compatibility with existing [`TeachRuleOptions`] struct literals.
#[derive(Debug, Clone, Copy)]
pub struct TeachRuleContext<'a> {
    pub egress_mode: &'a str,
    pub review_horizon_days: Option<i64>,
}

impl Default for TeachRuleContext<'_> {
    fn default() -> Self {
        Self {
            egress_mode: "strictly_local",
            review_horizon_days: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeachRuleResult {
    pub node: NodeRecord,
    pub mutation_id: String,
    /// Deprecated in Schema v5 (`ADR-0009` §4.2): always empty since `outbox_queue` dual-write is
    /// disabled and `pending_hitl_mutations` is the sole HITL SSOT.
    pub outbox_id: String,
    pub draft_rule_rel_path: String,
    /// Deprecated (`DF-314-30`): no longer computed on the hot path (always empty; zero allocation).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub draft_rule_yaml: String,
    pub supersedes_uid: Option<String>,
    pub polarity_hint: Option<String>,
    pub related_candidates: Vec<RelatedRuleCandidate>,
    /// Overlapping active `CONSTITUTIONAL` axioms surfaced separately from supersede-eligible
    /// `related_candidates` (`DF-314-30`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlapping_axioms: Vec<RelatedRuleCandidate>,
    /// Active verified `NodeType::Decision` ADRs whose normative physical-unit (`ms`/`B`) clauses
    /// contradict the taught rule (`H12`-filtered for egress; full local matches persisted in
    /// `related_candidates_json` for `/dev/tty` `cortex approve`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adr_unit_conflicts: Vec<TeachAdrUnitConflict>,
}

/// Alias preserving naming alignment with `ADR-0009` / Phase 2 design docs.
pub type TeachRuleOutcome = TeachRuleResult;

/// Validate optional `polarity_hint` strictly against `"affirmative" | "negative" | "revocation"`.
pub fn validate_polarity_hint(raw: Option<&str>) -> Result<Option<&'static str>, TeachRuleError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match trimmed {
        "affirmative" => Ok(Some("affirmative")),
        "negative" => Ok(Some("negative")),
        "revocation" => Ok(Some("revocation")),
        other => Err(TeachRuleError::InvalidInput(format!(
            "INVALID_POLARITY_HINT: expected 'affirmative', 'negative', or 'revocation', got '{other}'"
        ))),
    }
}

fn slugify_rule_id(s: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "taught-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

struct RelatedRuleScan {
    persisted_local_candidates: Vec<RelatedRuleCandidate>,
    returned_candidates: Vec<RelatedRuleCandidate>,
    persisted_overlapping_axioms: Vec<RelatedRuleCandidate>,
    overlapping_axioms: Vec<RelatedRuleCandidate>,
}

fn scan_related_verified_rules(
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    exclude_uid: &str,
    title: &str,
    body: &str,
    egress_mode: &str,
) -> Result<RelatedRuleScan, TeachRuleError> {
    let query_text = if title.trim().is_empty() {
        body.trim().to_string()
    } else if body.trim().is_empty() {
        title.trim().to_string()
    } else {
        format!("{}\n{}", title.trim(), body.trim())
    };
    let qvec = embedder
        .try_embed_query(&query_text)
        .map_err(|e| TeachRuleError::Io(io::Error::other(format!("embedder query failed: {e}"))))?;
    let cosine_floor = if embedder.is_neural_e5() {
        NEURAL_TEACH_RELATED_COSINE_FLOOR
    } else {
        DETERMINISTIC_TEACH_RELATED_COSINE_FLOOR
    };
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let snap = rcu.load_snapshot();
    // Query RuleLike HUMAN_VERIFIED nodes and CONSTITUTIONAL axioms independently so multi-KB
    // Decision ADRs neither crowd out supersede-eligible rules nor appear in `related_candidates`.
    let rule_hits = snap.search_cosine_top_k_by_epistemic_and_type(
        &qvec,
        namespace,
        "strictly_local",
        EpistemicStatus::HumanVerified,
        NodeTypeFilter::RuleLike,
        32,
    );
    let const_hits = snap.search_cosine_top_k_by_epistemic(
        &qvec,
        namespace,
        "strictly_local",
        EpistemicStatus::Constitutional,
        16,
    );
    let mut persisted_local_candidates = Vec::with_capacity(MAX_RELATED_RULE_CANDIDATES);
    let mut returned_candidates = Vec::with_capacity(MAX_RELATED_RULE_CANDIDATES);
    let mut persisted_overlapping_axioms = Vec::with_capacity(MAX_RELATED_RULE_CANDIDATES);
    let mut overlapping_axioms = Vec::with_capacity(MAX_RELATED_RULE_CANDIDATES);

    for (node, cosine) in rule_hits {
        if cosine < cosine_floor
            || node.namespace != namespace
            || node.uid == exclude_uid
            || node.stage_status != StageStatus::Active
            || !NodeTypeFilter::RuleLike.matches(node.node_type)
        {
            continue;
        }
        let egress_visible = node.sensitivity.is_allowed_for_egress(effective_egress);
        if persisted_local_candidates.len() < MAX_RELATED_RULE_CANDIDATES {
            persisted_local_candidates.push(RelatedRuleCandidate {
                uid: node.uid.clone(),
                title: node.title.clone(),
                cosine,
            });
        }
        if egress_visible && returned_candidates.len() < MAX_RELATED_RULE_CANDIDATES {
            returned_candidates.push(RelatedRuleCandidate {
                uid: node.uid,
                title: node.title,
                cosine,
            });
        }
    }
    for (node, cosine) in const_hits {
        if cosine < cosine_floor
            || node.namespace != namespace
            || node.uid == exclude_uid
            || node.stage_status != StageStatus::Active
        {
            continue;
        }
        let egress_visible = node.sensitivity.is_allowed_for_egress(effective_egress);
        if persisted_overlapping_axioms.len() < MAX_RELATED_RULE_CANDIDATES {
            persisted_overlapping_axioms.push(RelatedRuleCandidate {
                uid: node.uid.clone(),
                title: node.title.clone(),
                cosine,
            });
        }
        if egress_visible && overlapping_axioms.len() < MAX_RELATED_RULE_CANDIDATES {
            overlapping_axioms.push(RelatedRuleCandidate {
                uid: node.uid,
                title: node.title,
                cosine,
            });
        }
    }
    Ok(RelatedRuleScan {
        persisted_local_candidates,
        returned_candidates,
        persisted_overlapping_axioms,
        overlapping_axioms,
    })
}

/// Stage a taught rule from MCP (`cortex_teach_rule`) with optional `supersedes_uid`,
/// `polarity_hint`, calibrated similarity scanning, egress-aware pre-filtering, overlapping
/// `CONSTITUTIONAL` axiom reporting, and inherited workspace `review_horizon_days` (`DF-314-30`).
pub fn execute_teach_rule_with_context(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder_opt: Option<&dyn Embedder>,
    req: &TeachRuleRequest<'_>,
    opts: &TeachRuleOptions<'_>,
    ctx: &TeachRuleContext<'_>,
) -> Result<TeachRuleResult, TeachRuleError> {
    if req.origin_trace_id.is_some() {
        return Err(TeachRuleError::PermissionDenied(
            "subagent sessions carrying origin_trace_id are forbidden from calling cortex_teach_rule"
                .to_string(),
        ));
    }

    let ns = req.namespace.trim();
    if ns.is_empty() {
        return Err(TeachRuleError::InvalidInput(
            "NAMESPACE_BOLA_DENIED: cortex_teach_rule requires non-empty verified namespace"
                .to_string(),
        ));
    }

    let polarity_hint = validate_polarity_hint(opts.polarity_hint)?;

    let nonce = generate_csprng_nonce_hex()?;
    let short_hex = &nonce[..12];
    let uid = match req.uid_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => u.to_string(),
        None => format!("RULE-{}", short_hex.to_ascii_uppercase()),
    };
    let mutation_id = format!("HITL-TEACH-{short_hex}");

    let supersedes_uid_clean = opts
        .supersedes_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let scan = match embedder_opt {
        Some(emb) => {
            scan_related_verified_rules(rcu, emb, ns, &uid, req.title, req.body, ctx.egress_mode)?
        }
        None => RelatedRuleScan {
            persisted_local_candidates: Vec::new(),
            returned_candidates: Vec::new(),
            persisted_overlapping_axioms: Vec::new(),
            overlapping_axioms: Vec::new(),
        },
    };
    let (persisted_adr_unit_conflicts, returned_adr_unit_conflicts) = scan_active_adr_unit_conflicts(
        rcu,
        ns,
        &uid,
        supersedes_uid_clean.as_deref(),
        req.title,
        req.body,
        ctx.egress_mode,
    );
    let mut persisted_evidence: Vec<crate::db::ShadowRelatedEvidence> = Vec::with_capacity(
        scan.persisted_overlapping_axioms
            .len()
            .saturating_add(persisted_adr_unit_conflicts.len())
            .saturating_add(scan.persisted_local_candidates.len()),
    );
    // Persist governance-critical constitutional overlaps and active-ADR unit conflicts first so
    // terminal & TUI review views surface them ahead of verified-rule truncation caps.
    for ax in &scan.persisted_overlapping_axioms {
        persisted_evidence.push(crate::db::ShadowRelatedEvidence {
            uid: ax.uid.clone(),
            title: ax.title.clone(),
            cosine: ax.cosine,
            kind: Some("constitutional".to_string()),
            mutation_id: None,
        });
    }
    for uc in &persisted_adr_unit_conflicts {
        persisted_evidence.push(crate::db::ShadowRelatedEvidence {
            uid: uc.uid.clone(),
            title: format!("[unit {}: {}] {}", uc.dimension, uc.detail, uc.title),
            cosine: 0.0,
            kind: Some("adr_unit_conflict".to_string()),
            mutation_id: None,
        });
    }
    for cand in &scan.persisted_local_candidates {
        persisted_evidence.push(crate::db::ShadowRelatedEvidence {
            uid: cand.uid.clone(),
            title: cand.title.clone(),
            cosine: cand.cosine,
            kind: None,
            mutation_id: None,
        });
    }
    let related_candidates_json = if persisted_evidence.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&persisted_evidence)
                .map_err(|e| TeachRuleError::Io(io::Error::other(e.to_string())))?,
        )
    };

    let mut conn = cortex_pool.acquire()?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    // Fail-closed validation of `supersedes_uid` inside the write transaction.
    if let Some(sup_uid) = supersedes_uid_clean.as_deref()
        && let Err(e) = validate_supersedes_target_for_node_type_in_namespace(
            &tx,
            ns,
            &uid,
            NodeType::Rule,
            sup_uid,
        )
    {
        let msg = e.to_string();
        return Err(
            if msg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN")
                || msg.contains("DECISION_SUPERSEDES_FORBIDDEN")
            {
                TeachRuleError::PermissionDenied(msg)
            } else {
                TeachRuleError::InvalidInput(msg)
            },
        );
    }

    let review_horizon = ctx
        .review_horizon_days
        .filter(|&d| d > 0)
        .unwrap_or(DEFAULT_TEACH_REVIEW_HORIZON_DAYS);
    let new_node = NewNode {
        uid: uid.clone(),
        namespace: ns.to_string(),
        node_type: NodeType::Rule,
        title: req.title.to_string(),
        body: req.body.to_string(),
        reversibility: req.reversibility,
        epistemic_status: EpistemicStatus::Provisional,
        stage_status: StageStatus::Active,
        sensitivity: Some(Sensitivity::LocalOnly),
        model_id: Some(rcu.load_snapshot().model_id.clone()),
        valid_from: req.now_iso.to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(review_horizon),
        created_at: req.now_iso.to_string(),
    };

    let inserted = insert_node(&tx, &new_node)?;

    let top_const_uid = scan
        .persisted_overlapping_axioms
        .first()
        .map(|ax| crate::db::shadow_ops::sanitize_reason_flag_value(&ax.uid))
        .filter(|s| !s.is_empty());
    let reason = match (polarity_hint, top_const_uid.as_deref()) {
        (Some(pol), Some(ax_uid)) => format!(
            "MCP cortex_teach_rule (polarity={pol}, constitutional_conflict={ax_uid}) awaiting local human approval (`cortex approve`)"
        ),
        (Some(pol), None) => format!(
            "MCP cortex_teach_rule (polarity={pol}) awaiting local human approval (`cortex approve`)"
        ),
        (None, Some(ax_uid)) => format!(
            "MCP cortex_teach_rule (constitutional_conflict={ax_uid}) awaiting local human approval (`cortex approve`)"
        ),
        (None, None) => {
            "MCP cortex_teach_rule awaiting local human approval (`cortex approve`)".to_string()
        }
    };
    request_hitl_mutation_for_namespace_v5(
        &tx,
        &mutation_id,
        ns,
        &inserted.uid,
        inserted.rev_seq,
        HitlAction::PromoteTeachRule,
        req.actor,
        &reason,
        req.now_iso,
        supersedes_uid_clean.as_deref(),
        related_candidates_json.as_deref(),
    )?;
    tx.commit()?;

    // `upsert_node` sees `PROVISIONAL` -> keeps quarantined out of live `DeltaOverlay` / `ActiveSnapshot`.
    rcu.upsert_node(
        Some(&conn),
        IndexedNode::from_record(&inserted),
        Vec::new(),
        req.now_iso,
    )?;

    let slug = slugify_rule_id(&uid);
    let draft_rule_rel_path = format!(".cortex/rules/{slug}.yml");

    Ok(TeachRuleResult {
        node: inserted,
        mutation_id,
        outbox_id: String::new(),
        draft_rule_rel_path,
        draft_rule_yaml: String::new(),
        supersedes_uid: supersedes_uid_clean,
        polarity_hint: polarity_hint.map(ToOwned::to_owned),
        related_candidates: scan.returned_candidates,
        overlapping_axioms: scan.overlapping_axioms,
        adr_unit_conflicts: returned_adr_unit_conflicts,
    })
}

/// Stage a taught rule from MCP (`cortex_teach_rule`) with optional `supersedes_uid`,
/// `polarity_hint`, and top-3 `RcuIndex` verified rule similarity feedback (`ADR-0009` §4).
///
/// - Rejects any subagent session carrying `origin_trace_id.is_some()` with `PermissionDenied`.
/// - Validates `supersedes_uid` fail-closed (same-namespace, `ACTIVE`, `HUMAN_VERIFIED`,
///   non-`CONSTITUTIONAL`, non-self) and `polarity_hint` (`affirmative|negative|revocation`).
/// - Atomically writes `nodes (PROVISIONAL, local_only)` + `pending_hitl_mutations` (with
///   `supersedes_uid` & `related_candidates_json`) with ZERO `outbox_queue` writes.
pub fn execute_teach_rule_with_options(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder_opt: Option<&dyn Embedder>,
    req: &TeachRuleRequest<'_>,
    opts: &TeachRuleOptions<'_>,
) -> Result<TeachRuleResult, TeachRuleError> {
    execute_teach_rule_with_context(
        cortex_pool,
        rcu,
        embedder_opt,
        req,
        opts,
        &TeachRuleContext::default(),
    )
}

/// Backwards-compatible `execute_teach_rule` entrypoint delegating to
/// [`execute_teach_rule_with_options`] with default options.
pub fn execute_teach_rule(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    req: &TeachRuleRequest<'_>,
) -> Result<TeachRuleResult, TeachRuleError> {
    execute_teach_rule_with_options(cortex_pool, rcu, None, req, &TeachRuleOptions::default())
}

/// Approve a staged `PROMOTE_TEACH_RULE` mutation via the unified atomic `db::promote_tx`
/// contract (with optional `supersedes_override`, `target_sensitivity`, and `ApprovalAttestation`)
/// and synchronize live `RcuIndex` (upsert promoted + tombstone superseded + `SUPERSEDES` edge).
#[allow(clippy::too_many_arguments)]
pub fn execute_approve_teach_rule_with_options(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    mutation_id: &str,
    supersedes_override: Option<&str>,
    target_sensitivity: Option<Sensitivity>,
    attestation: Option<&ApprovalAttestation>,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<PromoteTeachRuleOutcome> {
    let conn = cortex_pool.acquire()?;
    let outcome = promote_teach_rule_atomic(
        &conn,
        &PromoteTeachRuleRequest {
            namespace,
            mutation_id,
            supersedes_override,
            target_sensitivity,
            reason,
            now_iso,
            attestation,
            allow_pre_approved: false,
        },
    )?;
    if !outcome.idempotent_replay {
        apply_promotion_outcome_to_rcu(Some(&conn), rcu, embedder, &outcome)?;
    }
    Ok(outcome)
}

/// Approve a staged `PROMOTE_TEACH_RULE` mutation (`cortex approve <mutation_id>`),
/// promoting the `PROVISIONAL` rule to `HUMAN_VERIFIED`, atomically deprecating any linked
/// `supersedes_uid`, and publishing both mutations to `RcuIndex`.
pub fn execute_approve_teach_rule(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    mutation_id: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let conn = cortex_pool.acquire()?;
    let row =
        get_hitl_mutation_row(&conn, mutation_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    drop(conn);
    let outcome = execute_approve_teach_rule_with_options(
        cortex_pool,
        rcu,
        embedder,
        &row.target_namespace,
        mutation_id,
        None,
        None,
        None,
        now_iso,
        reason,
    )?;
    Ok(outcome.promoted_node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{get_hitl_mutation_row, insert_node_attested};
    use crate::tensor::{DeterministicEmbedder, active_quant_profile_id};

    #[allow(clippy::too_many_arguments)]
    fn seed_node(
        pool: &SqlitePool,
        rcu: &RcuIndex,
        emb: &dyn Embedder,
        ns: &str,
        uid: &str,
        ep: EpistemicStatus,
        sens: Sensitivity,
        title: &str,
        body: &str,
    ) {
        let att = if ep == EpistemicStatus::Constitutional {
            ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: "teach-test-blake3".to_string(),
            }
        } else {
            ApprovalAttestation::TestSynthetic {
                reviewer_id: "teach-test".to_string(),
            }
        };
        let conn = pool.acquire().expect("conn");
        let rec = insert_node_attested(
            &conn,
            &NewNode {
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type: if ep == EpistemicStatus::Constitutional {
                    NodeType::Axiom
                } else {
                    NodeType::Rule
                },
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: ep,
                stage_status: StageStatus::Active,
                sensitivity: Some(sens),
                model_id: Some(emb.model_id().to_string()),
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed node");
        let vec = emb.embed_passage(&rec.title, &rec.body);
        rcu.upsert_node(
            None,
            IndexedNode::from_record(&rec),
            vec,
            "2026-12-01T00:00:00Z",
        )
        .expect("upsert");
    }

    #[test]
    fn df314_30_cosine_floor_overlapping_axioms_horizon_dead_yaml_and_cloud_egress_prefilter() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(active_quant_profile_id());
        let ns = "ws:df314-30";

        seed_node(
            &pool,
            &rcu,
            &emb,
            ns,
            "RULE-SQL-LOCAL",
            EpistemicStatus::HumanVerified,
            Sensitivity::LocalOnly,
            "Local parameterized SQL query billing secret",
            "Always bind SQL parameters in internal billing queries.",
        );
        seed_node(
            &pool,
            &rcu,
            &emb,
            ns,
            "RULE-SQL-PUB",
            EpistemicStatus::HumanVerified,
            Sensitivity::Shareable,
            "Shareable parameterized SQL query discipline",
            "Always bind SQL parameters in all public service queries.",
        );
        seed_node(
            &pool,
            &rcu,
            &emb,
            ns,
            "AX-001",
            EpistemicStatus::Constitutional,
            Sensitivity::Public,
            "Constitutional Axiom AX-001",
            "Raw SQL string concatenation is forbidden; always bind SQL parameters.",
        );

        // 1. Unrelated rule returns 0 noisy related_candidates and 0 overlapping_axioms, inherits
        //    custom 90-day horizon, and skips dead draft_rule_yaml computation.
        let unrelated = execute_teach_rule_with_context(
            &pool,
            &rcu,
            Some(&emb),
            &TeachRuleRequest {
                uid_opt: Some("RULE-CSS-GRID"),
                title: "Responsive typography rhythm",
                body: "Prefer fluid viewport clamp typography scales on marketing pages.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp",
                origin_trace_id: None,
                now_iso: "2026-12-02T10:00:00Z",
            },
            &TeachRuleOptions::default(),
            &TeachRuleContext {
                egress_mode: "cloud_llm",
                review_horizon_days: Some(90),
            },
        )
        .expect("stage unrelated");
        assert!(
            unrelated.related_candidates.is_empty(),
            "unrelated rule must return 0 noisy related_candidates: {:?}",
            unrelated.related_candidates
        );
        assert!(unrelated.overlapping_axioms.is_empty());
        assert_eq!(unrelated.node.review_horizon_days, 90);
        assert!(unrelated.draft_rule_yaml.is_empty());
        assert!(unrelated.draft_rule_rel_path.starts_with(".cortex/rules/"));

        // 2. Cloud egress pre-filters local_only rules from returned related_candidates, surfaces
        //    AX-001 separately in overlapping_axioms (never in related_candidates), and preserves
        //    full local matches in pending_hitl_mutations.related_candidates_json for /dev/tty review!
        let cloud_sql = execute_teach_rule_with_context(
            &pool,
            &rcu,
            Some(&emb),
            &TeachRuleRequest {
                uid_opt: Some("RULE-SQL-NEW"),
                title: "Bind SQL parameters everywhere",
                body: "Always bind SQL parameters in billing and service queries; never concatenate raw SQL.",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                actor: "mcp",
                origin_trace_id: None,
                now_iso: "2026-12-02T10:01:00Z",
            },
            &TeachRuleOptions::default(),
            &TeachRuleContext {
                egress_mode: "cloud_llm",
                review_horizon_days: Some(90),
            },
        )
        .expect("stage cloud sql");
        assert!(
            cloud_sql
                .related_candidates
                .iter()
                .any(|c| c.uid == "RULE-SQL-PUB"),
            "shareable rule must appear under cloud_llm: {:?}",
            cloud_sql.related_candidates
        );
        assert!(
            cloud_sql
                .related_candidates
                .iter()
                .all(|c| c.uid != "RULE-SQL-LOCAL" && !c.uid.starts_with("AX-")),
            "cloud_llm related_candidates must exclude local_only and AX-*: {:?}",
            cloud_sql.related_candidates
        );
        assert!(
            cloud_sql
                .overlapping_axioms
                .iter()
                .any(|a| a.uid == "AX-001"),
            "overlapping constitutional axiom must surface in overlapping_axioms: {:?}",
            cloud_sql.overlapping_axioms
        );

        let conn = pool.acquire().expect("conn");
        let row = get_hitl_mutation_row(&conn, &cloud_sql.mutation_id)
            .expect("get hitl")
            .expect("hitl row");
        assert!(
            row.reason.contains("constitutional_conflict=AX-001"),
            "pending_hitl_mutations reason must carry constitutional_conflict=AX-001: {}",
            row.reason
        );
        let persisted_ev: Vec<crate::db::ShadowRelatedEvidence> = serde_json::from_str(
            row.related_candidates_json
                .as_deref()
                .expect("persisted json"),
        )
        .expect("parse persisted evidence");
        assert_eq!(
            persisted_ev.first().map(|c| (c.uid.as_str(), c.kind.as_deref())),
            Some(("AX-001", Some("constitutional"))),
            "constitutional overlap must be persisted first for terminal/TUI visibility: {persisted_ev:?}"
        );
        assert!(
            persisted_ev
                .iter()
                .any(|c| c.uid == "RULE-SQL-LOCAL" && c.kind.is_none()),
            "pending_hitl_mutations must preserve local_only matches for /dev/tty human review: {persisted_ev:?}"
        );
    }

    #[test]
    fn decision_supersedes_forbidden_and_rule_like_related_candidates_enforced() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(active_quant_profile_id());
        let ns = "ws:teach-dec-guard";
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "aa".repeat(32),
        };

        let seed_typed = |uid: &str, nt: NodeType, title: &str, body: &str| {
            let conn = pool.acquire().expect("conn");
            let rec = crate::db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: nt,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: Some(emb.model_id().to_string()),
                    valid_from: "2026-12-20T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-20T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed typed");
            let v = emb.embed_passage(&rec.title, &rec.body);
            rcu.upsert_node(None, IndexedNode::from_record(&rec), v, "2026-12-20T00:00:00Z")
                .expect("rcu upsert");
        };

        seed_typed(
            "ADR-HTTP-TIMEOUT",
            NodeType::Decision,
            "HTTP Gateway Timeout Contract",
            "## Decision\n\nGateway request timeout must be 30 s across all services.\n",
        );
        seed_typed(
            "AX-HV-LOCK",
            NodeType::Axiom,
            "Gateway Lock Invariant",
            "Gateway request timeout must never bypass locks.",
        );
        seed_typed(
            "CONV-HTTP-TIMEOUT",
            NodeType::Convention,
            "Gateway Timeout Convention",
            "Gateway request timeout convention applies across internal handlers.",
        );

        // 1. Direct validator matrix: non-Decision -> Decision blocked; Decision -> Decision ok;
        //    any -> HV Axiom blocked with CONSTITUTIONAL_SUPERSEDES_FORBIDDEN; backward-compatible
        //    wrapper fails closed on absent target_uid.
        {
            let conn = pool.acquire().expect("conn");
            for nt in [
                NodeType::Rule,
                NodeType::Convention,
                NodeType::Gotcha,
                NodeType::AntiPattern,
                NodeType::Axiom,
            ] {
                let err = validate_supersedes_target_for_node_type_in_namespace(
                    &conn,
                    ns,
                    "PROV-CAND",
                    nt,
                    "ADR-HTTP-TIMEOUT",
                )
                .expect_err("non-Decision superseding Decision must fail closed");
                assert!(
                    err.to_string().contains("DECISION_SUPERSEDES_FORBIDDEN"),
                    "expected DECISION_SUPERSEDES_FORBIDDEN for {nt:?}, got {err}"
                );
            }
            assert!(
                validate_supersedes_target_for_node_type_in_namespace(
                    &conn,
                    ns,
                    "ADR-NEW",
                    NodeType::Decision,
                    "ADR-HTTP-TIMEOUT",
                )
                .is_ok(),
                "Decision -> Decision supersession must remain valid"
            );
            let ax_err = validate_supersedes_target_for_node_type_in_namespace(
                &conn,
                ns,
                "ADR-NEW",
                NodeType::Decision,
                "AX-HV-LOCK",
            )
            .expect_err("HV Axiom target must fail closed");
            assert!(
                ax_err.to_string().contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"),
                "{ax_err}"
            );
            let compat_err = crate::db::validate_supersedes_target_in_namespace(
                &conn,
                ns,
                "UNINSERTED-RULE",
                "ADR-HTTP-TIMEOUT",
            )
            .expect_err("compat wrapper must fail closed on absent target_uid");
            assert!(
                compat_err.to_string().contains("DECISION_SUPERSEDES_FORBIDDEN"),
                "{compat_err}"
            );
        }

        // 2. cortex_teach_rule rejects supersedes_uid targeting Decision ADR as PermissionDenied.
        let teach_err = execute_teach_rule_with_context(
            &pool,
            &rcu,
            Some(&emb),
            &TeachRuleRequest {
                uid_opt: Some("RULE-BAD-SUP"),
                title: "Override Gateway Timeout",
                body: "Gateway request timeout must be 5 s.",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                actor: "mcp",
                origin_trace_id: None,
                now_iso: "2026-12-25T10:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("ADR-HTTP-TIMEOUT"),
                polarity_hint: None,
            },
            &TeachRuleContext::default(),
        )
        .expect_err("teach_rule targeting ADR must return PermissionDenied");
        assert!(
            matches!(teach_err, TeachRuleError::PermissionDenied(ref m) if m.contains("DECISION_SUPERSEDES_FORBIDDEN")),
            "expected PermissionDenied(DECISION_SUPERSEDES_FORBIDDEN), got {teach_err:?}"
        );

        // 3. Without supersedes_uid, related_candidates returns RuleLike Convention and excludes
        //    Decision & Axiom, while active-ADR unit conflict surfaces in adr_unit_conflicts.
        let staged = execute_teach_rule_with_context(
            &pool,
            &rcu,
            Some(&emb),
            &TeachRuleRequest {
                uid_opt: Some("RULE-GW-5S"),
                title: "Gateway Request Timeout",
                body: "Gateway request timeout must be 5 s across internal handlers.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp",
                origin_trace_id: None,
                now_iso: "2026-12-25T10:01:00Z",
            },
            &TeachRuleOptions::default(),
            &TeachRuleContext {
                egress_mode: "cloud_llm",
                review_horizon_days: Some(180),
            },
        )
        .expect("stage rule");
        assert!(
            staged
                .related_candidates
                .iter()
                .all(|c| c.uid != "ADR-HTTP-TIMEOUT" && c.uid != "AX-HV-LOCK"),
            "related_candidates must exclude Decision and Axiom: {:?}",
            staged.related_candidates
        );
        assert!(
            staged
                .related_candidates
                .iter()
                .any(|c| c.uid == "CONV-HTTP-TIMEOUT"),
            "RuleLike Convention must still appear in related_candidates: {:?}",
            staged.related_candidates
        );
        assert!(
            staged
                .adr_unit_conflicts
                .iter()
                .any(|u| u.uid == "ADR-HTTP-TIMEOUT"),
            "ADR unit conflict must surface in adr_unit_conflicts: {:?}",
            staged.adr_unit_conflicts
        );
    }
}
