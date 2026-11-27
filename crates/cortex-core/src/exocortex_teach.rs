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
    promote_teach_rule_atomic, validate_supersedes_target_in_namespace,
};
use crate::db::{
    ApprovalAttestation, SqlitePool, get_hitl_mutation_row, insert_node,
    request_hitl_mutation_for_namespace_v5,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::generate_csprng_nonce_hex;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::schema_v5::MAX_RELATED_RULE_CANDIDATES;
use crate::tensor::Embedder;
use crate::yaml_lite::yaml_quote_string;
use serde::{Deserialize, Serialize};
use std::io;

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeachRuleResult {
    pub node: NodeRecord,
    pub mutation_id: String,
    /// Deprecated in Schema v5 (`ADR-0009` §4.2): always empty since `outbox_queue` dual-write is
    /// disabled and `pending_hitl_mutations` is the sole HITL SSOT.
    pub outbox_id: String,
    pub draft_rule_rel_path: String,
    pub draft_rule_yaml: String,
    pub supersedes_uid: Option<String>,
    pub polarity_hint: Option<String>,
    pub related_candidates: Vec<RelatedRuleCandidate>,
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

fn render_draft_rule_yaml(
    uid: &str,
    title: &str,
    body: &str,
    reversibility: Reversibility,
    supersedes_uid: Option<&str>,
    polarity_hint: Option<&str>,
) -> String {
    let mut out = format!(
        "# Candidate rule staged by cortex_teach_rule (PROVISIONAL — awaiting `cortex approve`)\n\
         id: {id}\n\
         status: \"PROVISIONAL\"\n\
         reversibility: {rev}\n\
         sensitivity: \"local_only\"\n\
         message: {msg}\n\
         rationale: {rat}\n",
        id = yaml_quote_string(uid),
        rev = yaml_quote_string(reversibility.as_str()),
        msg = yaml_quote_string(title),
        rat = yaml_quote_string(body),
    );
    if let Some(sup) = supersedes_uid {
        out.push_str(&format!("supersedes_uid: {}\n", yaml_quote_string(sup)));
    }
    if let Some(pol) = polarity_hint {
        out.push_str(&format!("polarity_hint: {}\n", yaml_quote_string(pol)));
    }
    out
}

fn scan_related_verified_rules(
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    exclude_uid: &str,
    title: &str,
    body: &str,
) -> Result<Vec<RelatedRuleCandidate>, TeachRuleError> {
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
    let snap = rcu.load_snapshot();
    // Fetch extra slots to filter out `CONSTITUTIONAL` axioms and self-UID cleanly.
    let raw_hits = snap.search_cosine_top_k(&qvec, namespace, "strictly_local", 16);
    let mut out = Vec::with_capacity(MAX_RELATED_RULE_CANDIDATES);
    for (node, cosine) in raw_hits {
        if node.namespace == namespace
            && node.uid != exclude_uid
            && node.stage_status == StageStatus::Active
            && node.epistemic_status == EpistemicStatus::HumanVerified
        {
            out.push(RelatedRuleCandidate {
                uid: node.uid,
                title: node.title,
                cosine,
            });
            if out.len() >= MAX_RELATED_RULE_CANDIDATES {
                break;
            }
        }
    }
    Ok(out)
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

    let related_candidates = match embedder_opt {
        Some(emb) => scan_related_verified_rules(rcu, emb, ns, &uid, req.title, req.body)?,
        None => Vec::new(),
    };
    let related_candidates_json = if related_candidates.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&related_candidates)
                .map_err(|e| TeachRuleError::Io(io::Error::other(e.to_string())))?,
        )
    };

    let mut conn = cortex_pool.acquire()?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    // Fail-closed validation of `supersedes_uid` inside the write transaction.
    if let Some(sup_uid) = supersedes_uid_clean.as_deref()
        && let Err(e) = validate_supersedes_target_in_namespace(&tx, ns, &uid, sup_uid)
    {
        let msg = e.to_string();
        return Err(if msg.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN") {
            TeachRuleError::PermissionDenied(msg)
        } else {
            TeachRuleError::InvalidInput(msg)
        });
    }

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
        review_horizon_days: Some(180),
        created_at: req.now_iso.to_string(),
    };

    let inserted = insert_node(&tx, &new_node)?;

    let reason = match polarity_hint {
        Some(pol) => format!(
            "MCP cortex_teach_rule (polarity={pol}) awaiting local human approval (`cortex approve`)"
        ),
        None => "MCP cortex_teach_rule awaiting local human approval (`cortex approve`)".to_string(),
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
    let draft_rule_yaml = render_draft_rule_yaml(
        &uid,
        req.title,
        req.body,
        req.reversibility,
        supersedes_uid_clean.as_deref(),
        polarity_hint,
    );

    Ok(TeachRuleResult {
        node: inserted,
        mutation_id,
        outbox_id: String::new(),
        draft_rule_rel_path,
        draft_rule_yaml,
        supersedes_uid: supersedes_uid_clean,
        polarity_hint: polarity_hint.map(ToOwned::to_owned),
        related_candidates,
    })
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
    let row = get_hitl_mutation_row(&conn, mutation_id)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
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
