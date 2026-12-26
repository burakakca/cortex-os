//! Authorized `SUPERSEDES`, `adr_amendments`, and `adr_epistemic_meta` synchronization helpers
//! extracted from [`crate::md_sync`] (`ADR-0004`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::db;
use crate::db::adr_epistemic_ops::{
    has_active_supersedes_edge_between, list_active_frontmatter_amendments_by_src,
    soft_deprecate_adr_amendment, soft_deprecate_conflicting_amendment_in_tx,
    upsert_adr_amendment_active, upsert_adr_epistemic_meta,
};
use crate::maintainers::{DecisionScopeTarget, MaintainersRegistry};
use crate::md_sync::MarkdownFrontmatter;
use crate::path_globs::extract_path_globs_from_text;
use crate::policy_ratchet::{PolicyLockfile, effective_quorum_floor};
use crate::rcu::RcuIndex;
use crate::schema::{
    EdgeRelation, EpistemicStatus, NewEdge, NodeRecord, NodeType, Reversibility, StageStatus,
};
use crate::schema_v6::{AdrAmendmentOrigin, AdrAmendmentRecord, AdrEpistemicMetaRecord};
use std::collections::BTreeSet;

/// Governance authorization context for [`sync_supersedes_edges_authorized`] and
/// [`sync_adr_amendments_authorized`].
#[derive(Debug, Clone, Copy)]
pub struct SupersedesAuthorizationContext<'a> {
    pub maintainers: Option<&'a MaintainersRegistry>,
    pub policy_lock: Option<&'a PolicyLockfile>,
    pub verified_approvers: &'a [String],
    pub verified_vetoers: &'a [String],
    pub src_path_globs: &'a [String],
    pub src_risk_tags: &'a [String],
    pub now_iso: &'a str,
}

fn clean_inline_yaml_token(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let unquoted = if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].trim()
    } else {
        t
    };
    if unquoted.is_empty() || matches!(unquoted, "null" | "~" | "[]" | "{}") {
        None
    } else {
        Some(unquoted.to_string())
    }
}

fn push_unique_ci(out: &mut Vec<String>, candidate: &str) {
    if let Some(clean) = clean_inline_yaml_token(candidate)
        && !out.iter().any(|existing| existing.eq_ignore_ascii_case(&clean))
    {
        out.push(clean);
    }
}

pub(crate) fn extract_risk_tags_from_node_body(body: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let mut in_block = false;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if in_block {
            if let Some(item) = trimmed.strip_prefix("- ") {
                push_unique_ci(&mut tags, item);
                continue;
            }
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                in_block = false;
            }
        }
        let Some(rest) = trimmed.strip_prefix("risk_tags:") else {
            continue;
        };
        let val = rest.trim();
        if val.is_empty() {
            in_block = true;
            continue;
        }
        if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            for item in inner.split(',') {
                push_unique_ci(&mut tags, item);
            }
        } else {
            push_unique_ci(&mut tags, val);
        }
    }
    tags
}

pub(crate) fn eval_single_node_edge_authority(
    node: &NodeRecord,
    extra_path_globs: &[String],
    extra_risk_tags: &[String],
    auth: &SupersedesAuthorizationContext<'_>,
) -> bool {
    let body_globs = extract_path_globs_from_text(&node.body);
    // Keep `globs` empty whenever `node.body` is unscoped so repo-wide/global scope cannot be narrowed.
    // `exclude_path_globs` is strictly recall-only and NEVER passed into `DecisionScopeTarget`.
    let mut globs: Vec<String> = Vec::new();
    if !body_globs.is_empty() {
        for g in body_globs.iter().chain(extra_path_globs.iter()) {
            let t = g.trim();
            if !t.is_empty() && !globs.iter().any(|existing| existing == t) {
                globs.push(t.to_string());
            }
        }
    }

    let body_tags = extract_risk_tags_from_node_body(&node.body);
    let mut risk_tags: Vec<String> = Vec::new();
    for tag in body_tags.iter().chain(extra_risk_tags.iter()) {
        let t = tag.trim();
        if !t.is_empty()
            && !risk_tags
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(t))
        {
            risk_tags.push(t.to_string());
        }
    }

    let is_constitutional =
        node.epistemic_status == EpistemicStatus::Constitutional || node.node_type == NodeType::Axiom;
    let is_high_risk = node.reversibility == Reversibility::OneWayDoor || is_constitutional;
    let lock_floor = auth
        .policy_lock
        .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
        .unwrap_or(1);

    if let Some(reg) = auth.maintainers {
        let target = DecisionScopeTarget {
            path_globs: &globs,
            risk_tags: &risk_tags,
            is_high_risk,
            is_constitutional,
        };
        reg.evaluate_decision_signatures(
            &target,
            lock_floor,
            auth.now_iso,
            auth.verified_approvers,
            auth.verified_vetoers,
        )
        .is_approved()
    } else {
        lock_floor <= 1
    }
}

/// Enforce cross-domain `ADR-0004` RBAC conjunction across `src_node ∪ dst_node`: BOTH nodes must
/// independently satisfy their domain scopes, quorum, `required_roles`, `veto_roles`, `Axiom` /
/// `OneWayDoor` high-risk floors, and `policy.lock.json` floor.
pub fn is_adr_edge_authorized_for_pair(
    src_node: &NodeRecord,
    dst_node: &NodeRecord,
    auth: &SupersedesAuthorizationContext<'_>,
) -> bool {
    eval_single_node_edge_authority(src_node, auth.src_path_globs, auth.src_risk_tags, auth)
        && eval_single_node_edge_authority(dst_node, &[], &[], auth)
}

fn insert_supersedes_edge_scoped(
    conn: &rusqlite::Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    dst_uid: &str,
    edge_ts: &str,
) -> rusqlite::Result<bool> {
    let already_active: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM edges
            WHERE namespace = ?1 AND src_uid = ?2 AND dst_uid = ?3
              AND relation = 'SUPERSEDES' AND stage_status = 'ACTIVE'
        )",
        rusqlite::params![src_node.namespace, src_node.uid, dst_uid],
        |r| r.get(0),
    )?;
    if already_active {
        return Ok(false);
    }
    let base_id = format!("EDGE-SUPERSEDES-{}-{dst_uid}", src_node.uid);
    let existing_owner: Option<String> = conn
        .query_row(
            "SELECT namespace FROM edges WHERE edge_id = ?1",
            rusqlite::params![base_id],
            |r| r.get(0),
        )
        .ok();
    let edge_id = match existing_owner {
        None => base_id,
        Some(owner) if owner == src_node.namespace => return Ok(false),
        Some(_) => {
            let ns_hash = blake3::hash(src_node.namespace.as_bytes()).to_hex();
            let scoped_id = format!(
                "EDGE-SUPERSEDES-{}-{}-{dst_uid}",
                &ns_hash.as_str()[..8],
                src_node.uid
            );
            if db::get_edge_by_id(conn, &scoped_id)?.is_some() {
                return Ok(false);
            }
            scoped_id
        }
    };
    let edge_rec = crate::db::edges_ops::insert_edge_for_namespace(
        conn,
        &src_node.namespace,
        &NewEdge {
            edge_id,
            src_uid: src_node.uid.clone(),
            dst_uid: dst_uid.to_string(),
            relation: EdgeRelation::Supersedes,
            weight: 1.0,
            stage_status: StageStatus::Active,
            valid_from: edge_ts.to_string(),
            updated_at: edge_ts.to_string(),
        },
    )?;
    rcu.apply_edge_mutation(&edge_rec);
    // Preserve `SUPERSEDES > AMENDS > CONFLICTS_WITH` precedence unconditionally.
    let conflict_reason = format!("superseded by {} ({})", src_node.uid, edge_rec.edge_id);
    for dep_am in soft_deprecate_conflicting_amendment_in_tx(
        conn,
        &src_node.namespace,
        &src_node.uid,
        dst_uid,
        edge_ts,
        &conflict_reason,
    )? {
        rcu.apply_amendment_mutation(&dep_am);
    }
    let dep_conflicts = crate::db::conflicts_ops::soft_deprecate_conflicts_with_between_in_tx(
        conn,
        &src_node.namespace,
        &src_node.uid,
        dst_uid,
        edge_ts,
        &conflict_reason,
    )?;
    let _ = rcu.apply_edge_mutations(&dep_conflicts);
    let dep_depends = crate::db::conflicts_ops::soft_deprecate_depends_on_between_in_tx(
        conn,
        &src_node.namespace,
        &src_node.uid,
        dst_uid,
        edge_ts,
        &conflict_reason,
    )?;
    let _ = rcu.apply_edge_mutations(&dep_depends);
    Ok(true)
}

fn is_supersedes_target_type_allowed(src_node: &NodeRecord, dst_node: &NodeRecord) -> bool {
    if dst_node.epistemic_status == EpistemicStatus::Constitutional
        || dst_node.node_type == NodeType::Axiom
    {
        return false;
    }
    if dst_node.node_type == NodeType::Decision
        && !matches!(src_node.node_type, NodeType::Decision | NodeType::Axiom)
    {
        return false;
    }
    true
}

/// Idempotently create `EdgeRelation::Supersedes` edges from a verified, active ADR node to each
/// target UID in `supersedes` within the same namespace, enforcing `src_node ∪ dst_node` RBAC
/// (`ADR-0004`) and soft-deprecating any conflicting active `adr_amendments` row.
pub fn sync_supersedes_edges_authorized(
    conn: &rusqlite::Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    supersedes: &[String],
    auth: &SupersedesAuthorizationContext<'_>,
) -> rusqlite::Result<usize> {
    if !matches!(
        src_node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) || src_node.stage_status != StageStatus::Active
    {
        return Ok(0);
    }
    let targets: BTreeSet<String> = supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(&src_node.uid))
        .map(ToOwned::to_owned)
        .collect();
    if targets.is_empty() {
        return Ok(0);
    }
    let edge_ts = if auth.now_iso.trim().is_empty() {
        src_node.valid_from.as_str()
    } else {
        auth.now_iso.trim()
    };
    let mut inserted_count = 0usize;
    for dst_uid in targets {
        let Some(dst_node) = db::get_node_by_namespace_and_uid(conn, &src_node.namespace, &dst_uid)?
        else {
            continue;
        };
        if !is_supersedes_target_type_allowed(src_node, &dst_node)
            || !is_adr_edge_authorized_for_pair(src_node, &dst_node, auth)
        {
            continue;
        }
        if insert_supersedes_edge_scoped(conn, rcu, src_node, &dst_uid, edge_ts)? {
            inserted_count += 1;
        }
    }
    Ok(inserted_count)
}

/// Idempotently create `EdgeRelation::Supersedes` edges without external maintainer verification
/// (for solo/pre-authorized flows where authority has already been verified).
pub fn sync_supersedes_edges_idempotent(
    conn: &rusqlite::Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    supersedes: &[String],
    now_iso: &str,
) -> rusqlite::Result<usize> {
    if !matches!(
        src_node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) || src_node.stage_status != StageStatus::Active
    {
        return Ok(0);
    }
    let targets: BTreeSet<String> = supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(&src_node.uid))
        .map(ToOwned::to_owned)
        .collect();
    if targets.is_empty() {
        return Ok(0);
    }
    let edge_ts = if now_iso.trim().is_empty() {
        src_node.valid_from.as_str()
    } else {
        now_iso.trim()
    };
    let mut inserted_count = 0usize;
    for dst_uid in targets {
        let Some(dst_node) = db::get_node_by_namespace_and_uid(conn, &src_node.namespace, &dst_uid)?
        else {
            continue;
        };
        if !is_supersedes_target_type_allowed(src_node, &dst_node) {
            continue;
        }
        if insert_supersedes_edge_scoped(conn, rcu, src_node, &dst_uid, edge_ts)? {
            inserted_count += 1;
        }
    }
    Ok(inserted_count)
}

/// Synchronize frontmatter `amends:` edges for an authorized verified active `src_node`
/// (`ADR-20261222-BD73E9` §3.4):
/// - Never short-circuits on empty `amends`: always reconciles removed `origin = 'frontmatter'`
///   rows while preserving DB-only `origin = 'cli_db'` rows.
/// - Requires `dst_node.stage_status == Active && dst_node.epistemic_status == HumanVerified`
///   (rejecting `CONSTITUTIONAL`, `PROVISIONAL`, `DEPRECATED`, and `ARCHIVED` targets).
/// - Enforces zero self-amendment, `amends ∩ supersedes == ∅` (against both frontmatter and
///   active SQLite `SUPERSEDES` edges), and `ADR-0004` `src ∪ dst` RBAC conjunction.
pub fn sync_adr_amendments_authorized(
    conn: &rusqlite::Connection,
    rcu: &RcuIndex,
    src_node: &NodeRecord,
    amends: &[String],
    supersedes: &[String],
    auth: &SupersedesAuthorizationContext<'_>,
) -> rusqlite::Result<usize> {
    if !matches!(
        src_node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) || src_node.stage_status != StageStatus::Active
    {
        return Ok(0);
    }
    let sup_lower: BTreeSet<String> = supersedes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let targets: BTreeSet<String> = amends
        .iter()
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && is_valid_adr_uid(s)
                && !s.eq_ignore_ascii_case(&src_node.uid)
                && !sup_lower.contains(&s.to_ascii_lowercase())
        })
        .map(ToOwned::to_owned)
        .collect();
    let targets_lower: BTreeSet<String> = targets.iter().map(|s| s.to_ascii_lowercase()).collect();

    let edge_ts = if auth.now_iso.trim().is_empty() {
        src_node.valid_from.as_str()
    } else {
        auth.now_iso.trim()
    };

    let mut synced_count = 0usize;
    for dst_uid in &targets {
        let Some(dst_node) = db::get_node_by_namespace_and_uid(conn, &src_node.namespace, dst_uid)?
        else {
            continue;
        };
        if dst_node.stage_status != StageStatus::Active
            || dst_node.epistemic_status != EpistemicStatus::HumanVerified
        {
            continue;
        }
        if has_active_supersedes_edge_between(conn, &src_node.namespace, &src_node.uid, dst_uid)? {
            continue;
        }
        if !is_adr_edge_authorized_for_pair(src_node, &dst_node, auth) {
            continue;
        }
        let rec = upsert_adr_amendment_active(
            conn,
            &src_node.namespace,
            &src_node.uid,
            &dst_node.uid,
            AdrAmendmentOrigin::Frontmatter,
            edge_ts,
            "md_sync_frontmatter_amend",
        )?;
        rcu.apply_amendment_mutation(&rec);
        let dep_conflicts = crate::db::conflicts_ops::soft_deprecate_conflicts_with_between_in_tx(
            conn,
            &src_node.namespace,
            &src_node.uid,
            &dst_node.uid,
            edge_ts,
            "superseded_by_frontmatter_amends",
        )?;
        let _ = rcu.apply_edge_mutations(&dep_conflicts);
        synced_count += 1;
    }

    // Reconcile removals strictly for `origin = 'frontmatter'` rows (preserving `'cli_db'` rows).
    for existing in list_active_frontmatter_amendments_by_src(conn, &src_node.namespace, &src_node.uid)?
    {
        if !targets_lower.contains(&existing.dst_uid.to_ascii_lowercase())
            && let Some(dep) = soft_deprecate_adr_amendment(
                conn,
                &src_node.namespace,
                &src_node.uid,
                &existing.dst_uid,
                edge_ts,
                "md_sync_frontmatter_amend_removed",
            )?
        {
            rcu.apply_amendment_mutation(&dep);
        }
    }

    Ok(synced_count)
}

/// Synchronize frontmatter-managed epistemic lists (`assumptions`, `revisit_if`,
/// `exclude_path_globs`, `verified_by`) into `adr_epistemic_meta` and `RcuIndex`.
/// Skips empty inserts when no row exists yet, reconciles cleared fields when a row exists,
/// and preserves all pre-provisioned lifecycle columns with zero WAL churn on no-op.
pub fn sync_adr_epistemic_meta_for_node(
    conn: &rusqlite::Connection,
    rcu: &RcuIndex,
    node: &NodeRecord,
    fm: &MarkdownFrontmatter,
    now_iso: &str,
) -> rusqlite::Result<Option<AdrEpistemicMetaRecord>> {
    if !matches!(
        node.epistemic_status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) || node.stage_status != StageStatus::Active
    {
        return Ok(None);
    }
    let ts = if now_iso.trim().is_empty() {
        node.updated_at.as_str()
    } else {
        now_iso.trim()
    };
    let rec_opt = upsert_adr_epistemic_meta(
        conn,
        &node.namespace,
        &node.uid,
        &fm.assumptions,
        &fm.revisit_if,
        &fm.exclude_path_globs,
        &fm.verified_by,
        ts,
    )?;
    if let Some(ref rec) = rec_opt {
        rcu.apply_epistemic_meta_mutation(rec);
    }
    Ok(rec_opt)
}

/// Return `true` iff `rec`'s four frontmatter-managed lists equal `fm`'s trimmed lists verbatim.
pub fn epistemic_meta_matches_frontmatter(
    rec: &AdrEpistemicMetaRecord,
    fm: &MarkdownFrontmatter,
) -> bool {
    let clean = |v: &[String]| -> Vec<String> {
        v.iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    rec.assumptions == clean(&fm.assumptions)
        && rec.revisit_if == clean(&fm.revisit_if)
        && rec.exclude_path_globs == clean(&fm.exclude_path_globs)
        && rec.verified_by == clean(&fm.verified_by)
}

/// Return `true` iff the cleaned case-insensitive set of `fm_amends` matches the active
/// `origin = 'frontmatter'` rows already persisted in `adr_amendments`.
pub fn frontmatter_amends_match_records(
    fm_amends: &[String],
    existing_frontmatter_records: &[AdrAmendmentRecord],
) -> bool {
    let incoming_set: BTreeSet<String> = fm_amends
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let existing_set: BTreeSet<String> = existing_frontmatter_records
        .iter()
        .map(|r| r.dst_uid.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    incoming_set == existing_set
}

pub use crate::md_sync_depends::{
    EDGE_FM_DEPENDS_ON_PREFIX, canonical_fm_depends_on_edge_id,
    existing_frontmatter_epistemic_differs, frontmatter_depends_on_differs_for_stamp_guard,
    frontmatter_depends_on_match_edges, has_active_depends_on_path,
    list_active_frontmatter_depends_on_by_src, sync_adr_depends_on_authorized,
    sync_all_adr_frontmatter_links_and_meta,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ApprovalAttestation, SqlitePool, insert_node_attested};
    use crate::schema::{NewNode, Sensitivity};

    #[test]
    fn supersedes_sync_enforces_decision_and_axiom_target_type_parity() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");
        let rcu = RcuIndex::new("det");
        let ns = "ws:md-sync-supersedes-parity";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        };
        let seed = |uid: &str, node_type: NodeType, epistemic: EpistemicStatus| {
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type,
                    title: uid.to_string(),
                    body: format!("Body for {uid}"),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: epistemic,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed node")
        };

        let old_dec = seed("ADR-OLD-DEC", NodeType::Decision, EpistemicStatus::HumanVerified);
        let new_dec = seed("ADR-NEW-DEC", NodeType::Decision, EpistemicStatus::HumanVerified);
        let old_rule = seed("RULE-OLD-1", NodeType::Rule, EpistemicStatus::HumanVerified);
        let new_rule = seed("RULE-NEW-1", NodeType::Rule, EpistemicStatus::HumanVerified);
        let const_ax = seed("AX-CONST-1", NodeType::Axiom, EpistemicStatus::Constitutional);
        let hv_ax = seed("AX-HV-1", NodeType::Axiom, EpistemicStatus::HumanVerified);

        let auth = SupersedesAuthorizationContext {
            maintainers: None,
            policy_lock: None,
            verified_approvers: &[],
            verified_vetoers: &[],
            src_path_globs: &[],
            src_risk_tags: &[],
            now_iso: "2026-12-25T12:00:00Z",
        };
        let forbidden_for_rule = vec![
            old_dec.uid.clone(),
            const_ax.uid.clone(),
            hv_ax.uid.clone(),
        ];
        assert_eq!(
            sync_supersedes_edges_authorized(&conn, &rcu, &new_rule, &forbidden_for_rule, &auth)
                .expect("auth rule"),
            0
        );
        assert_eq!(
            sync_supersedes_edges_idempotent(
                &conn,
                &rcu,
                &new_rule,
                &forbidden_for_rule,
                "2026-12-25T12:00:00Z",
            )
            .expect("idempotent rule"),
            0
        );

        let mixed_for_dec = vec![
            old_dec.uid.clone(),
            const_ax.uid.clone(),
            hv_ax.uid.clone(),
        ];
        assert_eq!(
            sync_supersedes_edges_authorized(&conn, &rcu, &new_dec, &mixed_for_dec, &auth)
                .expect("auth dec"),
            1,
            "Decision may supersede Decision but never Constitutional or Axiom"
        );
        assert_eq!(
            sync_supersedes_edges_idempotent(
                &conn,
                &rcu,
                &new_rule,
                std::slice::from_ref(&old_rule.uid),
                "2026-12-25T12:00:00Z",
            )
            .expect("rule -> rule"),
            1
        );
    }
}
