//! Cryptographically verified `_cortex/adr_lifecycle.json` restoration & SQLite/RCU reconciliation
//! for [`crate::md_sync`] (`ADR-20261222-9807F7` §3.2).

#![forbid(unsafe_code)]

use crate::adr_lifecycle::{
    AdrLifecycleEntry, AdrLifecycleLedger, AdrLifecycleStatus, SoloPinOutcome,
    find_enclosing_git_root_nofollow, load_adr_lifecycle_ledger_nofollow_with_raw,
    verify_adr_lifecycle_entry_against_policy, verify_solo_lifecycle_pin,
};
use crate::policy_ratchet::PolicyLockfile;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::audit_ledger::{AuditLedgerInput, AuditLedgerStore};
use crate::db::adr_epistemic_ops::{
    has_active_supersedes_edge_between, soft_deprecate_conflicting_amendment_in_tx,
    upsert_adr_epistemic_lifecycle,
};
use crate::db::{self, ApprovalAttestation};
use crate::ipc_auth::constant_time_eq;
use crate::xml_safe::generate_csprng_nonce_hex;
use crate::maintainers::{DecisionScopeTarget, MaintainersRegistry};
use crate::md_sync::{MarkdownFrontmatter, adr_frontmatter_signing_digest};
use crate::rcu::RcuIndex;
use crate::schema::{
    EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NewNode, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus,
};
use crate::schema_v6::AdrAmendmentRecord;
use crate::util::next_monotonic_iso;
use rusqlite::Connection;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::Path;

pub use crate::md_sync_lifecycle_h8::apply_verified_lifecycle_veto_h8;

/// Verified ledger entry matched to a specific on-disk Markdown ADR.
#[derive(Debug, Clone)]
pub struct VerifiedLifecycleMatch {
    pub entry: AdrLifecycleEntry,
    pub verified_signers: BTreeSet<String>,
    pub channel: &'static str,
}

/// Deferred Pass-2 `SUPERSEDES` link requested by a verified `status == Deprecated` ledger entry.
#[derive(Debug, Clone)]
pub struct DeferredLifecycleSupersedes {
    pub namespace: String,
    pub deprecated_uid: String,
    pub superseded_by: String,
    pub now_iso: String,
}

/// Directory-scoped preloaded governance & lifecycle ledger context so `sync_markdown_dir_readonly`
/// performs `O(1)` disk reads, JSON parses, and solo-pin verifications across all `N` ADRs.
pub(crate) struct MdSyncDirContext {
    pub(crate) policy_lock: Option<PolicyLockfile>,
    pub(crate) maintainers: Option<MaintainersRegistry>,
    pub(crate) git_root: Option<PathBuf>,
    pub(crate) loaded_ledger: Option<AdrLifecycleLedger>,
    pub(crate) solo_pin_outcome: Option<SoloPinOutcome>,
    pub(crate) ledger_deleted_warned: AtomicBool,
}

impl MdSyncDirContext {
    pub(crate) fn load_for_dir(
        dir_path: &Path,
        policy_lock: Option<PolicyLockfile>,
        maintainers: Option<MaintainersRegistry>,
        cortex_home: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let probe_child = dir_path.join("_probe.md");
        let git_root = find_enclosing_git_root_nofollow(&probe_child);
        let loaded_opt = match git_root.as_deref() {
            Some(root) => load_adr_lifecycle_ledger_nofollow_with_raw(root)?,
            None => None,
        };
        let solo_pin_outcome = if maintainers.is_none() {
            git_root.as_deref().map(|root| {
                let (ledger_opt, raw_opt) = match loaded_opt.as_ref() {
                    Some((l, raw, _)) => (Some(l), Some(raw.as_slice())),
                    None => (None, None),
                };
                verify_solo_lifecycle_pin(cortex_home, root, raw_opt, ledger_opt)
            })
        } else {
            None
        };
        if let Some(SoloPinOutcome::Tamper { ref reason }) = solo_pin_outcome {
            anyhow::bail!("POLICY_TAMPER_DETECTED: solo lifecycle pin tamper: {reason}");
        }
        Ok(Self {
            policy_lock,
            maintainers,
            git_root,
            loaded_ledger: loaded_opt.map(|(l, _, _)| l),
            solo_pin_outcome,
            ledger_deleted_warned: AtomicBool::new(false),
        })
    }
}

/// Inspect `_cortex/adr_lifecycle.json` for `md_path` and verify authority (team SSHSIG quorum or
/// solo host-local keyed-MAC pin). Reuses `dir_ctx` when syncing a directory so ledger parsing and
/// solo-pin MAC checks stay `O(1)` across all files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_verified_lifecycle_entry_for_file(
    md_path: &Path,
    uid: &str,
    fm: &MarkdownFrontmatter,
    body_stamp_verified_lower: Option<&str>,
    scope_target: &DecisionScopeTarget<'_>,
    lock_quorum_floor: usize,
    maintainers_opt: Option<&MaintainersRegistry>,
    verified_git_vetoers: &BTreeSet<String>,
    now_iso: &str,
    cortex_home: Option<&Path>,
    dir_ctx: Option<&MdSyncDirContext>,
) -> anyhow::Result<Option<VerifiedLifecycleMatch>> {
    // Only sealed `HUMAN_VERIFIED` Markdown ADRs are eligible for lifecycle ledger reconciliation;
    // `PROVISIONAL` drafts can never be promoted or deprecated via `_cortex/adr_lifecycle.json`.
    if fm.epistemic_status != Some(EpistemicStatus::HumanVerified) {
        return Ok(None);
    }

    let local_git_root;
    let local_loaded;
    let (git_root, ledger_opt, raw_opt) = if let Some(ctx) = dir_ctx {
        let Some(root) = ctx.git_root.as_deref() else {
            return Ok(None);
        };
        (root, ctx.loaded_ledger.as_ref(), None)
    } else {
        let Some(root) = find_enclosing_git_root_nofollow(md_path) else {
            return Ok(None);
        };
        local_git_root = root;
        local_loaded = load_adr_lifecycle_ledger_nofollow_with_raw(&local_git_root)?;
        let (l_opt, r_opt) = match local_loaded.as_ref() {
            Some((l, raw, _)) => (Some(l), Some(raw.as_slice())),
            None => (None, None),
        };
        (local_git_root.as_path(), l_opt, r_opt)
    };

    if let Some(reg) = maintainers_opt {
        let Some(ledger) = ledger_opt else {
            return Ok(None);
        };
        let Some((entry_uid, entry)) = ledger.get_entry_ci(uid) else {
            return Ok(None);
        };
        let Some(stamp_lower) = body_stamp_verified_lower else {
            return Ok(None);
        };
        let expected_bound = adr_frontmatter_signing_digest(fm, stamp_lower);
        let Ok(audit) = verify_adr_lifecycle_entry_against_policy(
            reg,
            &ledger.ledger_id,
            entry_uid,
            entry,
            &expected_bound,
            scope_target,
            lock_quorum_floor,
            verified_git_vetoers,
            now_iso,
        ) else {
            return Ok(None);
        };
        if !audit.verdict.is_approved() {
            return Ok(None);
        }
        return Ok(Some(VerifiedLifecycleMatch {
            entry: entry.clone(),
            verified_signers: audit.verified_approvers,
            channel: "maintainer_lifecycle_sshsig",
        }));
    }

    // Solo mode (`_genesis/maintainers.toml` absent): NEVER auto-trust unpinned working-tree edits.
    let local_pin_outcome;
    let pin_outcome = if let Some(ctx) = dir_ctx {
        match ctx.solo_pin_outcome.as_ref() {
            Some(o) => o,
            None => return Ok(None),
        }
    } else {
        local_pin_outcome = verify_solo_lifecycle_pin(cortex_home, git_root, raw_opt, ledger_opt);
        &local_pin_outcome
    };
    match pin_outcome {
        SoloPinOutcome::Verified { .. } => {
            if scope_target.is_constitutional || lock_quorum_floor > 1 {
                return Ok(None);
            }
            let Some(ledger) = ledger_opt else {
                return Ok(None);
            };
            let Some((_entry_uid, entry)) = ledger.get_entry_ci(uid) else {
                return Ok(None);
            };
            let Some(stamp_lower) = body_stamp_verified_lower else {
                return Ok(None);
            };
            let expected_bound = adr_frontmatter_signing_digest(fm, stamp_lower);
            if !constant_time_eq(
                entry.target_bound_digest.as_bytes(),
                expected_bound.as_bytes(),
            ) {
                return Ok(None);
            }
            Ok(Some(VerifiedLifecycleMatch {
                entry: entry.clone(),
                verified_signers: BTreeSet::from(["local_human_solo_pin".to_string()]),
                channel: "solo_lifecycle_pin_verified",
            }))
        }
        SoloPinOutcome::Tamper { reason } => {
            anyhow::bail!("POLICY_TAMPER_DETECTED: solo lifecycle pin tamper: {reason}");
        }
        SoloPinOutcome::LedgerDeleted { pinned_revision } => {
            let should_warn = dir_ctx
                .map(|c| !c.ledger_deleted_warned.swap(true, Ordering::Relaxed))
                .unwrap_or(true);
            if should_warn {
                eprintln!(
                    "warning: ADR_LIFECYCLE_DELETED: pinned `_cortex/adr_lifecycle.json` (rev {pinned_revision}) is missing in `{}`; preserving existing DB deprecated state without resurrection",
                    git_root.display()
                );
            }
            Ok(None)
        }
        SoloPinOutcome::Unpinned { .. }
        | SoloPinOutcome::SandboxRestricted { .. }
        | SoloPinOutcome::NotApplicable => Ok(None),
    }
}

/// Bounded BFS check: returns `true` if `start_uid` can already reach `target_uid` via active
/// `SUPERSEDES` edges in `namespace` (adding `target_uid -> start_uid` would create a cycle).
fn has_active_supersedes_path(
    conn: &Connection,
    namespace: &str,
    start_uid: &str,
    target_uid: &str,
) -> rusqlite::Result<bool> {
    if start_uid.eq_ignore_ascii_case(target_uid) {
        return Ok(true);
    }
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    visited.insert(start_uid.to_ascii_uppercase());
    queue.push_back(start_uid.to_string());
    let mut stmt = conn.prepare(
        "SELECT dst_uid FROM edges
         WHERE namespace = ?1 AND src_uid = ?2
           AND relation = 'SUPERSEDES' AND stage_status = 'ACTIVE'",
    )?;
    let mut hops = 0usize;
    while let Some(cur) = queue.pop_front() {
        hops += 1;
        if hops > 512 {
            return Ok(true);
        }
        let nexts = stmt
            .query_map(rusqlite::params![namespace, cur], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for nxt in nexts {
            if nxt.eq_ignore_ascii_case(target_uid) {
                return Ok(true);
            }
            let key = nxt.to_ascii_uppercase();
            if visited.insert(key) {
                queue.push_back(nxt);
            }
        }
    }
    Ok(false)
}

pub(crate) struct LifecycleSupersedesLinkResult {
    pub new_edge: Option<EdgeRecord>, pub dep_ams: Vec<AdrAmendmentRecord>,
    pub dep_conflicts: Vec<EdgeRecord>, pub needs_pass2: bool,
}
impl LifecycleSupersedesLinkResult {
    fn empty(needs_pass2: bool) -> Self {
        Self { new_edge: None, dep_ams: Vec::new(), dep_conflicts: Vec::new(), needs_pass2 }
    }
}

/// Idempotently insert an active `SUPERSEDES` edge (`superseded_by -> deprecated_uid`) inside an
/// active transaction/connection, enforcing recall eligibility, active status, acyclicity, and
/// `SUPERSEDES > AMENDS > CONFLICTS_WITH` precedence.
pub(crate) fn try_link_lifecycle_superseded_by_in_tx(
    conn: &Connection,
    namespace: &str,
    deprecated_uid: &str,
    superseded_by_opt: Option<&str>,
    edge_ts: &str,
) -> rusqlite::Result<LifecycleSupersedesLinkResult> {
    let Some(by_uid_raw) = superseded_by_opt.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(LifecycleSupersedesLinkResult::empty(false)); };
    if by_uid_raw.eq_ignore_ascii_case(deprecated_uid) { return Ok(LifecycleSupersedesLinkResult::empty(false)); }
    let Some(by_node) = db::get_node_by_namespace_and_uid(conn, namespace, by_uid_raw)? else { return Ok(LifecycleSupersedesLinkResult::empty(true)); };
    if !by_node.epistemic_status.is_recall_eligible() || by_node.stage_status != StageStatus::Active { return Ok(LifecycleSupersedesLinkResult::empty(false)); }
    if has_active_supersedes_edge_between(conn, namespace, &by_node.uid, deprecated_uid)? || has_active_supersedes_path(conn, namespace, deprecated_uid, &by_node.uid)? { return Ok(LifecycleSupersedesLinkResult::empty(false)); }

    let base_id = format!("EDGE-SUPERSEDES-{}-{deprecated_uid}", by_node.uid);
    let existing_owner: Option<String> = conn
        .query_row("SELECT namespace FROM edges WHERE edge_id = ?1", rusqlite::params![base_id], |r| r.get(0))
        .ok();
    let edge_id = match existing_owner {
        None => base_id,
        Some(owner) if owner == namespace => return Ok(LifecycleSupersedesLinkResult::empty(false)),
        Some(_) => {
            let ns_hash = blake3::hash(namespace.as_bytes()).to_hex();
            let scoped = format!("EDGE-SUPERSEDES-{}-{}-{deprecated_uid}", &ns_hash.as_str()[..8], by_node.uid);
            if db::get_edge_by_id(conn, &scoped)?.is_some() { return Ok(LifecycleSupersedesLinkResult::empty(false)); }
            scoped
        }
    };
    let edge_rec = crate::db::edges_ops::insert_edge_for_namespace(conn, namespace, &NewEdge {
        edge_id, src_uid: by_node.uid.clone(), dst_uid: deprecated_uid.to_string(),
        relation: EdgeRelation::Supersedes, weight: 1.0, stage_status: StageStatus::Active,
        valid_from: edge_ts.to_string(), updated_at: edge_ts.to_string(),
    })?;
    let reason = format!("superseded by {} ({})", by_node.uid, edge_rec.edge_id);
    let dep_ams = soft_deprecate_conflicting_amendment_in_tx(conn, namespace, &by_node.uid, deprecated_uid, edge_ts, &reason)?;
    let mut dep_conflicts = crate::db::conflicts_ops::soft_deprecate_conflicts_with_between_in_tx(conn, namespace, &by_node.uid, deprecated_uid, edge_ts, &reason)?;
    dep_conflicts.extend(crate::db::conflicts_ops::soft_deprecate_depends_on_between_in_tx(conn, namespace, &by_node.uid, deprecated_uid, edge_ts, &reason)?);
    Ok(LifecycleSupersedesLinkResult { new_edge: Some(edge_rec), dep_ams, dep_conflicts, needs_pass2: false })
}

fn find_lifecycle_sig_for_signer<'a>(
    entry: &'a AdrLifecycleEntry,
    signer_id: &str,
) -> Option<&'a str> {
    entry
        .signatures
        .iter()
        .find(|s| s.signer == signer_id)
        .map(|s| s.sig.as_str())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_or_insert_provisional_in_tx(
    tx: &Connection,
    namespace: &str,
    uid: &str,
    title: &str,
    body: &str,
    node_type: NodeType,
    reversibility: Reversibility,
    sensitivity: Option<Sensitivity>,
    valid_from: &str,
    review_horizon_days: i64,
    model_id: &str,
) -> anyhow::Result<NodeRecord> {
    match db::get_node_by_namespace_and_uid(tx, namespace, uid)? {
        Some(existing) => {
            if existing.epistemic_status == EpistemicStatus::Constitutional
                || existing.node_type == NodeType::Axiom
            {
                anyhow::bail!(
                    "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot deprecate constitutional `{uid}`"
                );
            }
            Ok(existing)
        }
        None => {
            let new_node = NewNode {
                uid: uid.to_string(),
                namespace: namespace.to_string(),
                node_type,
                title: title.to_string(),
                body: body.to_string(),
                reversibility,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity,
                model_id: Some(model_id.to_string()),
                valid_from: valid_from.to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(review_horizon_days),
                created_at: valid_from.to_string(),
            };
            Ok(db::insert_node_attested(
                tx,
                &new_node,
                &ApprovalAttestation::Provisional,
            )?)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn promote_provisional_in_tx(
    tx: &Connection,
    current: NodeRecord,
    namespace: &str,
    uid: &str,
    short_nonce: &str,
    primary_actor: &str,
    matched: &VerifiedLifecycleMatch,
    now_iso: &str,
    change_reason: &str,
) -> anyhow::Result<NodeRecord> {
    if current.epistemic_status != EpistemicStatus::Provisional {
        return Ok(current);
    }
    let promo_ts = next_monotonic_iso(&current.valid_from, now_iso);
    let promo_mut_id = format!("HITL-LC-PROMO-{short_nonce}");
    db::request_hitl_mutation_for_namespace(
        tx,
        &promo_mut_id,
        namespace,
        uid,
        current.rev_seq,
        HitlAction::PromoteTeachRule,
        primary_actor,
        "verified ADR lifecycle ledger restoration",
        &promo_ts,
    )?;
    db::approve_hitl_mutation(tx, &promo_mut_id, &promo_ts)?;
    for signer_id in &matched.verified_signers {
        let sig_ref = find_lifecycle_sig_for_signer(&matched.entry, signer_id);
        db::record_hitl_approval(
            tx,
            &promo_mut_id,
            signer_id,
            matched.channel,
            sig_ref,
            &promo_ts,
        )?;
    }
    tx.execute(
        "UPDATE nodes
         SET epistemic_status = 'HUMAN_VERIFIED',
             valid_from = ?3,
             updated_at = ?3,
             change_reason = ?4
         WHERE namespace = ?1 AND uid = ?2",
        rusqlite::params![namespace, uid, promo_ts, change_reason],
    )?;
    Ok(db::get_node_by_namespace_and_uid(tx, namespace, uid)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?)
}

pub(crate) fn apply_deprecated_rcu_updates(
    conn: &Connection,
    rcu: &RcuIndex,
    current: &NodeRecord,
    new_edge: Option<EdgeRecord>,
    dep_ams: Vec<AdrAmendmentRecord>,
    dep_conflicts: &[EdgeRecord],
    meta_opt: Option<&crate::schema_v6::AdrEpistemicMetaRecord>,
) -> anyhow::Result<()> {
    rcu.mark_deprecated_in_namespace(
        Some(conn),
        &current.namespace,
        &current.uid,
        current.rowid_id,
        current.wal_seq.max(0) as u64,
        &current.updated_at,
    )?;
    if let Some(edge) = new_edge {
        rcu.apply_edge_mutation(&edge);
    }
    let _ = rcu.apply_edge_mutations(dep_conflicts);
    for am in dep_ams {
        rcu.apply_amendment_mutation(&am);
    }
    if let Some(meta) = meta_opt {
        rcu.apply_epistemic_meta_mutation(meta);
    }
    Ok(())
}

/// Atomically materialize and deprecate a non-vetoed ADR in SQLite + evict from `RcuIndex`
/// BEFORE active neural embedding (`ADR-20261222-9807F7` §3.2).
///
/// Satisfies `trg_nodes_guard_verified_hitl`, `trg_nodes_monotonic_valid_from`, and single-tx
/// `promo_ts -> post-promo rev_seq -> dep_ts` ordering on empty-DB rebuilds, AND reconciles
/// `superseded_by` idempotently even if the node was already deprecated (e.g., via `relay_sync`).
#[allow(clippy::too_many_arguments)]
pub fn apply_verified_lifecycle_deprecation(
    conn: &mut Connection,
    rcu: Option<&RcuIndex>,
    namespace: &str,
    uid: &str,
    title: &str,
    body: &str,
    node_type: NodeType,
    reversibility: Reversibility,
    sensitivity: Option<Sensitivity>,
    valid_from: &str,
    review_horizon_days: i64,
    model_id: &str,
    matched: &VerifiedLifecycleMatch,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
) -> anyhow::Result<(NodeRecord, Option<DeferredLifecycleSupersedes>)> {
    if node_type == NodeType::Axiom {
        anyhow::bail!("CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot deprecate Axiom `{uid}`");
    }
    let primary_actor = matched
        .verified_signers
        .iter()
        .next()
        .map(String::as_str)
        .unwrap_or("adr_lifecycle_ledger")
        .to_string();
    let nonce = generate_csprng_nonce_hex()?;
    let short_nonce = &nonce[..12];

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut current = load_or_insert_provisional_in_tx(
        &tx,
        namespace,
        uid,
        title,
        body,
        node_type,
        reversibility,
        sensitivity,
        valid_from,
        review_horizon_days,
        model_id,
    )?;
    current = promote_provisional_in_tx(
        &tx,
        current,
        namespace,
        uid,
        short_nonce,
        &primary_actor,
        matched,
        now_iso,
        "md_sync_lifecycle_restore",
    )?;

    let mut did_deprecate = false;
    let dep_reason = matched
        .entry
        .reason
        .clone()
        .unwrap_or_else(|| "deprecated via verified _cortex/adr_lifecycle.json".to_string());
    if current.stage_status != StageStatus::Deprecated {
        let dep_ts = next_monotonic_iso(&current.valid_from, now_iso);
        let dep_mut_id = format!("HITL-LC-DEP-{short_nonce}");
        db::request_hitl_mutation_for_namespace(
            &tx,
            &dep_mut_id,
            namespace,
            uid,
            current.rev_seq,
            HitlAction::Deprecate,
            &primary_actor,
            &dep_reason,
            &dep_ts,
        )?;
        db::approve_hitl_mutation(&tx, &dep_mut_id, &dep_ts)?;
        for signer_id in &matched.verified_signers {
            let sig_ref = find_lifecycle_sig_for_signer(&matched.entry, signer_id);
            db::record_hitl_approval(
                &tx,
                &dep_mut_id,
                signer_id,
                matched.channel,
                sig_ref,
                &dep_ts,
            )?;
        }
        let _ = db::nodes::deprecate_node_in_namespace(&tx, namespace, uid, &dep_ts, &dep_reason)?;
        current = db::get_node_by_namespace_and_uid(&tx, namespace, uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        did_deprecate = true;
    }

    let mut retired_extra_ams = Vec::new();
    let mut retired_extra_conflicts = Vec::new();
    let meta_ts = if current.updated_at.as_str() >= now_iso { current.updated_at.clone() } else { now_iso.to_string() };
    if !did_deprecate {
        let retired = crate::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(&tx, namespace, uid, &meta_ts, "lifecycle_deprecated_link_cleanup")?;
        retired_extra_ams = retired.deprecated_amendments;
        retired_extra_conflicts = retired.deprecated_conflict_edges;
    }
    let mut link_res = try_link_lifecycle_superseded_by_in_tx(&tx, namespace, uid, matched.entry.superseded_by.as_deref(), &meta_ts)?;
    retired_extra_ams.extend(link_res.dep_ams);
    retired_extra_conflicts.extend(link_res.dep_conflicts);
    let meta_opt = upsert_adr_epistemic_lifecycle(&tx, namespace, uid, matched.entry.last_reviewed_at.as_deref(), matched.entry.contest_status.as_str(), matched.entry.contest_reason.as_deref(), matched.entry.revocation_kind.map(|k| k.as_str()), &meta_ts)?;
    tx.commit()?;

    let (needs_pass2, new_edge) = (link_res.needs_pass2, link_res.new_edge.take());
    if let Some(rcu_idx) = rcu {
        apply_deprecated_rcu_updates(conn, rcu_idx, &current, new_edge, retired_extra_ams, &retired_extra_conflicts, meta_opt.as_ref())?;
    }

    if did_deprecate && let Some(audit_path) = audit_ledger_path {
        let ledger = AuditLedgerStore::open(audit_path)?;
        let detail_json = serde_json::json!({
            "channel": matched.channel,
            "verified_signers": matched.verified_signers.iter().collect::<Vec<_>>(),
            "revocation_kind": matched.entry.revocation_kind.map(|k| k.as_str()),
            "superseded_by": matched.entry.superseded_by,
            "entry_revision": matched.entry.revision,
        })
        .to_string();
        ledger.append_entry(&AuditLedgerInput {
            entry_id: format!("AUD-LC-DEP-{short_nonce}"),
            actor: primary_actor,
            action: "ADR_LIFECYCLE_SYNC_DEPRECATE".to_string(),
            target_uid: Some(uid.to_string()),
            namespace: namespace.to_string(),
            detail_json,
            created_at: meta_ts.clone(),
        })?;
    }

    let deferred = if needs_pass2 {
        matched
            .entry
            .superseded_by
            .as_ref()
            .map(|sup| DeferredLifecycleSupersedes {
                namespace: namespace.to_string(),
                deprecated_uid: uid.to_string(),
                superseded_by: sup.clone(),
                now_iso: meta_ts,
            })
    } else {
        None
    };
    Ok((current, deferred))
}

/// Apply a verified lifecycle entry onto an already-synced node (either `Active` reaffirm/contest
/// OR a verified-vetoed `H8` `PROVISIONAL + DEPRECATED` node without re-promoting it).
pub(crate) fn apply_verified_lifecycle_post_sync(
    conn: &Connection,
    rcu: &RcuIndex,
    node: &NodeRecord,
    matched: &VerifiedLifecycleMatch,
    now_iso: &str,
) -> rusqlite::Result<Option<DeferredLifecycleSupersedes>> {
    let effective_kind = match matched.entry.status {
        AdrLifecycleStatus::Active => None,
        AdrLifecycleStatus::Deprecated => matched
            .entry
            .revocation_kind
            .map(|k| k.as_str())
            .or_else(|| {
                (node.epistemic_status == EpistemicStatus::Provisional)
                    .then_some("vetoed_security")
            }),
    };
    if let Some(meta) = upsert_adr_epistemic_lifecycle(
        conn,
        &node.namespace,
        &node.uid,
        matched.entry.last_reviewed_at.as_deref(),
        matched.entry.contest_status.as_str(),
        matched.entry.contest_reason.as_deref(),
        effective_kind,
        now_iso,
    )? {
        rcu.apply_epistemic_meta_mutation(&meta);
    }

    if matched.entry.status == AdrLifecycleStatus::Deprecated {
        let link_res = try_link_lifecycle_superseded_by_in_tx(
            conn,
            &node.namespace,
            &node.uid,
            matched.entry.superseded_by.as_deref(),
            now_iso,
        )?;
        if let Some(edge) = link_res.new_edge {
            rcu.apply_edge_mutation(&edge);
        }
        let _ = rcu.apply_edge_mutations(&link_res.dep_conflicts);
        for am in link_res.dep_ams {
            rcu.apply_amendment_mutation(&am);
        }
        if link_res.needs_pass2 {
            return Ok(matched
                .entry
                .superseded_by
                .as_ref()
                .map(|sup| DeferredLifecycleSupersedes {
                    namespace: node.namespace.clone(),
                    deprecated_uid: node.uid.clone(),
                    superseded_by: sup.clone(),
                    now_iso: now_iso.to_string(),
                }));
        }
    }
    Ok(None)
}

/// Pass-2 reconciliation for deferred `superseded_by` links whose replacement ADR was ingested
/// later in directory order.
pub fn reconcile_deferred_lifecycle_supersedes(
    conn: &Connection,
    rcu: Option<&RcuIndex>,
    deferred: &[DeferredLifecycleSupersedes],
) -> rusqlite::Result<()> {
    for item in deferred {
        let link_res = try_link_lifecycle_superseded_by_in_tx(
            conn,
            &item.namespace,
            &item.deprecated_uid,
            Some(&item.superseded_by),
            &item.now_iso,
        )?;
        if let Some(rcu_idx) = rcu {
            if let Some(edge) = link_res.new_edge {
                rcu_idx.apply_edge_mutation(&edge);
            }
            let _ = rcu_idx.apply_edge_mutations(&link_res.dep_conflicts);
            for am in link_res.dep_ams {
                rcu_idx.apply_amendment_mutation(&am);
            }
        }
    }
    Ok(())
}
