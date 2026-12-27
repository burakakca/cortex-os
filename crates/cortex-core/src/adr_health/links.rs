//! Dangling link validation (`ADR_DANGLING_LINK`) across `supersedes:`, `amends:`,
//! and `verified_by:` rule IDs (`ADR-20261222-2B1AED`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use super::db_sync::DbSyncOutcome;
use super::lifecycle::LedgerDeprecatedMeta;
use super::workspace_files::WorkspaceContext;
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_ADR_DANGLING_LINK, DbSyncStatus, ParsedLocalAdr,
};
use crate::adr_lifecycle::AdrRevocationKind;
use crate::schema::Sensitivity;
use crate::util::{parse_canonical_utc_sort_key, parse_iso_epoch_days};
use std::collections::{HashMap, HashSet};

fn has_explicit_utc_tz(ts: &str) -> bool {
    ts.ends_with(['Z', 'z']) || ts.ends_with("+00:00") || ts.ends_with("-00:00")
}

/// Compare an ADR timestamp (`stamped_at` or `valid_from`) against a ledger entry's `updated_at`
/// fail-closed: full UTC timestamps require an explicit UTC timezone suffix and strictly predate
/// deprecation (`adr_key < dep_key`), while date-only `YYYY-MM-DD` values require a strictly
/// earlier UTC calendar day so same-day or naive-local timestamps cannot slip past the guard.
fn timestamp_predates_deprecation(raw_adr_ts: &str, dep_updated_at: &str) -> bool {
    let dep_ts = dep_updated_at.trim();
    let adr_ts = raw_adr_ts.trim();
    if dep_ts.len() == 10 || !has_explicit_utc_tz(dep_ts) {
        return false;
    }
    let Some(dep_key) = parse_canonical_utc_sort_key(dep_ts) else {
        return false;
    };
    let Some(adr_key) = parse_canonical_utc_sort_key(adr_ts) else {
        return false;
    };
    if adr_ts.len() == 10 {
        let Some(adr_days) = parse_iso_epoch_days(adr_ts) else {
            return false;
        };
        let Some(dep_days) = parse_iso_epoch_days(dep_ts) else {
            return false;
        };
        return adr_days < dep_days;
    }
    if !has_explicit_utc_tz(adr_ts) {
        return false;
    }
    adr_key < dep_key
}

struct EvolutionLinkContext<'a> {
    sealed_visible_docs_uids: &'a HashSet<String>,
    unsealed_or_broken_docs_uids: &'a HashSet<String>,
    ledger_deprecated_visible_meta: &'a HashMap<String, LedgerDeprecatedMeta>,
    ws_ctx: &'a WorkspaceContext,
    db_outcome: &'a DbSyncOutcome,
}

/// Walk `superseded_by` hops through visible `superseded_by_evolution` ledger entries, rejecting
/// missing successors, cycles, self/amender loops, non-evolution hops, and unsealed/broken targets.
fn evolved_successor_resolves_acyclic(
    own_up: &str,
    target_up: &str,
    ctx: &EvolutionLinkContext<'_>,
) -> bool {
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(target_up.to_string());
    let mut cur = target_up;

    loop {
        let Some(meta) = ctx.ledger_deprecated_visible_meta.get(cur) else {
            return !ctx.unsealed_or_broken_docs_uids.contains(cur)
                && (ctx.sealed_visible_docs_uids.contains(cur)
                    || ctx.ws_ctx.external_decision_uids.contains(cur)
                    || ctx.ws_ctx.constitution_axiom_ids.contains(cur)
                    || ctx.db_outcome.known_db_uids.contains(cur));
        };
        if meta.revocation_kind != Some(AdrRevocationKind::SupersededByEvolution) {
            return false;
        }
        let Some(next_raw) = meta
            .superseded_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let next_up = next_raw.to_ascii_uppercase();
        if next_up == own_up || !visited.insert(next_up.clone()) {
            return false;
        }
        // Look up next hop by reference to the map key when continuing, or verify terminal UID.
        if let Some((key, _)) = ctx.ledger_deprecated_visible_meta.get_key_value(&next_up) {
            cur = key.as_str();
        } else {
            return !ctx.unsealed_or_broken_docs_uids.contains(&next_up)
                && (ctx.sealed_visible_docs_uids.contains(&next_up)
                    || ctx.ws_ctx.external_decision_uids.contains(&next_up)
                    || ctx.ws_ctx.constitution_axiom_ids.contains(&next_up)
                    || ctx.db_outcome.known_db_uids.contains(&next_up));
        }
    }
}

/// Return `true` only when an active sealed ADR historically amended a target that was later
/// deprecated via `superseded_by_evolution` with an acyclic, sealed, resolvable successor.
/// `PROVISIONAL` drafts, non-evolution revocations, missing/unparseable/naive timestamps, and
/// post-deprecation amendments fail closed (`false`).
fn is_historical_amendment_to_evolved_target(
    adr: &ParsedLocalAdr,
    own_up: &str,
    target_up: &str,
    dep_meta: &LedgerDeprecatedMeta,
    ctx: &EvolutionLinkContext<'_>,
) -> bool {
    if !adr.is_active_sealed {
        return false;
    }
    if dep_meta.revocation_kind != Some(AdrRevocationKind::SupersededByEvolution) {
        return false;
    }
    if !evolved_successor_resolves_acyclic(own_up, target_up, ctx) {
        return false;
    }
    if let Some(raw_stamped) = adr
        .frontmatter
        .stamped_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return timestamp_predates_deprecation(raw_stamped, &dep_meta.updated_at);
    }
    if let Some(raw_valid_from) = adr
        .frontmatter
        .valid_from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return timestamp_predates_deprecation(raw_valid_from, &dep_meta.updated_at);
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_dangling_links(
    parsed_adrs: &[ParsedLocalAdr],
    visible_docs_adr_uids: &HashSet<String>,
    superseded_on_disk: &HashSet<String>,
    ledger_deprecated_visible_meta: &HashMap<String, LedgerDeprecatedMeta>,
    ledger_superseded_by: &[(String, String, String)],
    ws_ctx: &WorkspaceContext,
    db_outcome: &DbSyncOutcome,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let db_checked = db_outcome.status == DbSyncStatus::Checked;
    let mut sealed_visible_docs_uids: HashSet<String> = HashSet::new();
    let mut unsealed_or_broken_docs_uids: HashSet<String> = HashSet::new();
    for item in parsed_adrs {
        if !strictly_local && item.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let up = item.uid.to_ascii_uppercase();
        if !item.has_broken_stamp
            && item.frontmatter.epistemic_status == Some(crate::schema::EpistemicStatus::HumanVerified)
        {
            sealed_visible_docs_uids.insert(up);
        } else {
            unsealed_or_broken_docs_uids.insert(up);
        }
    }
    let evolution_ctx = EvolutionLinkContext {
        sealed_visible_docs_uids: &sealed_visible_docs_uids,
        unsealed_or_broken_docs_uids: &unsealed_or_broken_docs_uids,
        ledger_deprecated_visible_meta,
        ws_ctx,
        db_outcome,
    };
    for adr in parsed_adrs {
        if !strictly_local && adr.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let own_up = adr.uid.to_ascii_uppercase();
        let sup_upper: HashSet<String> = adr
            .frontmatter
            .supersedes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase())
            .collect();

        // 1. `supersedes:` targets
        for raw_target in &adr.frontmatter.supersedes {
            let target = raw_target.trim();
            if target.is_empty() {
                continue;
            }
            let target_up = target.to_ascii_uppercase();
            if target_up == own_up {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!("ADR `{}` cannot supersede itself", adr.uid),
                });
                continue;
            }
            let exists = visible_docs_adr_uids.contains(&target_up)
                || ws_ctx.external_decision_uids.contains(&target_up)
                || ws_ctx.constitution_axiom_ids.contains(&target_up)
                || db_outcome.known_db_uids.contains(&target_up);
            if !exists && (db_checked || target_up.starts_with("ADR-")) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "supersedes target `{target}` does not resolve to any known ADR, rule, or axiom"
                    ),
                });
            }
        }

        // 2. `amends:` targets (rejects self-amend, `amends ∩ supersedes`, `CONSTITUTIONAL`
        //    axioms, ledger-deprecated targets except historical sealed evolution chains, and
        //    unresolved UIDs).
        for raw_target in &adr.frontmatter.amends {
            let target = raw_target.trim();
            if target.is_empty() {
                continue;
            }
            let target_up = target.to_ascii_uppercase();
            if target_up == own_up {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!("ADR `{}` cannot amend itself", adr.uid),
                });
                continue;
            }
            if sup_upper.contains(&target_up) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "amends target `{target}` also appears in `supersedes` (`amends` and `supersedes` must be disjoint)"
                    ),
                });
                continue;
            }
            if ws_ctx.constitution_axiom_ids.contains(&target_up) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "amends target `{target}` is a CONSTITUTIONAL axiom and cannot be amended via `amends:`"
                    ),
                });
                continue;
            }
            if !adr.is_retired
                && let Some(dep_meta) = ledger_deprecated_visible_meta.get(&target_up)
                && !is_historical_amendment_to_evolved_target(
                    adr,
                    &own_up,
                    &target_up,
                    dep_meta,
                    &evolution_ctx,
                )
            {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "amends target `{target}` is deprecated in `_cortex/adr_lifecycle.json`"
                    ),
                });
                continue;
            }
            let exists = visible_docs_adr_uids.contains(&target_up)
                || ws_ctx.external_decision_uids.contains(&target_up)
                || db_outcome.known_db_uids.contains(&target_up);
            if !exists && (db_checked || target_up.starts_with("ADR-")) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "amends target `{target}` does not resolve to any known ADR or rule"
                    ),
                });
            }
        }

        // 3. `verified_by:` rule IDs against `H12`-filtered `.cortex/rules/**` inventory.
        for raw_rule_id in &adr.frontmatter.verified_by {
            let rule_id = raw_rule_id.trim();
            if rule_id.is_empty() {
                continue;
            }
            if !ws_ctx.rule_ids.contains(rule_id) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(rule_id.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "verified_by rule `{rule_id}` does not resolve to any visible rule in `.cortex/rules/`"
                    ),
                });
            }
        }
    }

    check_depends_on_links_and_cycles(
        parsed_adrs,
        visible_docs_adr_uids,
        &sealed_visible_docs_uids,
        &unsealed_or_broken_docs_uids,
        superseded_on_disk,
        ledger_deprecated_visible_meta,
        ws_ctx,
        db_outcome,
        strictly_local,
        findings,
    );
    check_ledger_superseded_by_links(
        ledger_superseded_by,
        visible_docs_adr_uids,
        ws_ctx,
        db_outcome,
        findings,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_depends_on_links_and_cycles(
    parsed_adrs: &[ParsedLocalAdr],
    visible_docs_adr_uids: &HashSet<String>,
    sealed_visible_docs_uids: &HashSet<String>,
    unsealed_or_broken_docs_uids: &HashSet<String>,
    superseded_on_disk: &HashSet<String>,
    ledger_deprecated_visible_meta: &HashMap<String, LedgerDeprecatedMeta>,
    ws_ctx: &WorkspaceContext,
    db_outcome: &DbSyncOutcome,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let db_checked = db_outcome.status == DbSyncStatus::Checked;
    let mut cycle_entries: Vec<(String, String, Vec<String>)> = Vec::new();
    for adr in parsed_adrs {
        if !strictly_local && adr.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let own_up = adr.uid.to_ascii_uppercase();
        if !adr.is_retired && !adr.frontmatter.depends_on.is_empty() {
            cycle_entries.push((
                adr.uid.clone(),
                adr.rel_path.clone(),
                adr.frontmatter.depends_on.clone(),
            ));
        }
        let sup_upper: HashSet<String> = adr
            .frontmatter
            .supersedes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_uppercase())
            .collect();
        for raw_target in &adr.frontmatter.depends_on {
            let target = raw_target.trim();
            if target.is_empty() {
                continue;
            }
            let target_up = target.to_ascii_uppercase();
            if target_up == own_up {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!("ADR `{}` cannot depend on itself", adr.uid),
                });
                continue;
            }
            if sup_upper.contains(&target_up) {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "depends_on target `{target}` also appears in `supersedes` (`depends_on` and `supersedes` must be disjoint)"
                    ),
                });
                continue;
            }
            let is_visible_retired = ledger_deprecated_visible_meta.contains_key(&target_up)
                || db_outcome.deprecated_or_archived_uids.contains(&target_up)
                || (superseded_on_disk.contains(&target_up)
                    && (visible_docs_adr_uids.contains(&target_up)
                        || db_outcome.known_db_uids.contains(&target_up)));
            if !adr.is_retired && is_visible_retired {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!("depends_on target `{target}` is deprecated or archived"),
                });
                continue;
            }
            let is_unadopted_pack = ws_ctx.external_decision_uids.contains(&target_up)
                && !sealed_visible_docs_uids.contains(&target_up)
                && !db_outcome.eligible_depends_on_db_uids.contains(&target_up);
            if !adr.is_retired
                && (unsealed_or_broken_docs_uids.contains(&target_up) || is_unadopted_pack)
            {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_DANGLING_LINK.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: Some(target.to_string()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "depends_on target `{target}` is unsealed PROVISIONAL or has a broken stamp"
                    ),
                });
                continue;
            }
            let exists = visible_docs_adr_uids.contains(&target_up)
                || ws_ctx.constitution_axiom_ids.contains(&target_up)
                || db_outcome.eligible_depends_on_db_uids.contains(&target_up)
                || (adr.is_retired
                    && (ws_ctx.external_decision_uids.contains(&target_up)
                        || db_outcome.known_db_uids.contains(&target_up)));
            if !exists {
                if db_outcome.known_db_uids.contains(&target_up) {
                    findings.push(AdrHealthFinding {
                        code: CODE_ADR_DANGLING_LINK.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(adr.uid.clone()),
                        related_uid: Some(target.to_string()),
                        path: Some(adr.rel_path.clone()),
                        message: format!(
                            "depends_on target `{target}` is not an active sealed Decision or Axiom in cortex.sqlite"
                        ),
                    });
                } else if db_checked || target_up.starts_with("ADR-") || target_up.starts_with("AX-") {
                    findings.push(AdrHealthFinding {
                        code: CODE_ADR_DANGLING_LINK.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(adr.uid.clone()),
                        related_uid: Some(target.to_string()),
                        path: Some(adr.rel_path.clone()),
                        message: format!(
                            "depends_on target `{target}` does not resolve to any visible ADR or axiom"
                        ),
                    });
                }
            }
        }
    }

    for (uid, rel_path, chain) in crate::adr_frontmatter_lint::detect_depends_on_cycles(&cycle_entries)
    {
        findings.push(AdrHealthFinding {
            code: super::CODE_ADR_DEPENDS_ON_CYCLE.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: Some(uid),
            related_uid: chain.get(1).cloned(),
            path: Some(rel_path),
            message: format!("cyclic `depends_on:` chain detected: {}", chain.join(" -> ")),
        });
    }
}

fn check_ledger_superseded_by_links(
    ledger_superseded_by: &[(String, String, String)],
    visible_docs_adr_uids: &HashSet<String>,
    ws_ctx: &WorkspaceContext,
    db_outcome: &DbSyncOutcome,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let db_checked = db_outcome.status == DbSyncStatus::Checked;
    for (uid, rel_path, sup_target) in ledger_superseded_by {
        let target_up = sup_target.trim().to_ascii_uppercase();
        if target_up.is_empty() {
            continue;
        }
        let exists = visible_docs_adr_uids.contains(&target_up)
            || ws_ctx.external_decision_uids.contains(&target_up)
            || ws_ctx.constitution_axiom_ids.contains(&target_up)
            || db_outcome.known_db_uids.contains(&target_up);
        if !exists && (db_checked || target_up.starts_with("ADR-")) {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DANGLING_LINK.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(uid.clone()),
                related_uid: Some(sup_target.clone()),
                path: Some(rel_path.clone()),
                message: format!(
                    "lifecycle ledger superseded_by target `{sup_target}` does not resolve to any known ADR, rule, or axiom"
                ),
            });
        }
    }
}

/// Collect active SQLite `adr_amendments` peer UIDs (uppercase) linked to `candidate_uid`
/// in either direction (`src` or `dst`), safe on v5 DBs lacking `adr_amendments`.
pub(crate) fn load_db_amendment_peers_upper(
    conn_opt: Option<&rusqlite::Connection>,
    namespace: &str,
    candidate_uid: &str,
) -> HashSet<String> {
    let mut peers = HashSet::new();
    if let Some(conn) = conn_opt
        && let Ok(rows) =
            crate::db::adr_epistemic_ops::list_active_adr_amendments_for_namespace(conn, namespace)
    {
        for am in rows {
            if am.src_uid.eq_ignore_ascii_case(candidate_uid) {
                peers.insert(am.dst_uid.trim().to_ascii_uppercase());
            } else if am.dst_uid.eq_ignore_ascii_case(candidate_uid) {
                peers.insert(am.src_uid.trim().to_ascii_uppercase());
            }
        }
    }
    peers
}

/// Read `exclude_path_globs` for a SQLite peer UID (safe on v5 DBs lacking `adr_epistemic_meta`).
pub(crate) fn load_sqlite_peer_exclude_globs(
    conn: &rusqlite::Connection,
    namespace: &str,
    uid: &str,
) -> Vec<String> {
    crate::db::adr_epistemic_ops::get_adr_epistemic_meta(conn, namespace, uid)
        .ok()
        .flatten()
        .map(|m| m.exclude_path_globs)
        .unwrap_or_default()
}

/// Active SQLite `CONFLICTS_WITH` edge preview item touching a candidate or overlapping/amended ADR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveConflictPreviewItem {
    pub src_uid: String,
    pub dst_uid: String,
}

const SQL_ACTIVE_CONFLICTS_FOR_PREVIEW: &str = "SELECT e.src_uid, e.dst_uid
     FROM edges e
     INNER JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid
     INNER JOIN nodes d ON d.namespace = e.namespace AND d.uid = e.dst_uid
     WHERE e.namespace = ?1
       AND e.relation = 'CONFLICTS_WITH'
       AND e.stage_status = 'ACTIVE'
       AND s.stage_status = 'ACTIVE' AND s.epistemic_status = 'HUMAN_VERIFIED'
       AND d.stage_status = 'ACTIVE' AND d.epistemic_status = 'HUMAN_VERIFIED'
       AND (?2 = 'strictly_local'
            OR (s.sensitivity IN ('public', 'shareable')
                AND d.sensitivity IN ('public', 'shareable')))
     ORDER BY e.wal_seq DESC, e.edge_id ASC";

/// Load up to `8` deduplicated, `H12`-filtered active `CONFLICTS_WITH` edges touching any UID
/// in `touch_uids_upper` from a read-only SQLite connection (`ADR-20261223-63CB25`).
pub(crate) fn load_active_conflicts_for_preview(
    conn_opt: Option<&rusqlite::Connection>,
    namespace: &str,
    effective_egress: &str,
    touch_uids_upper: &HashSet<String>,
) -> Vec<ActiveConflictPreviewItem> {
    if touch_uids_upper.is_empty() {
        return Vec::new();
    }
    let Some(conn) = conn_opt else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(SQL_ACTIVE_CONFLICTS_FOR_PREVIEW) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![namespace, effective_egress], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) else {
        return Vec::new();
    };
    let mut seen: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (src_uid, dst_uid) in rows.flatten() {
        let su = src_uid.trim().to_ascii_uppercase();
        let du = dst_uid.trim().to_ascii_uppercase();
        if su == du || (!touch_uids_upper.contains(&su) && !touch_uids_upper.contains(&du)) {
            continue;
        }
        let key = if su <= du { (su, du) } else { (du, su) };
        if seen.insert(key) {
            let (a, b) = crate::db::conflicts_ops::canonical_conflict_pair(&src_uid, &dst_uid);
            out.push(ActiveConflictPreviewItem {
                src_uid: a.to_string(),
                dst_uid: b.to_string(),
            });
            if out.len() >= 8 {
                break;
            }
        }
    }
    out.sort_by(|x, y| x.src_uid.cmp(&y.src_uid).then_with(|| x.dst_uid.cmp(&y.dst_uid)));
    out
}
