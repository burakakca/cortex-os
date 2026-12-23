//! Dangling link validation (`ADR_DANGLING_LINK`) across `supersedes:`, `amends:`,
//! and `verified_by:` rule IDs (`ADR-20261222-2B1AED`, `ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use super::db_sync::DbSyncOutcome;
use super::workspace_files::WorkspaceContext;
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_ADR_DANGLING_LINK, DbSyncStatus, ParsedLocalAdr,
};
use crate::schema::Sensitivity;
use std::collections::HashSet;

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_dangling_links(
    parsed_adrs: &[ParsedLocalAdr],
    visible_docs_adr_uids: &HashSet<String>,
    ledger_deprecated_uids: &HashSet<String>,
    ledger_superseded_by: &[(String, String, String)],
    ws_ctx: &WorkspaceContext,
    db_outcome: &DbSyncOutcome,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let db_checked = db_outcome.status == DbSyncStatus::Checked;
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
        //    axioms, and unresolved UIDs).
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
            if adr.is_active_sealed && ledger_deprecated_uids.contains(&target_up) {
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

    // 4. Ledger `superseded_by` targets in `_cortex/adr_lifecycle.json`.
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
