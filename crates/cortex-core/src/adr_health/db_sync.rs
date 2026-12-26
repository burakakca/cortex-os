//! Concurrent WAL-safe read-only `cortex.sqlite` sync-drift (`ADR_SYNC_DRIFT`) and
//! active-superseded (`ADR_ACTIVE_SUPERSEDED`) checks with fail-closed `local_only` isolation.

#![forbid(unsafe_code)]

use super::workspace_files::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthSeverity,
    CODE_ADR_ACTIVE_CONFLICT, CODE_ADR_ACTIVE_SUPERSEDED, CODE_ADR_SYNC_DRIFT, DbSyncStatus,
    ParsedLocalAdr,
};
use crate::adr_id::adr_stored_body_matches_canonical;
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::{EpistemicStatus, Reversibility, Sensitivity, StageStatus};
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

const SQL_HAS_TABLE: &str =
    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)";

const SQL_SELECT_VISIBLE_NODES: &str = "SELECT uid, title, body, reversibility, epistemic_status, stage_status, sensitivity, node_type
     FROM nodes
     WHERE namespace = ?1
       AND (?2 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))";

const SQL_SELECT_ACTIVE_SUPERSEDES_EDGES: &str = "SELECT src_uid, dst_uid
     FROM edges
     WHERE namespace = ?1
       AND relation = 'SUPERSEDES'
       AND stage_status = 'ACTIVE'";

const SQL_SELECT_ACTIVE_CONFLICTS_EDGES: &str = "SELECT src_uid, dst_uid
     FROM edges
     WHERE namespace = ?1
       AND relation = 'CONFLICTS_WITH'
       AND stage_status = 'ACTIVE'
     ORDER BY wal_seq DESC, edge_id ASC";

const SQL_SELECT_EPISTEMIC_LIFECYCLE: &str = "SELECT uid, last_reviewed_at, contest_status
     FROM adr_epistemic_meta
     WHERE namespace = ?1";

struct VisibleDbNode {
    uid: String,
    title: String,
    body: String,
    reversibility: Option<Reversibility>,
    epistemic_status: Option<EpistemicStatus>,
    stage_status: Option<StageStatus>,
    sensitivity: Option<Sensitivity>,
}

pub(crate) struct DbSyncOutcome {
    pub(crate) status: DbSyncStatus,
    pub(crate) detail: Option<String>,
    pub(crate) known_db_uids: HashSet<String>,
    pub(crate) eligible_depends_on_db_uids: HashSet<String>,
    pub(crate) eligible_decision_uid_by_upper: HashMap<String, String>,
    pub(crate) provisional_db_uids: HashSet<String>,
    pub(crate) deprecated_or_archived_uids: HashSet<String>,
    pub(crate) db_last_reviewed_by_upper: HashMap<String, String>,
    pub(crate) db_contested_uids: HashSet<String>,
    pub(crate) findings: Vec<AdrHealthFinding>,
}

impl DbSyncOutcome {
    fn empty(status: DbSyncStatus, detail: Option<String>) -> Self {
        Self {
            status,
            detail,
            known_db_uids: HashSet::new(),
            eligible_depends_on_db_uids: HashSet::new(),
            eligible_decision_uid_by_upper: HashMap::new(),
            provisional_db_uids: HashSet::new(),
            deprecated_or_archived_uids: HashSet::new(),
            db_last_reviewed_by_upper: HashMap::new(),
            db_contested_uids: HashSet::new(),
            findings: Vec::new(),
        }
    }
}

fn parse_reversibility(raw: &str) -> Option<Reversibility> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "one_way_door" => Some(Reversibility::OneWayDoor),
        "two_way_door" => Some(Reversibility::TwoWayDoor),
        _ => None,
    }
}

fn parse_epistemic(raw: &str) -> Option<EpistemicStatus> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "PROVISIONAL" => Some(EpistemicStatus::Provisional),
        "HUMAN_VERIFIED" => Some(EpistemicStatus::HumanVerified),
        "CONSTITUTIONAL" => Some(EpistemicStatus::Constitutional),
        _ => None,
    }
}

fn parse_stage(raw: &str) -> Option<StageStatus> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACTIVE" => Some(StageStatus::Active),
        "DEPRECATED" => Some(StageStatus::Deprecated),
        "ARCHIVED" => Some(StageStatus::Archived),
        _ => None,
    }
}

fn parse_sensitivity(raw: &str) -> Option<Sensitivity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "public" => Some(Sensitivity::Public),
        "shareable" => Some(Sensitivity::Shareable),
        "local_only" => Some(Sensitivity::LocalOnly),
        _ => None,
    }
}

fn has_table(conn: &Connection, table_name: &str) -> rusqlite::Result<bool> {
    conn.query_row(SQL_HAS_TABLE, params![table_name], |r| r.get::<_, i64>(0))
        .map(|v| v != 0)
}

fn collect_adr_sync_drift_findings(
    adrs: &[ParsedLocalAdr],
    strictly_local: bool,
    ledger_deprecated_uids: &HashSet<String>,
    superseded_on_disk: &HashSet<String>,
    deprecated_or_archived_uids: &HashSet<String>,
    nodes_by_upper: &HashMap<String, VisibleDbNode>,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for adr in adrs {
        if adr.has_broken_stamp
            || adr.frontmatter.epistemic_status != Some(EpistemicStatus::HumanVerified)
        {
            continue;
        }
        if !strictly_local && adr.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let upper = adr.uid.to_ascii_uppercase();
        if ledger_deprecated_uids.contains(&upper) {
            if let Some(db_node) = nodes_by_upper.get(&upper)
                && db_node.stage_status == Some(StageStatus::Active)
            {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_SYNC_DRIFT.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(adr.uid.clone()),
                    related_uid: None,
                    path: Some(adr.rel_path.clone()),
                    message: "ledger-deprecated ADR is still ACTIVE in cortex.sqlite".to_string(),
                });
            }
            continue;
        }
        if superseded_on_disk.contains(&upper) || deprecated_or_archived_uids.contains(&upper) {
            continue;
        }
        let Some(db_node) = nodes_by_upper.get(&upper) else {
            let msg = if strictly_local {
                "sealed ADR on disk is not synced in cortex.sqlite"
            } else {
                "sealed ADR is not synced (or stored with non-cloud-visible sensitivity) in cortex.sqlite"
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_SYNC_DRIFT.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: msg.to_string(),
            });
            continue;
        };
        if db_node.epistemic_status != Some(EpistemicStatus::HumanVerified) {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_SYNC_DRIFT.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: "epistemic_status in cortex.sqlite differs from sealed ADR on disk"
                    .to_string(),
            });
            continue;
        }
        let mut drifted_fields = Vec::new();
        if db_node.title != adr.title {
            drifted_fields.push("title");
        }
        if !adr_stored_body_matches_canonical(
            &db_node.body,
            &adr.parsed_body,
            &adr.path_globs,
            &adr.frontmatter.risk_tags,
        ) {
            drifted_fields.push("body");
        }
        let expected_rev = adr
            .frontmatter
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor);
        if db_node.reversibility != Some(expected_rev) {
            drifted_fields.push("reversibility");
        }
        if db_node.sensitivity != Some(adr.effective_sensitivity) {
            drifted_fields.push("sensitivity");
        }
        if !drifted_fields.is_empty() {
            findings.push(AdrHealthFinding {
                code: CODE_ADR_SYNC_DRIFT.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "sealed ADR metadata/content differs from cortex.sqlite (drifted fields: {})",
                    drifted_fields.join(", ")
                ),
            });
        }
    }
}

fn collect_active_supersedes_findings(
    conn: &Connection,
    namespace: &str,
    nodes_by_upper: &HashMap<String, VisibleDbNode>,
    emitted_superseded_pairs: &mut HashSet<(String, String)>,
    findings: &mut Vec<AdrHealthFinding>,
) -> Option<String> {
    match has_table(conn, "edges") {
        Ok(false) => None,
        Err(e) => Some(format!("edges table check failed: {e}")),
        Ok(true) => {
            let mut stmt = match conn.prepare(SQL_SELECT_ACTIVE_SUPERSEDES_EDGES) {
                Ok(s) => s,
                Err(e) => return Some(format!("edges prepare failed: {e}")),
            };
            let rows = match stmt.query_map(params![namespace], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                Ok(iter) => iter,
                Err(e) => return Some(format!("edges query failed: {e}")),
            };
            let mut note = None;
            for row_res in rows {
                let Ok((src_uid, dst_uid)) = row_res else {
                    note = Some("edges scan encountered unreadable row".to_string());
                    continue;
                };
                let src_up = src_uid.trim().to_ascii_uppercase();
                let dst_up = dst_uid.trim().to_ascii_uppercase();
                if src_up == dst_up {
                    continue;
                }
                let (Some(src_node), Some(dst_node)) =
                    (nodes_by_upper.get(&src_up), nodes_by_upper.get(&dst_up))
                else {
                    continue;
                };
                if dst_node.stage_status == Some(StageStatus::Active)
                    && emitted_superseded_pairs.insert((src_up, dst_up))
                {
                    findings.push(AdrHealthFinding {
                        code: CODE_ADR_ACTIVE_SUPERSEDED.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(dst_node.uid.clone()),
                        related_uid: Some(src_node.uid.clone()),
                        path: None,
                        message: format!(
                            "node `{}` is still ACTIVE in cortex.sqlite despite ACTIVE SUPERSEDES edge from `{}`",
                            dst_node.uid, src_node.uid
                        ),
                    });
                }
            }
            note
        }
    }
}

struct LoadedVisibleDbNodes {
    nodes_by_upper: HashMap<String, VisibleDbNode>,
    known_db_uids: HashSet<String>,
    eligible_depends_on_db_uids: HashSet<String>,
    eligible_decision_uid_by_upper: HashMap<String, String>,
    provisional_db_uids: HashSet<String>,
    deprecated_or_archived_uids: HashSet<String>,
}

fn load_visible_db_nodes(
    conn: &Connection,
    namespace: &str,
    egress: &str,
) -> Result<LoadedVisibleDbNodes, String> {
    let mut nodes_by_upper: HashMap<String, VisibleDbNode> = HashMap::new();
    let mut known_db_uids = HashSet::new();
    let mut eligible_depends_on_db_uids = HashSet::new();
    let mut eligible_decision_uid_by_upper = HashMap::new();
    let mut provisional_db_uids = HashSet::new();
    let mut deprecated_or_archived_uids = HashSet::new();

    let mut stmt = conn
        .prepare(SQL_SELECT_VISIBLE_NODES)
        .map_err(|e| format!("SQLite nodes query prepare failed: {e}"))?;
    let rows = stmt
        .query_map(params![namespace, egress], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })
        .map_err(|e| format!("SQLite nodes query failed: {e}"))?;
    for row_res in rows {
        let Ok((uid, title, body, rev, epi, stage, sens, node_type)) = row_res else {
            continue;
        };
        let upper = uid.trim().to_ascii_uppercase();
        let parsed_stage = parse_stage(&stage);
        let parsed_epi = parse_epistemic(&epi);
        if matches!(
            parsed_stage,
            Some(StageStatus::Deprecated | StageStatus::Archived)
        ) {
            deprecated_or_archived_uids.insert(upper.clone());
        }
        let nt_upper = node_type.trim().to_ascii_uppercase();
        if parsed_stage == Some(StageStatus::Active)
            && matches!(
                parsed_epi,
                Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
            )
            && matches!(nt_upper.as_str(), "DECISION" | "AXIOM")
        {
            eligible_depends_on_db_uids.insert(upper.clone());
            if nt_upper == "DECISION" {
                eligible_decision_uid_by_upper.insert(upper.clone(), uid.clone());
            }
        } else if parsed_stage == Some(StageStatus::Active)
            && parsed_epi == Some(EpistemicStatus::Provisional)
            && nt_upper == "DECISION"
        {
            provisional_db_uids.insert(upper.clone());
        }
        known_db_uids.insert(upper.clone());
        nodes_by_upper.insert(
            upper,
            VisibleDbNode {
                uid,
                title,
                body,
                reversibility: parse_reversibility(&rev),
                epistemic_status: parsed_epi,
                stage_status: parsed_stage,
                sensitivity: parse_sensitivity(&sens),
            },
        );
    }
    Ok(LoadedVisibleDbNodes {
        nodes_by_upper,
        known_db_uids,
        eligible_depends_on_db_uids,
        eligible_decision_uid_by_upper,
        provisional_db_uids,
        deprecated_or_archived_uids,
    })
}

pub(crate) fn inspect_db_sync_and_superseded(
    adrs: &[ParsedLocalAdr],
    superseded_on_disk: &HashSet<String>,
    ledger_deprecated_uids: &HashSet<String>,
    config: &AdrHealthConfig,
) -> Result<DbSyncOutcome, AdrHealthError> {
    let empty_outcome = DbSyncOutcome::empty;
    let Some(db_path) = config.db_path.as_deref() else {
        return Ok(empty_outcome(DbSyncStatus::Absent, None));
    };

    let conn = match open_sqlite_readonly_wal_safe(
        db_path,
        config.expected_euid,
        config.allow_shm_create,
    ) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => return Ok(empty_outcome(DbSyncStatus::Absent, None)),
        OpenRoOutcome::SandboxRestricted(msg) => {
            return Ok(empty_outcome(DbSyncStatus::SandboxRestricted, Some(msg)));
        }
        OpenRoOutcome::Unreadable(msg) => {
            return Ok(empty_outcome(DbSyncStatus::Unreadable, Some(msg)));
        }
        OpenRoOutcome::Tamper(msg) => return Err(AdrHealthError::Tamper(msg)),
    };

    let nodes_exists = match has_table(&conn, "nodes") {
        Ok(v) => v,
        Err(e) => {
            return Ok(empty_outcome(
                DbSyncStatus::Unreadable,
                Some(format!("SQLite schema probe failed: {e}")),
            ));
        }
    };
    if !nodes_exists {
        return Ok(empty_outcome(
            DbSyncStatus::Absent,
            Some("nodes table absent in cortex.sqlite".to_string()),
        ));
    }

    let egress = normalize_retrieval_egress(&config.effective_egress);
    let strictly_local = egress == "strictly_local";

    let LoadedVisibleDbNodes {
        nodes_by_upper,
        known_db_uids,
        eligible_depends_on_db_uids,
        eligible_decision_uid_by_upper,
        provisional_db_uids,
        deprecated_or_archived_uids,
    } = match load_visible_db_nodes(&conn, &config.namespace, egress) {
        Ok(loaded) => loaded,
        Err(msg) => return Ok(empty_outcome(DbSyncStatus::Unreadable, Some(msg))),
    };
    let mut db_last_reviewed_by_upper: HashMap<String, String> = HashMap::new();
    let mut db_contested_uids: HashSet<String> = HashSet::new();

    // Read-only `adr_epistemic_meta` lifecycle fields (`H12`-filtered via `nodes_by_upper`, v5-safe).
    if matches!(has_table(&conn, "adr_epistemic_meta"), Ok(true))
        && let Ok(mut stmt) = conn.prepare(SQL_SELECT_EPISTEMIC_LIFECYCLE)
        && let Ok(rows) = stmt.query_map(params![&config.namespace], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
    {
        for row_res in rows {
            let Ok((uid, last_reviewed, contest_status)) = row_res else {
                continue;
            };
            let up = uid.trim().to_ascii_uppercase();
            if !nodes_by_upper.contains_key(&up) {
                continue;
            }
            if let Some(lr) = last_reviewed.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
            {
                db_last_reviewed_by_upper.insert(up.clone(), lr);
            }
            if contest_status.trim() == "contested" {
                db_contested_uids.insert(up);
            }
        }
    }

    let mut findings = Vec::new();
    let mut emitted_superseded_pairs: HashSet<(String, String)> = HashSet::new();

    // 1. `ADR_SYNC_DRIFT` across egress-eligible active sealed on-disk ADRs (plus ledger-deprecated
    //    ADRs that are still `ACTIVE` in SQLite).
    collect_adr_sync_drift_findings(
        adrs,
        strictly_local,
        ledger_deprecated_uids,
        superseded_on_disk,
        &deprecated_or_archived_uids,
        &nodes_by_upper,
        &mut findings,
    );

    // 2. `ADR_ACTIVE_SUPERSEDED` from SQLite `edges` (both src and dst MUST be visibility-filtered!).
    let edges_note = collect_active_supersedes_findings(
        &conn,
        &config.namespace,
        &nodes_by_upper,
        &mut emitted_superseded_pairs,
        &mut findings,
    );

    // 2b. `ADR_ACTIVE_CONFLICT` from SQLite `edges` (strictly `H12` visible, live recallable,
    //     and neither ledger-deprecated nor superseded on disk on BOTH endpoints!).
    if matches!(has_table(&conn, "edges"), Ok(true))
        && let Ok(mut stmt) = conn.prepare(SQL_SELECT_ACTIVE_CONFLICTS_EDGES)
        && let Ok(rows) = stmt.query_map(params![&config.namespace], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
    {
        let mut emitted_conflict_pairs: HashSet<(String, String)> = HashSet::new();
        for (src_uid, dst_uid) in rows.flatten() {
            let src_up = src_uid.trim().to_ascii_uppercase();
            let dst_up = dst_uid.trim().to_ascii_uppercase();
            if src_up.is_empty() || dst_up.is_empty() || src_up == dst_up {
                continue;
            }
            if ledger_deprecated_uids.contains(&src_up)
                || ledger_deprecated_uids.contains(&dst_up)
                || superseded_on_disk.contains(&src_up)
                || superseded_on_disk.contains(&dst_up)
            {
                continue;
            }
            let (Some(src_node), Some(dst_node)) =
                (nodes_by_upper.get(&src_up), nodes_by_upper.get(&dst_up))
            else {
                continue;
            };
            let is_live = |n: &VisibleDbNode| {
                n.stage_status == Some(StageStatus::Active)
                    && matches!(
                        n.epistemic_status,
                        Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
                    )
            };
            if !is_live(src_node) || !is_live(dst_node) {
                continue;
            }
            let pair_key = if src_up <= dst_up {
                (src_up, dst_up)
            } else {
                (dst_up, src_up)
            };
            if emitted_conflict_pairs.insert(pair_key) {
                let (a, b) =
                    crate::db::conflicts_ops::canonical_conflict_pair(&src_node.uid, &dst_node.uid);
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_ACTIVE_CONFLICT.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(a.to_string()),
                    related_uid: Some(b.to_string()),
                    path: None,
                    message: format!(
                        "active CONFLICTS_WITH edge links `{a}` and `{b}`; adjudicate via `cortex adr conflict {a} {b} --resolve --reason '<REASON>'` or `cortex adr supersede`"
                    ),
                });
            }
        }
    }

    // 3. `ADR_ACTIVE_SUPERSEDED` from sealed on-disk `supersedes:` targeting a still-ACTIVE DB node.
    for adr in adrs {
        if adr.has_broken_stamp
            || adr.frontmatter.epistemic_status != Some(EpistemicStatus::HumanVerified)
        {
            continue;
        }
        if !strictly_local && adr.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let src_up = adr.uid.to_ascii_uppercase();
        for dst_raw in &adr.frontmatter.supersedes {
            let dst_up = dst_raw.trim().to_ascii_uppercase();
            if dst_up.is_empty() || dst_up == src_up {
                continue;
            }
            if let Some(dst_node) = nodes_by_upper.get(&dst_up)
                && dst_node.stage_status == Some(StageStatus::Active)
                && emitted_superseded_pairs.insert((src_up.clone(), dst_up))
            {
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_ACTIVE_SUPERSEDED.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(dst_node.uid.clone()),
                    related_uid: Some(adr.uid.clone()),
                    path: Some(adr.rel_path.clone()),
                    message: format!(
                        "node `{}` is still ACTIVE in cortex.sqlite despite sealed ADR `{}` declaring supersedes",
                        dst_node.uid, adr.uid
                    ),
                });
            }
        }
    }

    Ok(DbSyncOutcome {
        status: DbSyncStatus::Checked,
        detail: edges_note,
        known_db_uids,
        eligible_depends_on_db_uids,
        eligible_decision_uid_by_upper,
        provisional_db_uids,
        deprecated_or_archived_uids,
        db_last_reviewed_by_upper,
        db_contested_uids,
        findings,
    })
}
