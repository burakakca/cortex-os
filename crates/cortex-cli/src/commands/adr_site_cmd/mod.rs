//! `cortex adr site` (`F8`): Zero-CDN Static ADR & Constitution Portal with strict workspace
//! namespace scoping (`#38`), `HUMAN_VERIFIED`/`CONSTITUTIONAL` + `public`/`shareable` walls,
//! XSS escaping, and SSOT `governance_paths` + `O_NOFOLLOW` output protection (`#72`).

#![forbid(unsafe_code)]

mod enforcement;
mod lifecycle;
mod render;
mod rules_io;
mod vanilla;

pub use rules_io::escape_html;

use super::common::{
    compute_workspace_namespace_readonly, resolve_cortex_home_dir, resolve_workspace_or_cwd,
    validate_safe_cli_output_path,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::AdminRuleItem;
use cortex_core::adr_dir_scan::is_cortex_initialized_workspace;
use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use cortex_core::Constitution;
use render::{CollectSiteAdrsOptions, collect_markdown_adrs_nofollow_with_options, render_portal_html};
use rules_io::{
    collect_portal_rules_nofollow, escape_json_html_breakers, is_portal_visible_epistemic,
    is_portal_visible_sensitivity, load_constitution_nofollow, tamper_err, usage_err,
    write_portal_file_nofollow,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalAxiomItem {
    pub id: String,
    pub statement: String,
    pub reversibility: String,
    pub weight: f64,
    pub review_horizon_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalConstitution {
    pub version: String,
    pub project_id: Option<String>,
    pub identity_profile: String,
    pub axioms: Vec<PortalAxiomItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalAdrItem {
    pub uid: String,
    pub title: String,
    pub body: String,
    pub epistemic_status: String,
    pub stage_status: String,
    pub reversibility: String,
    pub sensitivity: String,
    pub valid_from: String,
    pub review_horizon_days: i64,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforcing_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalEdgeItem {
    pub edge_id: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub relation: String,
    pub stage_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalData {
    pub generated_at: String,
    pub project_id: Option<String>,
    pub constitution: PortalConstitution,
    pub adrs: Vec<PortalAdrItem>,
    pub rules: Vec<AdminRuleItem>,
    pub edges: Vec<PortalEdgeItem>,
}

fn validate_out_dir_readonly(
    ws: &Path,
    out_dir: &Path,
) -> Result<Vec<PathBuf>, (ExitCode, String)> {
    let _canon = validate_safe_cli_output_path(out_dir, Some(ws))?;
    let mut ancestors = Vec::new();
    let mut cur = Some(out_dir);
    while let Some(p) = cur {
        if matches!(p.to_str(), Some("/" | "/tmp" | "/var" | "/private" | "")) {
            break;
        }
        ancestors.push(p.to_path_buf());
        cur = p.parent();
    }
    ancestors.reverse();
    for anc in &ancestors {
        match fs::symlink_metadata(anc) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: lstat `{}`: {e}",
                    anc.display()
                )));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink/non-dir `{}`",
                    anc.display()
                )));
            }
            Ok(_) => {}
        }
    }
    Ok(ancestors)
}

fn create_out_dir_nofollow(ancestors: &[PathBuf]) -> Result<(), (ExitCode, String)> {
    for anc in ancestors {
        match fs::symlink_metadata(anc) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(anc)
                    .map_err(|ce| usage_err(format!("failed creating `{}`: {ce}", anc.display())))?;
            }
            Err(e) => {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: lstat `{}`: {e}",
                    anc.display()
                )));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink/non-dir `{}`",
                    anc.display()
                )));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

pub(super) struct SqlitePortalRow {
    uid: String,
    title: String,
    body: String,
    epistemic_status: String,
    stage_status: String,
    reversibility: String,
    sensitivity: String,
    valid_from: String,
    review_horizon_days: i64,
    last_reviewed_at: Option<String>,
    contest_status: Option<String>,
}

fn load_sqlite_portal_rows(
    conn: &rusqlite::Connection,
    ns: &str,
) -> rusqlite::Result<Vec<SqlitePortalRow>> {
    let has_nodes: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
        [],
        |r| r.get(0),
    )?;
    if !has_nodes {
        return Ok(Vec::new());
    }
    let has_meta: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'adr_epistemic_meta')",
        [],
        |r| r.get(0),
    )?;
    // Public portal privacy guard: select ONLY `last_reviewed_at` and `contest_status`,
    // NEVER `contest_reason` or raw deprecation `reason`.
    let sql = if has_meta {
        "SELECT n.uid, n.title, n.body, n.epistemic_status, n.stage_status, n.reversibility,
                n.sensitivity, n.valid_from, n.review_horizon_days,
                m.last_reviewed_at, m.contest_status
         FROM nodes n
         LEFT JOIN adr_epistemic_meta m
           ON m.namespace = n.namespace AND m.uid = n.uid
         WHERE n.namespace = ?1
         ORDER BY n.rowid_id ASC"
    } else {
        "SELECT n.uid, n.title, n.body, n.epistemic_status, n.stage_status, n.reversibility,
                n.sensitivity, n.valid_from, n.review_horizon_days,
                NULL AS last_reviewed_at, NULL AS contest_status
         FROM nodes n
         WHERE n.namespace = ?1
         ORDER BY n.rowid_id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(rusqlite::params![ns], |r| {
        let cs_raw: Option<String> = r.get(10)?;
        let contest_status = cs_raw
            .as_deref()
            .filter(|s| s.eq_ignore_ascii_case("contested"))
            .map(|_| "contested".to_string());
        Ok(SqlitePortalRow {
            uid: r.get(0)?,
            title: r.get(1)?,
            body: r.get(2)?,
            epistemic_status: r.get(3)?,
            stage_status: r.get(4)?,
            reversibility: r.get(5)?,
            sensitivity: r.get(6)?,
            valid_from: r.get(7)?,
            review_horizon_days: r.get::<_, i64>(8).unwrap_or(180).max(1),
            last_reviewed_at: r
                .get::<_, Option<String>>(9)?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            contest_status,
        })
    })?;
    rows.collect()
}

pub(super) fn convert_sqlite_portal_row(row: SqlitePortalRow) -> Option<PortalAdrItem> {
    let eligible = row.stage_status.eq_ignore_ascii_case("ACTIVE")
        && is_portal_visible_epistemic(&row.epistemic_status)
        && is_portal_visible_sensitivity(&row.sensitivity);
    eligible.then_some(PortalAdrItem {
        uid: row.uid,
        title: row.title,
        body: row.body,
        epistemic_status: row.epistemic_status,
        stage_status: row.stage_status,
        reversibility: row.reversibility,
        sensitivity: row.sensitivity,
        valid_from: row.valid_from,
        review_horizon_days: row.review_horizon_days,
        source: "sqlite".to_string(),
        last_reviewed_at: row.last_reviewed_at,
        contest_status: row.contest_status,
        enforcement_status: None,
        enforcing_rules: Vec::new(),
        advisory_rules: Vec::new(),
    })
}

fn edge_endpoints_visible(
    edge: &PortalEdgeItem,
    by_uid: &BTreeMap<String, PortalAdrItem>,
    axiom_ids_upper: &BTreeSet<String>,
    excluded_upper_uids: &BTreeSet<String>,
) -> bool {
    if excluded_upper_uids.contains(&edge.src_uid.to_ascii_uppercase())
        || excluded_upper_uids.contains(&edge.dst_uid.to_ascii_uppercase())
        || !by_uid.contains_key(&edge.src_uid)
    {
        return false;
    }
    by_uid.contains_key(&edge.dst_uid)
        || (edge.relation == "DEPENDS_ON"
            && axiom_ids_upper.contains(&edge.dst_uid.to_ascii_uppercase()))
}

fn collect_portal_edges(
    conn_opt: Option<&rusqlite::Connection>,
    ns: &str,
    by_uid: &BTreeMap<String, PortalAdrItem>,
    axiom_ids_upper: &BTreeSet<String>,
    excluded_upper_uids: &BTreeSet<String>,
    md_epistemic_edges: Vec<PortalEdgeItem>,
) -> Vec<PortalEdgeItem> {
    let mut edges = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut push_if_visible = |edge: PortalEdgeItem| {
        if edge_endpoints_visible(&edge, by_uid, axiom_ids_upper, excluded_upper_uids)
            && seen_edges.insert((edge.src_uid.clone(), edge.dst_uid.clone(), edge.relation.clone()))
        {
            edges.push(edge);
        }
    };
    if let Some(conn) = conn_opt {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT edge_id, src_uid, dst_uid, relation, stage_status
             FROM edges
             WHERE namespace = ?1 AND stage_status = 'ACTIVE'
             ORDER BY wal_seq ASC",
        ) && let Ok(rows) = stmt.query_map(rusqlite::params![ns], |r| {
            Ok(PortalEdgeItem {
                edge_id: r.get(0)?,
                src_uid: r.get(1)?,
                dst_uid: r.get(2)?,
                relation: r.get(3)?,
                stage_status: r.get(4)?,
            })
        }) {
            for edge in rows.flatten() {
                push_if_visible(edge);
            }
        }
        let has_amendments_table: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'adr_amendments')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if has_amendments_table
            && let Ok(mut stmt) = conn.prepare(
                "SELECT src_uid, dst_uid, stage_status
                 FROM adr_amendments
                 WHERE namespace = ?1 AND stage_status = 'ACTIVE'
                 ORDER BY wal_seq ASC",
            )
            && let Ok(rows) = stmt.query_map(rusqlite::params![ns], |r| {
                let src_uid: String = r.get(0)?;
                let dst_uid: String = r.get(1)?;
                let stage_status: String = r.get(2)?;
                Ok(PortalEdgeItem {
                    edge_id: format!("AMENDS:{src_uid}->{dst_uid}"),
                    src_uid,
                    dst_uid,
                    relation: "AMENDS".to_string(),
                    stage_status,
                })
            })
        {
            for edge in rows.flatten() {
                push_if_visible(edge);
            }
        }
    }
    for edge in md_epistemic_edges {
        push_if_visible(edge);
    }
    edges
}

/// Options for `cortex adr site`.
pub struct AdrSiteCliOptions {
    pub out_dir: PathBuf,
    pub workspace_opt: Option<PathBuf>,
    pub db_opt: Option<PathBuf>,
    pub dir_override: Option<PathBuf>,
    pub vanilla: bool,
    pub emit_json: bool,
}

fn empty_uninitialized_constitution() -> Constitution {
    let mut c = Constitution::default_profile();
    c.version = "none".to_string();
    c.project_id = None;
    c.identity.profile = "uninitialized".to_string();
    c.axioms.clear();
    c
}

fn open_site_sqlite_readonly(
    db_opt: Option<&Path>,
    zero_host_touch: bool,
) -> Result<Option<rusqlite::Connection>, (ExitCode, String)> {
    let euid = current_euid();
    if let Some(p) = db_opt {
        return match open_sqlite_readonly_wal_safe(p, euid, true) {
            OpenRoOutcome::Opened(c) => Ok(Some(c)),
            OpenRoOutcome::Tamper(msg) => Err(tamper_err(format!("POLICY_TAMPER_DETECTED: {msg}"))),
            OpenRoOutcome::Absent
            | OpenRoOutcome::SandboxRestricted(_)
            | OpenRoOutcome::Unreadable(_) => {
                Err(usage_err(format!("cortex adr site db open failed for `{}`", p.display())))
            }
        };
    }
    if zero_host_touch {
        return Ok(None);
    }
    let default_db = resolve_cortex_home_dir().join("cortex.sqlite");
    match open_sqlite_readonly_wal_safe(&default_db, euid, false) {
        OpenRoOutcome::Opened(c) => Ok(Some(c)),
        OpenRoOutcome::Tamper(msg) => Err(tamper_err(format!("POLICY_TAMPER_DETECTED: {msg}"))),
        OpenRoOutcome::Absent
        | OpenRoOutcome::SandboxRestricted(_)
        | OpenRoOutcome::Unreadable(_) => Ok(None),
    }
}

fn write_portal_outputs(
    out_dir: &Path,
    out_ancestors: &[PathBuf],
    portal: &PortalData,
    emit_json: bool,
    show_vanilla_missing_dir_hint: bool,
) -> ExitCode {
    let raw_json = match serde_json::to_string_pretty(portal) {
        Ok(s) => escape_json_html_breakers(&s),
        Err(e) => {
            eprintln!("cortex adr site serialization failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let inline_json =
        escape_json_html_breakers(&serde_json::to_string(portal).unwrap_or_default());
    let html = render_portal_html(portal, &inline_json);
    if let Err((code, msg)) = create_out_dir_nofollow(out_ancestors) {
        eprintln!("{msg}");
        return code;
    }
    let data_path = out_dir.join("portal-data.json");
    let html_path = out_dir.join("index.html");
    for (p, bytes) in [(&data_path, raw_json.as_bytes()), (&html_path, html.as_bytes())] {
        if let Err((code, msg)) = write_portal_file_nofollow(p, bytes) {
            eprintln!("{msg}");
            return code;
        }
    }
    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "out_dir": out_dir,
                "index_html": html_path,
                "portal_data_json": data_path,
                "adr_count": portal.adrs.len(),
                "rule_count": portal.rules.len(),
                "axiom_count": portal.constitution.axioms.len(),
            })
        );
    } else {
        println!(
            "cortex adr site: generated {} ADR(s), {} axiom(s), {} rule(s) -> {}",
            portal.adrs.len(),
            portal.constitution.axioms.len(),
            portal.rules.len(),
            out_dir.display()
        );
        if show_vanilla_missing_dir_hint {
            println!(
                "  hint: no conventional ADR directory found (probed: {}); pass `--dir <PATH>` to scan a custom directory",
                cortex_core::adr_dir_scan::ADR_AUTO_DISCOVERY_DIRS.join(", "),
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_adr_site_cli_impl(
    out_dir: PathBuf,
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    run_adr_site_cli_with_options(AdrSiteCliOptions {
        out_dir,
        workspace_opt,
        db_opt,
        dir_override: None,
        vanilla: false,
        emit_json,
    })
}

fn assemble_portal_data(
    constitution: Constitution,
    collected: render::CollectedMarkdownAdrs,
    rules: Vec<AdminRuleItem>,
    conn_opt: Option<&rusqlite::Connection>,
    ns: &str,
) -> PortalData {
    let mut by_uid: BTreeMap<String, PortalAdrItem> = BTreeMap::new();
    let mut excluded_upper_uids: BTreeSet<String> = collected
        .blocked_uids
        .into_iter()
        .map(|b| b.to_ascii_uppercase())
        .collect();
    for item in collected.items {
        by_uid.insert(item.uid.clone(), item);
    }
    let axiom_ids_upper: BTreeSet<String> = constitution
        .axioms
        .iter()
        .map(|ax| ax.id.trim().to_ascii_uppercase())
        .collect();
    if let Some(conn) = conn_opt
        && let Ok(rows) = load_sqlite_portal_rows(conn, ns)
    {
        enforcement::merge_sqlite_portal_rows(
            rows,
            collected.solo_ledger_verified,
            &mut by_uid,
            &mut excluded_upper_uids,
        );
    }
    enforcement::attach_portal_enforcement_badges(&mut by_uid, &rules);
    let edges = collect_portal_edges(
        conn_opt,
        ns,
        &by_uid,
        &axiom_ids_upper,
        &excluded_upper_uids,
        collected.amendment_edges,
    );
    PortalData {
        generated_at: monotonic_iso8601_utc(),
        project_id: constitution.project_id.clone(),
        constitution: PortalConstitution {
            version: constitution.version,
            project_id: constitution.project_id,
            identity_profile: constitution.identity.profile,
            axioms: constitution
                .axioms
                .into_iter()
                .map(|ax| PortalAxiomItem {
                    id: ax.id,
                    statement: ax.statement,
                    reversibility: ax.reversibility.as_str().to_string(),
                    weight: ax.weight,
                    review_horizon_days: ax.review_horizon_days,
                })
                .collect(),
        },
        adrs: by_uid.into_values().collect(),
        rules,
        edges,
    }
}

pub fn run_adr_site_cli_with_options(opts: AdrSiteCliOptions) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(opts.workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cortex adr site error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let out_ancestors = match validate_out_dir_readonly(&ws, &opts.out_dir) {
        Ok(ancs) => ancs,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    // Verify `policy.lock.json` BEFORE parsing `_genesis/constitution.yaml` so tampered/invalid
    // constitution YAML fails closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`), never `EXIT 64`.
    let preverified_lock = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => {
            eprintln!("POLICY_TAMPER_DETECTED: {msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let constitution = match load_constitution_nofollow(&ws) {
        Ok(Some(c)) => c,
        Ok(None) => empty_uninitialized_constitution(),
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let zero_host_touch =
        opts.vanilla || (opts.db_opt.is_none() && !is_cortex_initialized_workspace(&ws));
    let collected = match collect_markdown_adrs_nofollow_with_options(
        &ws,
        &constitution,
        CollectSiteAdrsOptions {
            dir_override: opts.dir_override.as_deref(),
            vanilla: opts.vanilla,
            probe_host_solo_pin: !zero_host_touch,
            preverified_policy_lock: preverified_lock.as_ref(),
        },
    ) {
        Ok(c) => c,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let rules = match collect_portal_rules_nofollow(&ws, collected.policy_lock.as_ref()) {
        Ok(r) => r,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let conn_opt = match open_site_sqlite_readonly(opts.db_opt.as_deref(), zero_host_touch) {
        Ok(c) => c,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let ns = compute_workspace_namespace_readonly(&ws);
    let show_vanilla_missing_dir_hint = opts.vanilla && collected.resolved_adr_dir.is_none();
    let portal = assemble_portal_data(constitution, collected, rules, conn_opt.as_ref(), &ns);
    write_portal_outputs(
        &opts.out_dir,
        &out_ancestors,
        &portal,
        opts.emit_json,
        show_vanilla_missing_dir_hint,
    )
}

#[cfg(test)]
mod h11_tests {
    use super::*;
    use cortex_core::db::nodes::insert_node_attested;
    use cortex_core::{
        ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, PolicyControls,
        PolicyTemplateKind, Reversibility, Sensitivity, StageStatus,
        build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
    };

    #[test]
    fn h11_adr_site_verifies_lock_without_docs_adr_and_blocks_denied_sqlite_fallback() {
        let base = std::env::temp_dir().join(format!("cx-site-h11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let out_dir = base.join("site-out");
        fs::create_dir_all(&ws).unwrap();

        // 1. Tampered `policy.lock.json` when `docs/adr` is absent MUST still fail closed (`EXIT 78`)!
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("h11"));
        c.write_to_workspace_nofollow(&ws).unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();
        fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();

        let tamper_code = run_adr_site_cli_impl(out_dir.clone(), Some(ws.clone()), None, true);
        assert_eq!(
            tamper_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "tampered policy.lock.json must fail EXIT 78 even when docs/adr is absent"
        );

        // 2. Valid lockfile + Denied/unsigned Markdown ADR whose UID exists as stale `HUMAN_VERIFIED`
        //    in SQLite: MUST NEVER fall back to rendering stale SQLite row as ACTIVE!
        write_policy_lock_nofollow(&ws, &lock).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::write(
            ws.join("docs/adr/ADR-STALE.md"),
            "---\nuid: ADR-STALE\ntitle: Unsigned Forged Markdown\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\nForged unsigned body.\n",
        )
        .unwrap();

        let db_path = base.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-STALE".to_string(),
                    namespace: ws_ns,
                    node_type: NodeType::Decision,
                    title: "Stale Verified SQLite Row".to_string(),
                    body: "Should never resurrect when markdown is Denied".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-20T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-20T00:00:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "test".to_string(),
                },
            )
            .expect("seed stale sqlite row");
        }
        drop(engine);

        let ok_code = run_adr_site_cli_impl(out_dir.clone(), Some(ws), Some(db_path), true);
        assert_eq!(ok_code, ExitCode::from(EXIT_OK));
        let portal_raw = fs::read_to_string(out_dir.join("portal-data.json")).unwrap();
        let portal: PortalData = serde_json::from_str(&portal_raw).unwrap();
        assert!(
            !portal.adrs.iter().any(|a| a.uid == "ADR-STALE"),
            "Denied markdown ADR must NEVER fall back to stale SQLite HUMAN_VERIFIED row: {:?}",
            portal.adrs
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn h11_solo_mode_allows_verified_sqlite_while_blocking_tampered_stamp_and_unsigned_md_only() {
        let base = std::env::temp_dir().join(format!("cx-site-h11-solo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let out_dir = base.join("site-out");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();

        // Solo workspace: constitution only, NO `_genesis/maintainers.toml`, NO `policy.lock.json`.
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("h11-solo"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        // 1. Unstamped/unsigned Markdown matching a verified SQLite row (`ADR-SOLO-OK`) -> allowed via SQLite.
        fs::write(
            ws.join("docs/adr/ADR-SOLO-OK.md"),
            "---\nuid: ADR-SOLO-OK\ntitle: Solo Verified\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\nSolo verified body.\n",
        )
        .unwrap();
        // 2. Unstamped/unsigned Markdown NOT in SQLite (`ADR-SOLO-SPOOF`) -> stays excluded.
        fs::write(
            ws.join("docs/adr/ADR-SOLO-SPOOF.md"),
            "---\nuid: ADR-SOLO-SPOOF\ntitle: Unsigned Spoof\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\nUnsigned spoof body.\n",
        )
        .unwrap();
        // 3. Tampered stamp in solo mode (`ADR-SOLO-TAMPER`) -> MUST return Denied and block SQLite fallback!
        fs::write(
            ws.join("docs/adr/ADR-SOLO-TAMPER.md"),
            "---\nuid: ADR-SOLO-TAMPER\ntitle: Tampered Solo\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nstamped_blake3: 0000000000000000000000000000000000000000000000000000000000000000\n---\n\nTampered body.\n",
        )
        .unwrap();

        let db_path = base.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let att = ApprovalAttestation::TestSynthetic {
                reviewer_id: "solo-test".to_string(),
            };
            for (uid, title) in [
                ("ADR-SOLO-OK", "Solo Verified SQLite Row"),
                ("ADR-SOLO-TAMPER", "Stale Tampered SQLite Row"),
            ] {
                insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ws_ns.clone(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: "Verified body".to_string(),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Shareable),
                        model_id: None,
                        valid_from: "2026-11-20T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-11-20T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("seed sqlite row");
            }
        }
        drop(engine);

        let code = run_adr_site_cli_impl(out_dir.clone(), Some(ws), Some(db_path), true);
        assert_eq!(code, ExitCode::from(EXIT_OK));
        let portal_raw = fs::read_to_string(out_dir.join("portal-data.json")).unwrap();
        let portal: PortalData = serde_json::from_str(&portal_raw).unwrap();
        assert!(
            portal.adrs.iter().any(|a| a.uid == "ADR-SOLO-OK"),
            "solo-mode verified SQLite ADR must render: {:?}",
            portal.adrs
        );
        assert!(
            !portal.adrs.iter().any(|a| a.uid == "ADR-SOLO-SPOOF"),
            "unsigned markdown-only ADR must stay excluded: {:?}",
            portal.adrs
        );
        assert!(
            !portal.adrs.iter().any(|a| a.uid == "ADR-SOLO-TAMPER"),
            "tampered stamp in solo mode must block SQLite fallback: {:?}",
            portal.adrs
        );

        let _ = fs::remove_dir_all(&base);
    }
}
