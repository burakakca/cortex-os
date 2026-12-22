//! `cortex adr site` (`F8`): Zero-CDN Static ADR & Constitution Portal with strict workspace
//! namespace scoping (`#38`), `HUMAN_VERIFIED`/`CONSTITUTIONAL` + `public`/`shareable` walls,
//! XSS escaping, and SSOT `governance_paths` + `O_NOFOLLOW` output protection (`#72`).

#![forbid(unsafe_code)]

mod render;
mod rules_io;

pub use rules_io::escape_html;

use super::common::{
    resolve_cortex_home_dir, resolve_workspace_namespace, resolve_workspace_or_cwd,
    validate_safe_cli_output_path,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::{AdminNodeItem, AdminReadStore, AdminRuleItem};
use render::{collect_markdown_adrs_nofollow, render_portal_html};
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

fn verify_and_prepare_out_dir(ws: &Path, out_dir: &Path) -> Result<(), (ExitCode, String)> {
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
    for anc in &ancestors {
        if !anc.exists() {
            fs::DirBuilder::new()
                .mode(0o755)
                .create(anc)
                .map_err(|e| usage_err(format!("failed creating `{}`: {e}", anc.display())))?;
        }
    }
    Ok(())
}

fn convert_admin_node(item: AdminNodeItem) -> Option<PortalAdrItem> {
    let eligible = item.stage_status.eq_ignore_ascii_case("ACTIVE")
        && is_portal_visible_epistemic(&item.epistemic_status)
        && is_portal_visible_sensitivity(&item.sensitivity);
    eligible.then_some(PortalAdrItem {
        uid: item.uid,
        title: item.title,
        body: item.body,
        epistemic_status: item.epistemic_status,
        stage_status: item.stage_status,
        reversibility: item.reversibility,
        sensitivity: item.sensitivity,
        valid_from: item.valid_from,
        review_horizon_days: 180,
        source: "sqlite".to_string(),
    })
}

pub fn run_adr_site_cli_impl(
    out_dir: PathBuf,
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cortex adr site error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err((code, msg)) = verify_and_prepare_out_dir(&ws, &out_dir) {
        eprintln!("{msg}");
        return code;
    }
    let constitution = match load_constitution_nofollow(&ws) {
        Ok(c) => c,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let mut by_uid: BTreeMap<String, PortalAdrItem> = BTreeMap::new();
    let mut excluded_uids: BTreeSet<String> = BTreeSet::new();
    let md_amendment_edges = match collect_markdown_adrs_nofollow(&ws, &constitution) {
        Ok(collected) => {
            excluded_uids.extend(collected.blocked_uids);
            for item in collected.items {
                by_uid.insert(item.uid.clone(), item);
            }
            collected.amendment_edges
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };
    let rules = match collect_portal_rules_nofollow(&ws) {
        Ok(r) => r,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let default_db = resolve_cortex_home_dir().join("cortex.sqlite");
    let store_opt = match db_opt {
        Some(ref p) => {
            if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
                eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked db `{}`", p.display());
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            match AdminReadStore::open(p, None, Some(&ws)) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("cortex adr site db open failed: {e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        }
        None => fs::symlink_metadata(&default_db)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .then(|| AdminReadStore::open(&default_db, None, Some(&ws)).ok())
            .flatten(),
    };

    let ns = resolve_workspace_namespace(&ws, None);
    let mut edges = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    if let Some(ref store) = store_opt {
        if let Ok(nodes) = store.list_nodes(Some(&ns), None, None, 1000) {
            for node in nodes {
                if node.namespace != ns {
                    continue;
                }
                if excluded_uids.contains(&node.uid) {
                    continue;
                }
                if let Some(c) = convert_admin_node(node.clone()) {
                    by_uid.entry(c.uid.clone()).or_insert(c);
                } else {
                    excluded_uids.insert(node.uid.clone());
                    by_uid.remove(&node.uid);
                }
            }
        }
        let conn = store.cortex_conn();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT edge_id, src_uid, dst_uid, relation, stage_status
             FROM edges
             WHERE namespace = ?1 AND stage_status = 'ACTIVE'
             ORDER BY wal_seq ASC",
        ) && let Ok(rows) = stmt.query_map(rusqlite::params![&ns], |r| {
            Ok(PortalEdgeItem {
                edge_id: r.get(0)?,
                src_uid: r.get(1)?,
                dst_uid: r.get(2)?,
                relation: r.get(3)?,
                stage_status: r.get(4)?,
            })
        }) {
            for edge in rows.flatten() {
                if !excluded_uids.contains(&edge.src_uid)
                    && !excluded_uids.contains(&edge.dst_uid)
                    && by_uid.contains_key(&edge.src_uid)
                    && by_uid.contains_key(&edge.dst_uid)
                    && seen_edges.insert((
                        edge.src_uid.clone(),
                        edge.dst_uid.clone(),
                        edge.relation.clone(),
                    ))
                {
                    edges.push(edge);
                }
            }
        }
        // Union v5-safe SQLite `adr_amendments`, strictly enforcing `by_uid` & `!excluded_uids` (`H12`).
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
            && let Ok(rows) = stmt.query_map(rusqlite::params![&ns], |r| {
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
                if !excluded_uids.contains(&edge.src_uid)
                    && !excluded_uids.contains(&edge.dst_uid)
                    && by_uid.contains_key(&edge.src_uid)
                    && by_uid.contains_key(&edge.dst_uid)
                    && seen_edges.insert((
                        edge.src_uid.clone(),
                        edge.dst_uid.clone(),
                        edge.relation.clone(),
                    ))
                {
                    edges.push(edge);
                }
            }
        }
    }
    for edge in md_amendment_edges {
        if !excluded_uids.contains(&edge.src_uid)
            && !excluded_uids.contains(&edge.dst_uid)
            && by_uid.contains_key(&edge.src_uid)
            && by_uid.contains_key(&edge.dst_uid)
            && seen_edges.insert((
                edge.src_uid.clone(),
                edge.dst_uid.clone(),
                edge.relation.clone(),
            ))
        {
            edges.push(edge);
        }
    }

    let portal = PortalData {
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
    };

    let raw_json = match serde_json::to_string_pretty(&portal) {
        Ok(s) => escape_json_html_breakers(&s),
        Err(e) => {
            eprintln!("cortex adr site serialization failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let inline_json =
        escape_json_html_breakers(&serde_json::to_string(&portal).unwrap_or_default());
    let html = render_portal_html(&portal, &inline_json);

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
    }
    ExitCode::from(EXIT_OK)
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
        let ws_ns = resolve_workspace_namespace(&ws, None);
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
        let ws_ns = resolve_workspace_namespace(&ws, None);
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
