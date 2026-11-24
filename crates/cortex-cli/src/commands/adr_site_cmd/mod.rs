//! `cortex adr site` (`F8`): Zero-CDN Static ADR & Constitution Portal with strict workspace
//! namespace scoping (`#38`), `HUMAN_VERIFIED`/`CONSTITUTIONAL` + `public`/`shareable` walls,
//! XSS escaping, and SSOT `governance_paths` + `O_NOFOLLOW` output protection (`#72`).

#![forbid(unsafe_code)]

mod render;

pub use render::escape_html;

use super::common::{
    resolve_cortex_home_dir, resolve_workspace_namespace, resolve_workspace_or_cwd,
    validate_safe_cli_output_path,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::{AdminNodeItem, AdminReadStore, AdminRuleItem};
use render::{
    collect_markdown_adrs_nofollow, collect_portal_rules_nofollow, escape_json_html_breakers,
    is_portal_visible_epistemic, is_portal_visible_sensitivity, load_constitution_nofollow,
    render_portal_html, tamper_err, usage_err, write_portal_file_nofollow,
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
    match collect_markdown_adrs_nofollow(&ws, &constitution) {
        Ok(items) => {
            for item in items {
                by_uid.insert(item.uid.clone(), item);
            }
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    }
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
    let mut excluded_uids: BTreeSet<String> = BTreeSet::new();

    if let Some(ref store) = store_opt {
        if let Ok(nodes) = store.list_nodes(Some(&ns), None, None, 1000) {
            for node in nodes {
                if node.namespace != ns {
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
             WHERE stage_status = 'ACTIVE'
             ORDER BY wal_seq ASC",
        ) && let Ok(rows) = stmt.query_map([], |r| {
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
                {
                    edges.push(edge);
                }
            }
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
