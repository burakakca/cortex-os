//! `cortex adr site` (`F8`): Zero-CDN Static ADR & Constitution Portal with fail-closed
//! `Sensitivity::LocalOnly` exclusion, strict HTML/JS XSS escaping, and `O_NOFOLLOW` output writes.

#![forbid(unsafe_code)]

use super::common::{
    read_nofollow_utf8_with_tamper_code, resolve_cortex_home_dir, resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_dir_chain_nofollow};
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::{AdminNodeItem, AdminReadStore, AdminRuleItem};
use cortex_core::{
    Constitution, EpistemicStatus, MAX_ADR_FILE_BYTES, Sensitivity, parse_markdown_adr,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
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

fn tamper_err(msg: impl Into<String>) -> (ExitCode, String) {
    (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg.into())
}

fn usage_err(msg: impl Into<String>) -> (ExitCode, String) {
    (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), msg.into())
}

/// Escape `<`, `>`, `&`, `"`, and `'` for safe HTML text/attribute rendering (stored XSS defense).
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape `<`, `>`, and `&` inside JSON strings (`\u003c`, `\u003e`, `\u0026`) so raw HTML/JSON
/// inspection never exposes `<script>` tags while preserving 100% valid RFC 8259 JSON parsing.
fn escape_json_html_breakers(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len());
    for ch in raw_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            other => out.push(other),
        }
    }
    out
}

fn is_portal_visible_sensitivity(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "public" | "shareable")
}

fn verify_and_prepare_out_dir(ws: &Path, out_dir: &Path) -> Result<(), (ExitCode, String)> {
    if out_dir.as_os_str().is_empty() || out_dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: unsafe output directory `{}`", out_dir.display())));
    }
    if let Ok(rel) = out_dir.strip_prefix(ws) {
        let segs: Vec<&str> = rel.components().filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        }).collect();
        if !segs.is_empty() {
            verify_dir_chain_nofollow(ws, &segs).map_err(tamper_err)?;
        }
    }

    let mut ancestors = Vec::new();
    let mut cur = Some(out_dir);
    while let Some(p) = cur {
        if matches!(p.to_str(), Some("/" | "/tmp" | "/var" | "/private")) {
            break;
        }
        ancestors.push(p.to_path_buf());
        cur = p.parent();
    }
    ancestors.reverse();
    for anc in &ancestors {
        match fs::symlink_metadata(anc) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", anc.display()))),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: refusing symlink/non-dir `{}`", anc.display())));
            }
            Ok(_) => {}
        }
    }
    for anc in &ancestors {
        if !anc.exists() {
            fs::DirBuilder::new().mode(0o755).create(anc)
                .map_err(|e| usage_err(format!("failed creating `{}`: {e}", anc.display())))?;
        }
    }
    Ok(())
}

fn write_portal_file_nofollow(path: &Path, bytes: &[u8]) -> Result<(), (ExitCode, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: refusing symlink/non-regular `{}`", path.display())));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o644).custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let mut f = opts.open(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(libc::ELOOP)) || e.kind() == io::ErrorKind::PermissionDenied {
            tamper_err(format!("POLICY_TAMPER_DETECTED: failed opening `{}`: {e}", path.display()))
        } else {
            usage_err(format!("failed opening `{}`: {e}", path.display()))
        }
    })?;
    f.write_all(bytes).and_then(|()| f.sync_all())
        .map_err(|e| usage_err(format!("failed writing `{}`: {e}", path.display())))
}

fn collect_markdown_adrs_nofollow(ws: &Path) -> Result<Vec<PortalAdrItem>, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &["docs", "adr"]).map_err(tamper_err)? {
        return Ok(Vec::new());
    }
    let adr_dir = ws.join("docs").join("adr");
    let mut md_paths = Vec::new();
    for entry in fs::read_dir(&adr_dir).map_err(|e| usage_err(format!("read_dir `{}`: {e}", adr_dir.display())))? {
        let p = entry.map_err(|e| usage_err(e.to_string()))?.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", p.display())))?;
        if meta.file_type().is_symlink() {
            return Err(tamper_err(format!("POLICY_TAMPER_DETECTED: refusing symlinked ADR `{}`", p.display())));
        }
        if meta.file_type().is_file() && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("md")) {
            md_paths.push(p);
        }
    }
    md_paths.sort();

    let mut out = Vec::new();
    for path in md_paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_ADR_FILE_BYTES as u64)?;
        let Ok(parsed) = parse_markdown_adr(&raw) else { continue };
        let fm = parsed.frontmatter;
        // Fail-closed privacy wall: omitted or `local_only` sensitivity is strictly excluded.
        let sens = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        if sens == Sensitivity::LocalOnly {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("ADR").to_ascii_uppercase();
        let uid = fm.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or(stem);
        let title = fm.title.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or_else(|| uid.clone());
        out.push(PortalAdrItem {
            uid,
            title,
            body: parsed.body,
            epistemic_status: fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional).as_str().to_string(),
            stage_status: "ACTIVE".to_string(),
            reversibility: fm.reversibility.map(|r| r.as_str().to_string()).unwrap_or_else(|| "two_way_door".to_string()),
            sensitivity: sens.as_str().to_string(),
            valid_from: fm.valid_from.unwrap_or_default(),
            review_horizon_days: fm.review_horizon_days.unwrap_or(180),
            source: "markdown".to_string(),
        });
    }
    Ok(out)
}

fn load_constitution_nofollow(ws: &Path) -> Result<Constitution, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &["_genesis"]).map_err(tamper_err)? {
        return Ok(Constitution::default_profile());
    }
    let path = ws.join("_genesis").join("constitution.yaml");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Constitution::default_profile()),
        Err(e) => Err(tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", path.display()))),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            Err(tamper_err(format!("POLICY_TAMPER_DETECTED: refusing symlinked `{}`", path.display())))
        }
        Ok(_) => {
            let raw = read_nofollow_utf8_with_tamper_code(&path, cortex_core::MAX_CONSTITUTION_BYTES as u64)?;
            Constitution::from_yaml_str(&raw).map_err(|e| usage_err(format!("invalid constitution.yaml: {e}")))
        }
    }
}

fn convert_admin_node(item: AdminNodeItem) -> Option<PortalAdrItem> {
    is_portal_visible_sensitivity(&item.sensitivity).then_some(PortalAdrItem {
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

fn render_portal_html(data: &PortalData, safe_json: &str) -> String {
    let mut fallback = String::new();
    for adr in &data.adrs {
        fallback.push_str(&format!(
            "<article class=\"card\"><h3>{} — {}</h3><p class=\"k\">{} · {} · {} · {}</p><p>{}</p></article>\n",
            escape_html(&adr.uid), escape_html(&adr.title), escape_html(&adr.epistemic_status),
            escape_html(&adr.stage_status), escape_html(&adr.sensitivity),
            escape_html(&adr.valid_from), escape_html(&adr.body),
        ));
    }
    let proj = escape_html(data.project_id.as_deref().unwrap_or("workspace"));
    let generated_ts = escape_html(&data.generated_at);
    format!(
r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'">
<title>CORTEX-OS ADR Portal — {proj}</title>
<style>:root{{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}header,.controls{{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--border)}}.brand{{font-weight:700;color:var(--acc)}}input,select{{background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font:inherit}}main{{padding:20px;max-width:1200px;margin:0 auto;display:grid;gap:14px}}.card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:8px}}.k{{color:var(--muted);font-size:12px}}.badge{{display:inline-block;padding:2px 6px;border-radius:4px;border:1px solid var(--border);font-size:11px;margin-right:6px}}.badge.ok{{border-color:var(--ok);color:var(--ok)}}.badge.warn{{border-color:var(--warn);color:var(--warn)}}h2{{margin:4px 0 8px 0;font-size:16px;color:var(--acc)}}</style>
</head><body>
<header><div class="brand">CORTEX-OS Static ADR Portal ({proj})</div><div class="k">Generated: {generated_ts} · Zero-CDN · local_only excluded</div></header>
<div class="controls"><input id="q" type="search" size="34" placeholder="Filter ADRs, axioms, rules..."><select id="st"><option value="">All Epistemic</option><option value="CONSTITUTIONAL">CONSTITUTIONAL</option><option value="HUMAN_VERIFIED">HUMAN_VERIFIED</option><option value="PROVISIONAL">PROVISIONAL</option></select></div>
<main id="app"><section id="static-summary"><h2>Decisions &amp; ADRs</h2>{fallback}</section></main>
<script id="portal-data" type="application/json">{safe_json}</script>
<script>(()=>{{const d=JSON.parse(document.getElementById("portal-data").textContent||"{{}}"),app=document.getElementById("app"),qE=document.getElementById("q"),sE=document.getElementById("st");const el=(t,tx,c)=>{{const n=document.createElement(t);if(tx!=null)n.textContent=String(tx);if(c)n.className=c;return n;}};function render(){{const q=(qE.value||"").toLowerCase(),st=sE.value||"";app.replaceChildren();const sA=el("section");sA.appendChild(el("h2","ADR Timeline ("+(d.adrs||[]).length+")"));for(const a of (d.adrs||[]).slice().sort((x,y)=>(y.valid_from||"").localeCompare(x.valid_from||""))){{if(st&&a.epistemic_status!==st)continue;if(q&&!(a.uid+" "+a.title+" "+a.body).toLowerCase().includes(q))continue;const c=el("article",null,"card");c.appendChild(el("h3",a.uid+" — "+a.title));const m=el("div");m.appendChild(el("span",a.epistemic_status,"badge "+(a.epistemic_status==="PROVISIONAL"?"warn":"ok")));m.appendChild(el("span",a.stage_status,"badge"));m.appendChild(el("span",a.sensitivity,"badge"));m.appendChild(el("span",a.valid_from||"undated","k"));c.appendChild(m);c.appendChild(el("p",a.body));sA.appendChild(c);}}app.appendChild(sA);const sX=el("section");sX.appendChild(el("h2","Constitution Axioms ("+((d.constitution&&d.constitution.axioms)||[]).length+")"));for(const x of ((d.constitution&&d.constitution.axioms)||[])){{const c=el("div",null,"card");c.appendChild(el("strong",x.id+" ("+x.reversibility+")"));c.appendChild(el("p",x.statement));sX.appendChild(c);}}app.appendChild(sX);const sR=el("section");sR.appendChild(el("h2","Rules Overview ("+(d.rules||[]).length+")"));for(const r of (d.rules||[])){{const c=el("div",null,"card");c.appendChild(el("strong",r.id+" ["+r.severity+"] "));c.appendChild(el("span",r.source_path,"k"));c.appendChild(el("p",r.summary));sR.appendChild(c);}}app.appendChild(sR);const sE2=el("section");sE2.appendChild(el("h2","Supersession & Graph Links ("+(d.edges||[]).length+")"));for(const e of (d.edges||[]))sE2.appendChild(el("div",e.src_uid+" --["+e.relation+"]--> "+e.dst_uid,"card"));app.appendChild(sE2);}}qE.addEventListener("input",render);sE.addEventListener("change",render);render();}})();</script>
</body></html>
"#
    )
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
    match collect_markdown_adrs_nofollow(&ws) {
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

    let mut rules = Vec::new();
    let mut edges = Vec::new();
    let mut excluded_local: BTreeSet<String> = BTreeSet::new();

    if let Some(ref store) = store_opt {
        if let Ok(nodes) = store.list_nodes(None, None, None, 1000) {
            for node in nodes {
                if !is_portal_visible_sensitivity(&node.sensitivity) {
                    excluded_local.insert(node.uid.clone());
                    by_uid.remove(&node.uid);
                } else if let Some(c) = convert_admin_node(node) {
                    by_uid.entry(c.uid.clone()).or_insert(c);
                }
            }
        }
        rules = store.list_rules().unwrap_or_default();
        let conn = store.cortex_conn();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT edge_id, src_uid, dst_uid, relation, stage_status FROM edges WHERE stage_status = 'ACTIVE' ORDER BY wal_seq ASC",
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
                if !excluded_local.contains(&edge.src_uid)
                    && !excluded_local.contains(&edge.dst_uid)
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
            axioms: constitution.axioms.into_iter().map(|ax| PortalAxiomItem {
                id: ax.id,
                statement: ax.statement,
                reversibility: ax.reversibility.as_str().to_string(),
                weight: ax.weight,
                review_horizon_days: ax.review_horizon_days,
            }).collect(),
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
    let inline_json = escape_json_html_breakers(&serde_json::to_string(&portal).unwrap_or_default());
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
        println!("{}", json!({
            "ok": true,
            "out_dir": out_dir,
            "index_html": html_path,
            "portal_data_json": data_path,
            "adr_count": portal.adrs.len(),
            "rule_count": portal.rules.len(),
            "axiom_count": portal.constitution.axioms.len(),
        }));
    } else {
        println!(
            "cortex adr site: generated {} ADR(s), {} axiom(s), {} rule(s) -> {}",
            portal.adrs.len(), portal.constitution.axioms.len(), portal.rules.len(), out_dir.display()
        );
    }
    ExitCode::from(EXIT_OK)
}
