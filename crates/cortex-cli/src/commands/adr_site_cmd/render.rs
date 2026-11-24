//! Static ADR portal rendering, Markdown ADR collection, constitution loading, and
//! `O_NOFOLLOW` file output helpers for `cortex adr site` (`#38`, `#72`).

#![forbid(unsafe_code)]

use super::{PortalAdrItem, PortalData};
use crate::adr::split_markdown_frontmatter;
use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::io_safe::{verify_dir_chain_nofollow, HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::serve::monotonic_iso8601_utc;
use cortex_admin::AdminRuleItem;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::maintainers::verify_adr_signature;
use cortex_core::{
    adr_frontmatter_signing_digest, parse_markdown_adr, Constitution, EpistemicStatus,
    MaintainersRegistry, Reversibility, Sensitivity, MAX_ADR_FILE_BYTES,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

const MAX_PORTAL_RULE_FILE_BYTES: u64 = 256 * 1024;

pub(super) fn tamper_err(msg: impl Into<String>) -> (ExitCode, String) {
    (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg.into())
}

pub(super) fn usage_err(msg: impl Into<String>) -> (ExitCode, String) {
    (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), msg.into())
}

pub(super) fn is_portal_visible_sensitivity(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "public" | "shareable")
}

pub(super) fn is_portal_visible_epistemic(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_uppercase().as_str(),
        "HUMAN_VERIFIED" | "CONSTITUTIONAL"
    )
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
pub(super) fn escape_json_html_breakers(raw_json: &str) -> String {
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

pub(super) fn write_portal_file_nofollow(
    path: &Path,
    bytes: &[u8],
) -> Result<(), (ExitCode, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink/non-regular `{}`",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let mut f = opts.open(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(libc::ELOOP))
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: failed opening `{}`: {e}",
                path.display()
            ))
        } else {
            usage_err(format!("failed opening `{}`: {e}", path.display()))
        }
    })?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| usage_err(format!("failed writing `{}`: {e}", path.display())))
}

fn verify_markdown_adr_human_verified(
    raw_md: &str,
    uid: &str,
    parsed_body: &str,
    fm: &cortex_core::MarkdownFrontmatter,
    maintainers_opt: Option<&MaintainersRegistry>,
    now_iso: &str,
) -> bool {
    let Some(reg) = maintainers_opt else {
        return false;
    };
    let Some(stamp_hex) = fm
        .stamped_blake3
        .as_deref()
        .or(fm.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64)
    else {
        return false;
    };
    let Some(sig_str) = fm
        .cortex_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw_md);
    let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let hash_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
    let hash_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
    let hash_parsed = blake3::hash(parsed_body.trim().as_bytes())
        .to_hex()
        .to_string();
    let stamp_lower = stamp_hex.to_ascii_lowercase();
    if !constant_time_eq(hash_start.as_bytes(), stamp_lower.as_bytes())
        && !constant_time_eq(hash_nl.as_bytes(), stamp_lower.as_bytes())
        && !constant_time_eq(hash_parsed.as_bytes(), stamp_lower.as_bytes())
    {
        return false;
    }

    let is_high_risk = fm.reversibility == Some(Reversibility::OneWayDoor);
    if reg.effective_quorum(is_high_risk, now_iso) > 1 {
        return false;
    }
    let bound = adr_frontmatter_signing_digest(fm, &stamp_lower);
    verify_adr_signature(
        reg,
        uid,
        &bound,
        sig_str,
        fm.cortex_signer.as_deref(),
        now_iso,
    )
    .is_some()
}

pub(super) fn collect_markdown_adrs_nofollow(
    ws: &Path,
    constitution: &Constitution,
) -> Result<Vec<PortalAdrItem>, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &["docs", "adr"]).map_err(tamper_err)? {
        return Ok(Vec::new());
    }
    let maintainers_opt = if verify_dir_chain_nofollow(ws, &["_genesis"]).map_err(tamper_err)? {
        MaintainersRegistry::load_from_workspace_nofollow(ws).map_err(|e| {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
            ))
        })?
    } else {
        None
    };
    let adr_dir = ws.join("docs").join("adr");
    let mut md_paths = Vec::new();
    for entry in fs::read_dir(&adr_dir)
        .map_err(|e| usage_err(format!("read_dir `{}`: {e}", adr_dir.display())))?
    {
        let p = entry.map_err(|e| usage_err(e.to_string()))?.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", p.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked ADR `{}`",
                p.display()
            )));
        }
        if meta.file_type().is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            md_paths.push(p);
        }
    }
    md_paths.sort();

    let now_iso = monotonic_iso8601_utc();
    let mut out = Vec::new();
    for path in md_paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_ADR_FILE_BYTES as u64)?;
        let Ok(parsed) = parse_markdown_adr(&raw) else { continue };
        let fm = parsed.frontmatter;
        // Fail-closed privacy & epistemic wall (`#38`, `#14`): exclude `local_only`, `PROVISIONAL`,
        // unanchored `CONSTITUTIONAL`, and unsigned/forged `HUMAN_VERIFIED` Markdown ADRs.
        let sens = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        let epistemic = fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional);
        if sens == Sensitivity::LocalOnly
            || !matches!(epistemic, EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
        {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("ADR").to_ascii_uppercase();
        let uid = fm.uid.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or(stem);
        let verified = match epistemic {
            EpistemicStatus::Constitutional => constitution
                .axioms
                .iter()
                .any(|ax| ax.id == uid && ax.statement.trim() == parsed.body.trim()),
            EpistemicStatus::HumanVerified => verify_markdown_adr_human_verified(
                &raw,
                &uid,
                &parsed.body,
                &fm,
                maintainers_opt.as_ref(),
                &now_iso,
            ),
            EpistemicStatus::Provisional => false,
        };
        if !verified {
            continue;
        }
        let title = fm.title.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or_else(|| uid.clone());
        out.push(PortalAdrItem {
            uid,
            title,
            body: parsed.body,
            epistemic_status: epistemic.as_str().to_string(),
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

fn yaml_str_field<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Result<Option<&'a str>, ()> {
    let Some(val) = map.get(serde_yaml::Value::String(key.to_string())) else {
        return Ok(None);
    };
    let Some(s) = val.as_str() else {
        return Err(());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed))
    }
}

fn push_portal_rule_mapping(
    map: &serde_yaml::Mapping,
    inherited_sens: Option<&str>,
    inherited_epistemic: Option<&str>,
    rel_path: &str,
    out: &mut Vec<AdminRuleItem>,
) {
    let str_key = |k: &str| {
        map.get(serde_yaml::Value::String(k.to_string()))
            .and_then(serde_yaml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };
    let Ok(own_sens) = yaml_str_field(map, "sensitivity") else {
        return;
    };
    let Ok(own_ep) = yaml_str_field(map, "epistemic_status") else {
        return;
    };
    let Ok(own_status) = yaml_str_field(map, "status") else {
        return;
    };
    let eff_sens = own_sens.or(inherited_sens);
    let eff_ep = own_ep.or(own_status).or(inherited_epistemic);
    if !eff_sens.is_some_and(is_portal_visible_sensitivity)
        || !eff_ep.is_some_and(is_portal_visible_epistemic)
    {
        return;
    }
    let Some(id) = str_key("id") else {
        return;
    };
    let kind = str_key("type").unwrap_or_else(|| "ast_grep".to_string());
    let severity = str_key("severity").unwrap_or_else(|| "warning".to_string());
    let summary = str_key("message")
        .or_else(|| str_key("description"))
        .unwrap_or_else(|| format!("{kind} rule {id}"));
    out.push(AdminRuleItem {
        id,
        kind,
        severity,
        source_path: rel_path.to_string(),
        summary,
    });
}

/// Collect workspace `.cortex/rules/*.{yml,yaml}` strictly via `O_NOFOLLOW`, excluding
/// `sensitivity: local_only` and non-verified rules (`#38`, `#15`).
pub(super) fn collect_portal_rules_nofollow(
    ws: &Path,
) -> Result<Vec<AdminRuleItem>, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &[".cortex", "rules"]).map_err(tamper_err)? {
        return Ok(Vec::new());
    }
    let rules_dir = ws.join(".cortex").join("rules");
    let mut paths = Vec::new();
    for entry in fs::read_dir(&rules_dir)
        .map_err(|e| usage_err(format!("read_dir `{}`: {e}", rules_dir.display())))?
    {
        let p = entry.map_err(|e| usage_err(e.to_string()))?.path();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            tamper_err(format!("POLICY_TAMPER_DETECTED: lstat `{}`: {e}", p.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked rule `{}`",
                p.display()
            )));
        }
        if meta.file_type().is_file() {
            paths.push(p);
        }
    }
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_PORTAL_RULE_FILE_BYTES)?;
        let rel = path.strip_prefix(ws).unwrap_or(&path).to_string_lossy().into_owned();
        for doc in serde_yaml::Deserializer::from_str(&raw) {
            let Ok(val) = serde::Deserialize::deserialize(doc) else {
                continue;
            };
            let Some(map) = serde_yaml::Value::as_mapping(&val) else {
                continue;
            };
            if let Some(seq) = map
                .get(serde_yaml::Value::String("rules".to_string()))
                .and_then(serde_yaml::Value::as_sequence)
            {
                let Ok(doc_sens) = yaml_str_field(map, "sensitivity") else {
                    continue;
                };
                let Ok(doc_ep) = yaml_str_field(map, "epistemic_status") else {
                    continue;
                };
                let Ok(doc_status) = yaml_str_field(map, "status") else {
                    continue;
                };
                let doc_eff_ep = doc_ep.or(doc_status);
                if doc_sens.is_some_and(|s| !is_portal_visible_sensitivity(s)) {
                    continue;
                }
                if doc_eff_ep.is_some_and(|e| !is_portal_visible_epistemic(e)) {
                    continue;
                }
                for item in seq {
                    if let Some(m) = item.as_mapping() {
                        push_portal_rule_mapping(m, doc_sens, doc_eff_ep, &rel, &mut items);
                    }
                }
            } else {
                push_portal_rule_mapping(map, None, None, &rel, &mut items);
            }
        }
    }
    Ok(items)
}

pub(super) fn load_constitution_nofollow(ws: &Path) -> Result<Constitution, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &["_genesis"]).map_err(tamper_err)? {
        return Ok(Constitution::default_profile());
    }
    let path = ws.join("_genesis").join("constitution.yaml");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Constitution::default_profile()),
        Err(e) => Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: lstat `{}`: {e}",
            path.display()
        ))),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => Err(tamper_err(
            format!("POLICY_TAMPER_DETECTED: refusing symlinked `{}`", path.display()),
        )),
        Ok(_) => {
            let raw = read_nofollow_utf8_with_tamper_code(
                &path,
                cortex_core::MAX_CONSTITUTION_BYTES as u64,
            )?;
            Constitution::from_yaml_str(&raw)
                .map_err(|e| usage_err(format!("invalid constitution.yaml: {e}")))
        }
    }
}

pub(super) fn render_portal_html(data: &PortalData, safe_json: &str) -> String {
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
<div class="controls"><input id="q" type="search" size="34" placeholder="Filter ADRs, axioms, rules..."><select id="st"><option value="">All Epistemic</option><option value="CONSTITUTIONAL">CONSTITUTIONAL</option><option value="HUMAN_VERIFIED">HUMAN_VERIFIED</option></select></div>
<main id="app"><section id="static-summary"><h2>Decisions &amp; ADRs</h2>{fallback}</section></main>
<script id="portal-data" type="application/json">{safe_json}</script>
<script>(()=>{{const d=JSON.parse(document.getElementById("portal-data").textContent||"{{}}"),app=document.getElementById("app"),qE=document.getElementById("q"),sE=document.getElementById("st");const el=(t,tx,c)=>{{const n=document.createElement(t);if(tx!=null)n.textContent=String(tx);if(c)n.className=c;return n;}};function render(){{const q=(qE.value||"").toLowerCase(),st=sE.value||"";app.replaceChildren();const sA=el("section");sA.appendChild(el("h2","ADR Timeline ("+(d.adrs||[]).length+")"));for(const a of (d.adrs||[]).slice().sort((x,y)=>(y.valid_from||"").localeCompare(x.valid_from||""))){{if(st&&a.epistemic_status!==st)continue;if(q&&!(a.uid+" "+a.title+" "+a.body).toLowerCase().includes(q))continue;const c=el("article",null,"card");c.appendChild(el("h3",a.uid+" — "+a.title));const m=el("div");m.appendChild(el("span",a.epistemic_status,"badge ok"));m.appendChild(el("span",a.stage_status,"badge"));m.appendChild(el("span",a.sensitivity,"badge"));m.appendChild(el("span",a.valid_from||"undated","k"));c.appendChild(m);c.appendChild(el("p",a.body));sA.appendChild(c);}}app.appendChild(sA);const sX=el("section");sX.appendChild(el("h2","Constitution Axioms ("+((d.constitution&&d.constitution.axioms)||[]).length+")"));for(const x of ((d.constitution&&d.constitution.axioms)||[])){{const c=el("div",null,"card");c.appendChild(el("strong",x.id+" ("+x.reversibility+")"));c.appendChild(el("p",x.statement));sX.appendChild(c);}}app.appendChild(sX);const sR=el("section");sR.appendChild(el("h2","Rules Overview ("+(d.rules||[]).length+")"));for(const r of (d.rules||[])){{const c=el("div",null,"card");c.appendChild(el("strong",r.id+" ["+r.severity+"] "));c.appendChild(el("span",r.source_path,"k"));c.appendChild(el("p",r.summary));sR.appendChild(c);}}app.appendChild(sR);const sE2=el("section");sE2.appendChild(el("h2","Supersession & Graph Links ("+(d.edges||[]).length+")"));for(const e of (d.edges||[]))sE2.appendChild(el("div",e.src_uid+" --["+e.relation+"]--> "+e.dst_uid,"card"));app.appendChild(sE2);}}qE.addEventListener("input",render);sE.addEventListener("change",render);render();}})();</script>
</body></html>
"#
    )
}
