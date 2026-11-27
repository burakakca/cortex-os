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
use cortex_core::{
    adr_frontmatter_signing_digest, effective_quorum_floor, extract_path_globs_from_text,
    parse_markdown_adr, verify_adr_signatures_against_policy, verify_policy_lock_nofollow,
    Constitution, DecisionScopeTarget, EpistemicStatus, GovernanceVerdict, MaintainersRegistry,
    PolicyLockfile, Reversibility, Sensitivity, MAX_ADR_FILE_BYTES,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_PORTAL_RULE_FILE_BYTES: u64 = 256 * 1024;
const MAX_PORTAL_RULES_DEPTH: usize = 8;
const MAX_PORTAL_RULE_FILES: usize = 512;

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

enum MarkdownAdrVerification {
    Approved {
        verified_count: usize,
        required_quorum: usize,
    },
    Vetoed {
        vetoers: Vec<String>,
        verified_approvers: usize,
        required_quorum: usize,
    },
    /// Solo workspace (`_genesis/maintainers.toml` absent, `lock_quorum_floor <= 1`, no
    /// signatures, and no tampered stamp): skip emitting from Markdown, but do not block
    /// a legitimately `HUMAN_VERIFIED + shareable` SQLite row with the same UID.
    UnverifiedSolo,
    Denied,
}

#[allow(clippy::too_many_arguments)]
fn verify_markdown_adr_human_verified(
    raw_md: &str,
    uid: &str,
    parsed_body: &str,
    raw_frontmatter_yaml: Option<&str>,
    fm: &cortex_core::MarkdownFrontmatter,
    maintainers_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> MarkdownAdrVerification {
    let effective_reversibility = fm.reversibility.unwrap_or(Reversibility::OneWayDoor);
    let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
        || fm.node_type == Some(cortex_core::NodeType::Axiom)
        || fm
            .risk_tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("constitutional"));
    let is_high_risk = effective_reversibility == Reversibility::OneWayDoor
        || fm.node_type == Some(cortex_core::NodeType::Axiom)
        || is_constitutional;
    let lock_quorum_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
        .unwrap_or(1);

    let raw_stamp_opt = fm
        .stamped_blake3
        .as_deref()
        .or(fm.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_any_sig = fm
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !fm.cortex_sigs.is_empty();

    // Always validate any present stamp against the body — even in solo mode — so tampered
    // stamps fail closed as `Denied` and block stale SQLite fallback (`H11`).
    let verified_stamp_lower = if let Some(raw_stamp) = raw_stamp_opt {
        if raw_stamp.len() != 64 {
            return MarkdownAdrVerification::Denied;
        }
        let (_, raw_body_after_fm) = split_markdown_frontmatter(raw_md);
        let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
        let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
        let hash_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
        let hash_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
        let hash_parsed = blake3::hash(parsed_body.trim().as_bytes())
            .to_hex()
            .to_string();
        let stamp_lower = raw_stamp.to_ascii_lowercase();
        if !constant_time_eq(hash_start.as_bytes(), stamp_lower.as_bytes())
            && !constant_time_eq(hash_nl.as_bytes(), stamp_lower.as_bytes())
            && !constant_time_eq(hash_parsed.as_bytes(), stamp_lower.as_bytes())
        {
            return MarkdownAdrVerification::Denied;
        }
        Some(stamp_lower)
    } else {
        None
    };

    let Some(reg) = maintainers_opt else {
        if lock_quorum_floor > 1 || has_any_sig {
            return MarkdownAdrVerification::Denied;
        }
        return MarkdownAdrVerification::UnverifiedSolo;
    };
    let Some(stamp_lower) = verified_stamp_lower else {
        return MarkdownAdrVerification::Denied;
    };
    if !has_any_sig {
        return MarkdownAdrVerification::Denied;
    }

    let frontmatter_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        raw_frontmatter_yaml
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let target = DecisionScopeTarget {
        path_globs: &frontmatter_globs,
        risk_tags: &fm.risk_tags,
        is_high_risk,
        is_constitutional,
    };
    let bound = adr_frontmatter_signing_digest(fm, &stamp_lower);
    let audit = verify_adr_signatures_against_policy(
        reg,
        uid,
        &bound,
        fm.cortex_sig.as_deref(),
        fm.cortex_signer.as_deref(),
        &fm.cortex_sigs,
        &target,
        lock_quorum_floor,
        now_iso,
    );
    match audit.verdict {
        GovernanceVerdict::Approved {
            effective_policy,
            verified_approvers,
        } => MarkdownAdrVerification::Approved {
            verified_count: verified_approvers.len(),
            required_quorum: effective_policy.effective_min_quorum,
        },
        GovernanceVerdict::Vetoed {
            effective_policy,
            verified_approvers,
            verified_vetoers,
            ..
        } => MarkdownAdrVerification::Vetoed {
            vetoers: verified_vetoers.into_iter().collect(),
            verified_approvers: verified_approvers.len(),
            required_quorum: effective_policy.effective_min_quorum,
        },
        GovernanceVerdict::Denied { .. } => MarkdownAdrVerification::Denied,
    }
}

#[derive(Debug, Default)]
pub(super) struct CollectedMarkdownAdrs {
    pub items: Vec<PortalAdrItem>,
    pub blocked_uids: std::collections::BTreeSet<String>,
}

pub(super) fn collect_markdown_adrs_nofollow(
    ws: &Path,
    constitution: &Constitution,
) -> Result<CollectedMarkdownAdrs, (ExitCode, String)> {
    // `H11`: Always verify `policy.lock.json`, locked `required_axiom_ids`, and
    // `_genesis/maintainers.toml` BEFORE checking ADR directories so tampering is never bypassed.
    let policy_lock_opt = verify_policy_lock_nofollow(ws).map_err(tamper_err)?;
    if let Some(ref lock) = policy_lock_opt {
        let ax_errs = cortex_core::check_required_axioms(&lock.effective_controls, constitution);
        if !ax_errs.is_empty() {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: {}",
                ax_errs.join("; ")
            )));
        }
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
    let mut md_paths = Vec::new();
    for rel_dir in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        if !verify_dir_chain_nofollow(ws, rel_dir).map_err(tamper_err)? {
            continue;
        }
        let adr_dir = rel_dir.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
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
    }
    if md_paths.is_empty() {
        return Ok(CollectedMarkdownAdrs::default());
    }
    md_paths.sort();

    let now_iso = monotonic_iso8601_utc();
    let mut out = Vec::new();
    let mut blocked_uids = std::collections::BTreeSet::new();
    for path in md_paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_ADR_FILE_BYTES as u64)?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("ADR")
            .to_ascii_uppercase();
        let Ok(parsed) = parse_markdown_adr(&raw) else {
            blocked_uids.insert(stem);
            let (fm_opt, _) = split_markdown_frontmatter(&raw);
            if let Some(fm_raw) = fm_opt {
                for line in fm_raw.lines() {
                    if let Some(rest) = line.trim().strip_prefix("uid:") {
                        let candidate = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                        if !candidate.is_empty() {
                            blocked_uids.insert(candidate.to_string());
                        }
                    }
                }
            }
            continue;
        };
        let fm = parsed.frontmatter;
        let uid = fm
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(stem);
        // Fail-closed privacy & epistemic wall (`#38`, `#14`, `H11`): exclude `local_only`,
        // `PROVISIONAL`, unanchored `CONSTITUTIONAL`, and unsigned/forged/vetoed `HUMAN_VERIFIED`
        // Markdown ADRs, and record their UIDs in `blocked_uids` so stale SQLite rows NEVER
        // resurrect them as `ACTIVE`.
        let sens = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
        let epistemic = fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional);
        if sens == Sensitivity::LocalOnly
            || !matches!(epistemic, EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
        {
            blocked_uids.insert(uid);
            continue;
        }
        let (effective_epistemic, effective_stage, effective_source) = match epistemic {
            EpistemicStatus::Constitutional => {
                let anchored = constitution
                    .axioms
                    .iter()
                    .any(|ax| ax.id == uid && ax.statement.trim() == parsed.body.trim());
                if !anchored {
                    blocked_uids.insert(uid);
                    continue;
                }
                (
                    epistemic.as_str().to_string(),
                    "ACTIVE".to_string(),
                    "markdown".to_string(),
                )
            }
            EpistemicStatus::HumanVerified => match verify_markdown_adr_human_verified(
                &raw,
                &uid,
                &parsed.body,
                parsed.raw_frontmatter_yaml.as_deref(),
                &fm,
                maintainers_opt.as_ref(),
                policy_lock_opt.as_ref(),
                &now_iso,
            ) {
                MarkdownAdrVerification::Approved {
                    verified_count,
                    required_quorum,
                } => (
                    epistemic.as_str().to_string(),
                    "ACTIVE".to_string(),
                    format!("markdown ({verified_count}/{required_quorum} sigs verified)"),
                ),
                MarkdownAdrVerification::Vetoed {
                    vetoers,
                    verified_approvers,
                    required_quorum,
                } => {
                    blocked_uids.insert(uid.clone());
                    (
                        "VETOED".to_string(),
                        "VETOED".to_string(),
                        format!(
                            "markdown (vetoed by {}; {verified_approvers}/{required_quorum} sigs)",
                            vetoers.join(", ")
                        ),
                    )
                }
                MarkdownAdrVerification::UnverifiedSolo => continue,
                MarkdownAdrVerification::Denied => {
                    blocked_uids.insert(uid);
                    continue;
                }
            },
            EpistemicStatus::Provisional => {
                blocked_uids.insert(uid);
                continue;
            }
        };
        let title = fm.title.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).unwrap_or_else(|| uid.clone());
        let effective_rev = fm
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor)
            .as_str()
            .to_string();
        out.push(PortalAdrItem {
            uid,
            title,
            body: parsed.body,
            epistemic_status: effective_epistemic,
            stage_status: effective_stage,
            reversibility: effective_rev,
            sensitivity: sens.as_str().to_string(),
            valid_from: fm.valid_from.unwrap_or_default(),
            review_horizon_days: fm.review_horizon_days.unwrap_or(180),
            source: effective_source,
        });
    }
    Ok(CollectedMarkdownAdrs {
        items: out,
        blocked_uids,
    })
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

fn collect_portal_rule_paths_recursive(
    cur_dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), (ExitCode, String)> {
    if out.len() >= MAX_PORTAL_RULE_FILES {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(cur_dir)
        .map_err(|e| usage_err(format!("read_dir `{}`: {e}", cur_dir.display())))?
    {
        entries.push(entry.map_err(|e| usage_err(e.to_string()))?.path());
    }
    entries.sort();

    for p in entries {
        if out.len() >= MAX_PORTAL_RULE_FILES {
            break;
        }
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            tamper_err(format!(
                "POLICY_TAMPER_DETECTED: lstat `{}`: {e}",
                p.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked rule path `{}`",
                p.display()
            )));
        }
        if meta.is_dir() {
            if depth < MAX_PORTAL_RULES_DEPTH {
                collect_portal_rule_paths_recursive(&p, depth + 1, out)?;
            }
        } else if meta.file_type().is_file() {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") {
                out.push(p);
            }
        }
    }
    Ok(())
}

/// Collect workspace `.cortex/rules/**/*.{yml,yaml}` recursively (`depth <= 8`, cap `<= 512`,
/// skipping symlinks, reading via `O_NOFOLLOW`), excluding `sensitivity: local_only` and
/// non-verified rules (`#38`, `#15`).
pub(super) fn collect_portal_rules_nofollow(
    ws: &Path,
) -> Result<Vec<AdminRuleItem>, (ExitCode, String)> {
    if !verify_dir_chain_nofollow(ws, &[".cortex", "rules"]).map_err(tamper_err)? {
        return Ok(Vec::new());
    }
    let rules_dir = ws.join(".cortex").join("rules");
    let mut paths = Vec::new();
    collect_portal_rule_paths_recursive(&rules_dir, 0, &mut paths)?;
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let raw = read_nofollow_utf8_with_tamper_code(&path, MAX_PORTAL_RULE_FILE_BYTES)?;
        let rel = path
            .strip_prefix(ws)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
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
            "<article class=\"card\"><h3>{} — {}</h3><p class=\"k\">{} · {} · {} · {} · {}</p><p>{}</p></article>\n",
            escape_html(&adr.uid), escape_html(&adr.title), escape_html(&adr.epistemic_status),
            escape_html(&adr.stage_status), escape_html(&adr.sensitivity),
            escape_html(&adr.source), escape_html(&adr.valid_from), escape_html(&adr.body),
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
<div class="controls"><input id="q" type="search" size="34" placeholder="Filter ADRs, axioms, rules..."><select id="st"><option value="">All Epistemic</option><option value="CONSTITUTIONAL">CONSTITUTIONAL</option><option value="HUMAN_VERIFIED">HUMAN_VERIFIED</option><option value="VETOED">VETOED</option></select></div>
<main id="app"><section id="static-summary"><h2>Decisions &amp; ADRs</h2>{fallback}</section></main>
<script id="portal-data" type="application/json">{safe_json}</script>
<script>(()=>{{const d=JSON.parse(document.getElementById("portal-data").textContent||"{{}}"),app=document.getElementById("app"),qE=document.getElementById("q"),sE=document.getElementById("st");const el=(t,tx,c)=>{{const n=document.createElement(t);if(tx!=null)n.textContent=String(tx);if(c)n.className=c;return n;}};function render(){{const q=(qE.value||"").toLowerCase(),st=sE.value||"";app.replaceChildren();const sA=el("section");sA.appendChild(el("h2","ADR Timeline ("+(d.adrs||[]).length+")"));for(const a of (d.adrs||[]).slice().sort((x,y)=>(y.valid_from||"").localeCompare(x.valid_from||""))){{if(st&&a.epistemic_status!==st)continue;if(q&&!(a.uid+" "+a.title+" "+a.body+" "+(a.source||"")).toLowerCase().includes(q))continue;const c=el("article",null,"card");c.appendChild(el("h3",a.uid+" — "+a.title));const m=el("div");m.appendChild(el("span",a.epistemic_status,a.epistemic_status==="VETOED"?"badge warn":"badge ok"));m.appendChild(el("span",a.stage_status,a.stage_status==="VETOED"?"badge warn":"badge"));m.appendChild(el("span",a.sensitivity,"badge"));if(a.source)m.appendChild(el("span",a.source,"badge"));m.appendChild(el("span",a.valid_from||"undated","k"));c.appendChild(m);c.appendChild(el("p",a.body));sA.appendChild(c);}}app.appendChild(sA);const sX=el("section");sX.appendChild(el("h2","Constitution Axioms ("+((d.constitution&&d.constitution.axioms)||[]).length+")"));for(const x of ((d.constitution&&d.constitution.axioms)||[])){{const c=el("div",null,"card");c.appendChild(el("strong",x.id+" ("+x.reversibility+")"));c.appendChild(el("p",x.statement));sX.appendChild(c);}}app.appendChild(sX);const sR=el("section");sR.appendChild(el("h2","Rules Overview ("+(d.rules||[]).length+")"));for(const r of (d.rules||[])){{const c=el("div",null,"card");c.appendChild(el("strong",r.id+" ["+r.severity+"] "));c.appendChild(el("span",r.source_path,"k"));c.appendChild(el("p",r.summary));sR.appendChild(c);}}app.appendChild(sR);const sE2=el("section");sE2.appendChild(el("h2","Supersession & Graph Links ("+(d.edges||[]).length+")"));for(const e of (d.edges||[]))sE2.appendChild(el("div",e.src_uid+" --["+e.relation+"]--> "+e.dst_uid,"card"));app.appendChild(sE2);}}qE.addEventListener("input",render);sE.addEventListener("change",render);render();}})();</script>
</body></html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::{stamp_markdown_document_with_sig, veto_markdown_document};
    use cortex_core::{compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind};
    use std::os::unix::fs::symlink;
    use std::process::Command;

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        let _ = fs::remove_file(&kp);
        let _ = fs::remove_file(kp.with_extension("pub"));
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .expect("ssh-keygen")
                .success()
        );
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pubkey)
    }

    #[test]
    fn adr_site_verifies_multisig_policy_lock_veto_and_recursive_rules() {
        let tmp = std::env::temp_dir().join(format!("cx-site-p2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules/nested/deep")).unwrap();

        let (alice_k, alice_pub) = gen_key(&tmp, "alice");
        let (bob_k, bob_pub) = gen_key(&tmp, "bob");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "\
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{alice_pub}\"

[[maintainers]]
id = \"bob-arch\"
role = \"architect\"
pubkey = \"{bob_pub}\"

[[approval_policies]]
name = \"sec-gate\"
path_globs = [\"crates/auth/**\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"architect\"]
"
            ),
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/nested/deep/nested-rule.yaml"),
            "id: nested-sec-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nseverity: error\nmessage: nested ok\n",
        )
        .unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        // 1. 1-sig OWD ADR must be excluded (below quorum 2).
        let base_adr = "---\nuid: ADR-ONE\ntitle: Single Sig Only\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nNeeds two signers.\n";
        let (one_sig, _, _) = stamp_markdown_document_with_sig(
            base_adr,
            "docs/adr/ADR-ONE.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-ONE.md"), &one_sig).unwrap();

        // 2. 2-sig OWD ADR passes quorum=2 + security role!
        let multi_raw = "---\nuid: ADR-MULTI\ntitle: Multi Sig Approved\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nEnforce mTLS.\n";
        let (m1, _, _) = stamp_markdown_document_with_sig(
            multi_raw,
            "docs/adr/ADR-MULTI.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        let (m2, _, _) = stamp_markdown_document_with_sig(
            &m1,
            "docs/adr/ADR-MULTI.md",
            "2026-11-26T10:01:00Z",
            Some("bob-arch"),
            Some(&bob_k),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-MULTI.md"), &m2).unwrap();

        // 3. Vetoed ADR renders explicitly with VETOED status (never HUMAN_VERIFIED).
        let veto_raw = "---\nuid: ADR-VETO\ntitle: Vetoed Proposal\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nWeak session cookies.\n";
        let (v1, _, _) = stamp_markdown_document_with_sig(
            veto_raw,
            "docs/adr/ADR-VETO.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&alice_k),
        )
        .unwrap();
        let (v2, _, _, _) = veto_markdown_document(
            &v1,
            "docs/adr/ADR-VETO.md",
            "2026-11-26T10:02:00Z",
            "bob-arch",
            &bob_k,
            Some("Violates session binding"),
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-VETO.md"), &v2).unwrap();

        let collected = collect_markdown_adrs_nofollow(&ws, &Constitution::default_profile())
            .expect("collect adrs");
        let adrs = &collected.items;
        assert!(!adrs.iter().any(|a| a.uid == "ADR-ONE"), "1-sig OWD ADR must be denied");
        assert!(collected.blocked_uids.contains("ADR-ONE"), "denied ADR must be tracked in blocked_uids");
        assert!(collected.blocked_uids.contains("ADR-VETO"), "vetoed ADR must be tracked in blocked_uids");
        let multi = adrs.iter().find(|a| a.uid == "ADR-MULTI").expect("multi-sig ADR included");
        assert_eq!(multi.epistemic_status, "HUMAN_VERIFIED");
        assert!(multi.source.contains("2/2 sigs verified"), "source={}", multi.source);
        let vetoed = adrs.iter().find(|a| a.uid == "ADR-VETO").expect("vetoed ADR surfaced");
        assert_eq!(vetoed.epistemic_status, "VETOED");
        assert_eq!(vetoed.stage_status, "VETOED");
        assert!(vetoed.source.contains("vetoed by bob-arch"), "source={}", vetoed.source);

        // 4. Nested `.cortex/rules/**` discovered recursively; symlinked rule fails closed (`H11`).
        let rules = collect_portal_rules_nofollow(&ws).expect("collect recursive rules");
        assert!(rules.iter().any(|r| r.id == "nested-sec-rule" && r.source_path == ".cortex/rules/nested/deep/nested-rule.yaml"));

        let outside = tmp.join("outside.yaml");
        fs::write(
            &outside,
            "id: sym-leak-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: leak\n",
        )
        .unwrap();
        symlink(&outside, ws.join(".cortex/rules/sym.yaml")).unwrap();

        assert!(
            collect_portal_rules_nofollow(&ws).is_err(),
            "H11: symlinked rule in .cortex/rules must fail closed"
        );
        assert!(
            collect_markdown_adrs_nofollow(&ws, &Constitution::default_profile()).is_err(),
            "policy.lock.json must still fail closed on symlinked rule tamper"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
