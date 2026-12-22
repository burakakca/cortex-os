//! Static ADR portal rule-pack collection, constitution loading, HTML escaping, and
//! `O_NOFOLLOW` output helpers for `cortex adr site`.

#![forbid(unsafe_code)]

use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_dir_chain_nofollow};
use cortex_admin::AdminRuleItem;
use cortex_core::Constitution;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_PORTAL_RULE_FILE_BYTES: u64 = 256 * 1024;
const MAX_PORTAL_RULES_DEPTH: usize = 8;
const MAX_PORTAL_RULE_FILES: usize = 512;

pub(super) fn tamper_err(msg: impl Into<String>) -> (ExitCode, String) {
    (
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        msg.into(),
    )
}

pub(super) fn usage_err(msg: impl Into<String>) -> (ExitCode, String) {
    (
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        msg.into(),
    )
}

pub(super) fn is_portal_visible_sensitivity(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "public" | "shareable"
    )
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
/// non-verified rules.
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
