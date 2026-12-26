//! Static ADR portal rule-pack collection, constitution loading, HTML escaping, and
//! `O_NOFOLLOW` output helpers for `cortex adr site`.

#![forbid(unsafe_code)]

use crate::commands::common::read_nofollow_utf8_with_tamper_code;
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_dir_chain_nofollow};
use cortex_admin::AdminRuleItem;
use cortex_core::yaml_rule_severity::{
    RuleInventoryError, scan_workspace_rule_inventory_nofollow_current_euid,
};
use cortex_core::{Constitution, PolicyLockfile};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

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

/// Collect workspace `.cortex/rules/**/*.{yml,yaml}` recursively (`depth <= 8`, cap `<= 512`,
/// `O_NOFOLLOW` + EUID checks), excluding `sensitivity: local_only` and non-verified rules
/// (`H12`/`H8`), resolving severities via `effective_yaml_rule_severity` + `policy.lock.json`.
pub(super) fn collect_portal_rules_nofollow(
    ws: &Path,
    policy_lock_opt: Option<&PolicyLockfile>,
) -> Result<Vec<AdminRuleItem>, (ExitCode, String)> {
    let items = scan_workspace_rule_inventory_nofollow_current_euid(ws, false, policy_lock_opt)
        .map_err(|err| match err {
            RuleInventoryError::Tamper(msg) | RuleInventoryError::LimitExceeded(msg) => {
                tamper_err(msg)
            }
            RuleInventoryError::SandboxRestricted => {
                usage_err("OS sandbox denied access to `.cortex/rules`")
            }
            RuleInventoryError::Io(msg) => usage_err(msg),
        })?;
    Ok(items
        .into_iter()
        .map(|r| AdminRuleItem {
            id: r.id,
            kind: r.kind,
            severity: r.severity,
            source_path: r.source_path,
            summary: r.summary,
            enforces: r.enforces,
        })
        .collect())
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
