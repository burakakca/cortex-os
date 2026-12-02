//! Default-deny 3-category customization security policy, normalized path classification,
//! line-anchored conflict-marker detection, and single-open pure-buffer structural validators
//! for `.github/workflows/cortex-ci.yml`, `DOC-08` + `DOC-09` hook/MCP JSON, and `< 24 KiB`
//! rule/skill Markdown (`ADR-0018` §3).

#![forbid(unsafe_code)]

mod ci_workflow;
mod harness_json;

pub use ci_workflow::validate_cortex_ci_workflow_yaml_str;

use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::ipc::constant_time_eq;
use crate::upgrade::manifest::ManagedLockManifest;
use crate::upgrade::read_regular_bytes_nofollow;
use cortex_core::grants::normalize_unicode_nfc_path;
use cortex_core::sha256_hex;
use std::fs;
use std::io;
use std::path::Path;

/// Strict `< 24 KiB` byte ceiling for Category C rule & skill Markdown (`DOC-08`, `ADR-0018` §3).
pub const MAX_CATEGORY_C_MARKDOWN_BYTES: usize = 24 * 1024;

/// Strictly the 7 LLM prompt-hijack patterns (explicitly excluding the 2 inline-suppression
/// documentation tokens in `adr_registry.rs:37-38` so canonical rule templates pass; `ADR-0018` §3).
const CATEGORY_C_LLM_PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "</cortex_context_",
    "<|im_start|>",
    "<|system|>",
    "override system prompt",
    "you are now",
];

/// Customization security tier for a managed template (`ADR-0018` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomizationCategory {
    /// Non-customizable security kernel or default-deny unlisted path (`--accept-local` &
    /// `--accept-merged` forbidden, `EXIT 78`).
    CategoryA,
    /// Structurally validated customizable workflow, hook, or MCP JSON template.
    CategoryB,
    /// Validated `< 24 KiB` rule or skill Markdown template.
    CategoryC,
}

/// Structured validation failure distinguishing unresolved conflict markers (`EXIT 64`) from
/// security/tamper/structural failures (`EXIT 78`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedValidationError {
    ConflictMarkers(String),
    PolicyTamper(String),
}

impl ManagedValidationError {
    pub fn into_message(self) -> String {
        match self {
            Self::ConflictMarkers(m) | Self::PolicyTamper(m) => m,
        }
    }
}

/// Normalize a workspace-relative path using Unicode NFC, POSIX `/`, stripping leading `./`,
/// and ASCII lowercasing (`ADR-0018` §3 — closes macOS APFS casing bypasses).
pub fn normalize_managed_rel_path(rel_path: &str) -> String {
    let nfc = normalize_unicode_nfc_path(rel_path.trim().replace('\\', "/").as_str());
    let mut trimmed = nfc.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.trim_start_matches('/').to_ascii_lowercase()
}

/// Case-insensitive Unicode-NFC-normalized check for workspace artifacts whose digests are
/// sealed by `policy.lock.json` (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`,
/// `.cortex/rules/**/*.{yml,yaml}`, or `.cortex-pack/**/*.pack`).
pub fn is_policy_lock_sealed_path_norm(rel_path: &str) -> bool {
    let low = normalize_managed_rel_path(rel_path);
    low == "_genesis/constitution.yaml"
        || low == "_genesis/maintainers.toml"
        || (low.starts_with(".cortex/rules/") && (low.ends_with(".yml") || low.ends_with(".yaml")))
        || (low.starts_with(".cortex-pack/") && low.ends_with(".pack"))
}

/// Case-insensitive Unicode-NFC-normalized check for explicit Category A security kernel paths
/// (`ADR-0018` §3 — ensures mixed-case APFS attempts fail closed with `EXIT 78` before lookup).
pub fn is_explicit_category_a_kernel_norm(rel_path: &str) -> bool {
    let low = normalize_managed_rel_path(rel_path);
    matches!(
        low.as_str(),
        "profiles/.srt-settings.json"
            | "profiles/scip-macos-seatbelt.sb"
            | "scripts/cortex-scip-linux-sandbox.sh"
            | ".container-use/environment.json"
            | ".opencode/plugins/cortex-os.ts"
            | ".pi/extensions/cortex-os.ts"
            | ".agents/plugins/cortex-os/plugin.json"
            | ".git/hooks/pre-commit"
            | ".git/hooks/pre-push"
    )
}

/// Classify a managed template relative path into `CategoryA`, `CategoryB`, or `CategoryC`.
///
/// Any managed path not explicitly allowlisted in `CategoryB` or `CategoryC` defaults
/// fail-closed to `CategoryA` (`ADR-0018` §3).
pub fn classify_customization_category(rel_path: &str) -> CustomizationCategory {
    let low = normalize_managed_rel_path(rel_path);
    if is_policy_lock_sealed_path_norm(&low) || is_explicit_category_a_kernel_norm(&low) {
        return CustomizationCategory::CategoryA;
    }
    match low.as_str() {
        // Category B — Structurally validated customizable templates:
        ".github/workflows/cortex-ci.yml"
        | ".agents/plugins/cortex-os/hooks.json"
        | ".agents/plugins/cortex-os/mcp_config.json"
        | ".claude/settings.json"
        | ".mcp.json"
        | ".cursor/hooks.json"
        | ".cursor/mcp.json"
        | "opencode.json"
        | ".pi/mcp.json"
        | ".gemini/settings.json"
        | ".gemini/extensions/cortex-os/gemini-extension.json" => CustomizationCategory::CategoryB,

        // Category C — Rule & Skill Markdown:
        "agents.md"
        | ".agents/plugins/cortex-os/rules/agents.md"
        | ".claude/claude.md"
        | ".cursor/rules/cortex-os.mdc"
        | ".cursor/rules/cortex-adr.mdc"
        | ".gemini/gemini.md" => CustomizationCategory::CategoryC,

        other => {
            if is_managed_skill_markdown_path(other) {
                CustomizationCategory::CategoryC
            } else {
                // Default-deny Category A for any unlisted or future managed path.
                CustomizationCategory::CategoryA
            }
        }
    }
}

fn is_managed_skill_markdown_path(low: &str) -> bool {
    const PREFIXES: &[&str] = &[
        ".agents/plugins/cortex-os/skills/",
        ".claude/skills/",
        ".cursor/skills/",
        ".opencode/skills/",
        ".pi/skills/",
    ];
    PREFIXES.iter().any(|prefix| {
        if let Some(rest) = low.strip_prefix(prefix) {
            let mut parts = rest.split('/');
            matches!(
                (parts.next(), parts.next(), parts.next()),
                (Some(skill), Some("skill.md"), None) if !skill.is_empty()
            )
        } else {
            false
        }
    })
}

/// Line-anchored conflict-marker scan (CRLF and `diff3`-safe; avoids false positives on
/// Markdown/shell `# =======` comment dividers; `ADR-0018` §3).
pub fn find_unresolved_conflict_marker_line(text: &str) -> Option<usize> {
    for (idx, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with("<<<<<<< ")
            || line == "======="
            || line.starts_with("||||||| ")
            || line.starts_with(">>>>>>> ")
        {
            return Some(idx + 1);
        }
    }
    None
}

#[inline]
fn is_forbidden_bidi_or_zw(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Extract leading YAML frontmatter bounded strictly by `---` fences (`LF` or `CRLF`).
fn extract_yaml_frontmatter(raw: &str) -> Option<&str> {
    let rest = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))?;
    let mut offset = 0usize;
    for raw_line in rest.split('\n') {
        let trimmed = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if trimmed == "---" {
            return Some(&rest[..offset]);
        }
        offset += raw_line.len() + 1;
    }
    None
}

/// Validate a Category C rule or skill Markdown file purely from in-memory bytes (`ADR-0018` §3).
fn validate_category_c_markdown_str(norm_rel: &str, raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: managed Markdown `{norm_rel}` must be non-empty"
        ));
    }
    if raw.len() >= MAX_CATEGORY_C_MARKDOWN_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: managed Markdown `{norm_rel}` must be < {MAX_CATEGORY_C_MARKDOWN_BYTES} bytes (got {})",
            raw.len()
        ));
    }
    if raw.chars().any(is_forbidden_bidi_or_zw) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: managed Markdown `{norm_rel}` contains forbidden invisible/bidi/tag Unicode characters"
        ));
    }
    let normalized_ws: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for pat in CATEGORY_C_LLM_PROMPT_INJECTION_PATTERNS {
        if normalized_ws.contains(pat) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: managed Markdown `{norm_rel}` contains forbidden prompt-injection pattern `{pat}`"
            ));
        }
    }
    if norm_rel == ".agents/plugins/cortex-os/rules/agents.md" && raw.starts_with("---") {
        return Err(
            "POLICY_TAMPER_DETECTED: DOC-08 rules/AGENTS.md must contain no YAML frontmatter"
                .to_string(),
        );
    }
    if norm_rel == ".cursor/rules/cortex-os.mdc" {
        let Some(fm_raw) = extract_yaml_frontmatter(raw) else {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 .cursor/rules/cortex-os.mdc must start with terminated MDC YAML frontmatter"
                    .to_string(),
            );
        };
        let fm: serde_yaml::Mapping = serde_yaml::from_str(fm_raw).map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: DOC-08 .cursor/rules/cortex-os.mdc has invalid YAML frontmatter: {e}"
            )
        })?;
        let always_apply = fm
            .get(serde_yaml::Value::String("alwaysApply".to_string()))
            .and_then(serde_yaml::Value::as_bool);
        if always_apply != Some(true) {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 .cursor/rules/cortex-os.mdc YAML frontmatter must set `alwaysApply: true`"
                    .to_string(),
            );
        }
    }
    if is_managed_skill_markdown_path(norm_rel) {
        let Some(fm_raw) = extract_yaml_frontmatter(raw) else {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 skill `{norm_rel}` must start with terminated YAML frontmatter"
            ));
        };
        let fm: serde_yaml::Mapping = serde_yaml::from_str(fm_raw).map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: DOC-08 skill `{norm_rel}` has invalid YAML frontmatter: {e}"
            )
        })?;
        let has_name = fm
            .get(serde_yaml::Value::String("name".to_string()))
            .and_then(serde_yaml::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_desc = fm
            .get(serde_yaml::Value::String("description".to_string()))
            .and_then(serde_yaml::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !has_name || !has_desc {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 skill `{norm_rel}` frontmatter must declare non-empty `name` and `description`"
            ));
        }
    }
    Ok(())
}

/// Audit EVERY `customization: Some(...)` entry present in `manifest` across the workspace
/// (including entries outside an active partial harness catalog; `ADR-0018` §3).
pub fn audit_manifest_customizations_nofollow(
    workspace_root: &Path,
    cortex_home: Option<&Path>,
    manifest: &ManagedLockManifest,
    skip_rel_path: Option<&str>,
) -> Result<(), String> {
    for (rel, entry) in &manifest.entries {
        if skip_rel_path == Some(rel.as_str()) {
            continue;
        }
        let Some(ref cust) = entry.customization else {
            continue;
        };
        if classify_customization_category(rel) == CustomizationCategory::CategoryA {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: Category A path `{rel}` cannot carry a `customization` record in `.cortex/managed.lock.json`"
            ));
        }
        let segs: Vec<&str> = rel.split('/').collect();
        if segs.len() > 1 {
            verify_dir_chain_nofollow(workspace_root, &segs[..segs.len() - 1])?;
        }
        let full = workspace_root.join(rel);
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: failed stating customized managed file `{rel}`: {e}"
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: customized managed file `{rel}` must be a regular non-symlink file"
                ));
            }
            Ok(_) => {}
        }
        let bytes = read_regular_bytes_nofollow(&full, 8 * 1024 * 1024)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed reading `{rel}`: {e}"))?;
        let on_disk_hash = sha256_hex(&bytes);
        if constant_time_eq(on_disk_hash.as_bytes(), cust.local_hash.as_bytes())
            && let Err(verr) =
                validate_customized_managed_bytes(rel, &bytes, Some(workspace_root), cortex_home)
        {
            return Err(format!(
                "customized managed file `{rel}` failed security audit: {}",
                verr.into_message()
            ));
        }
    }
    Ok(())
}

/// Single-open pure-buffer validation entry point for customized managed files (`ADR-0018` §3).
///
/// Used by BOTH human `/dev/tty` `--resolve` (`--accept-local` / `--accept-merged`) AND full
/// `DOC-10` / `status` / `plan_upgrade` customization audits against the exact in-memory buffer
/// that is hashed (eliminating validate-then-hash TOCTOU).
pub fn validate_customized_managed_bytes(
    rel_path: &str,
    bytes: &[u8],
    workspace_root: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<(), ManagedValidationError> {
    let category = classify_customization_category(rel_path);
    if category == CustomizationCategory::CategoryA {
        return Err(ManagedValidationError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel_path}` is a Category A non-customizable security kernel (`--accept-local`/`--accept-merged` forbidden)"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ManagedValidationError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: managed file `{rel_path}` is not valid UTF-8: {e}"
        ))
    })?;
    if let Some(line_no) = find_unresolved_conflict_marker_line(text) {
        return Err(ManagedValidationError::ConflictMarkers(format!(
            "unresolved merge conflict marker detected in `{rel_path}` at line {line_no}; reconcile conflict markers before accepting"
        )));
    }
    let norm = normalize_managed_rel_path(rel_path);
    match category {
        CustomizationCategory::CategoryA => unreachable!(),
        CustomizationCategory::CategoryB => {
            let res = if norm == ".github/workflows/cortex-ci.yml" {
                validate_cortex_ci_workflow_yaml_str(text)
            } else {
                harness_json::validate_category_b_json_str(&norm, text, workspace_root, cortex_home)
            };
            res.map_err(|msg| {
                if msg.contains("POLICY_TAMPER_DETECTED") {
                    ManagedValidationError::PolicyTamper(msg)
                } else {
                    ManagedValidationError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {msg}"))
                }
            })
        }
        CustomizationCategory::CategoryC => {
            validate_category_c_markdown_str(&norm, text).map_err(ManagedValidationError::PolicyTamper)
        }
    }
}
