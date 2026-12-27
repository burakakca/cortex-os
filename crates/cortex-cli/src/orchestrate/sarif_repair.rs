//! SARIF `2.1.0` Automated Repair Feedback Parser & Formatter (`orchestrate --from-sarif`).
//!
//! Guarantees:
//! 1. **Symlink & Size-Bounded Read (`O_NOFOLLOW | O_NONBLOCK`, `<= 16 MiB`):** Rejects symlinks,
//!    FIFOs/devices, and oversized SARIF logs before JSON parsing.
//! 2. **Suppression-Aware Filtering:** Skips any `runs[].results[]` entry carrying a non-empty
//!    `suppressions` array so approved/suppressed findings are never re-injected into subagent
//!    repair loops.
//! 3. **Per-Run Validated ADR Attribution & `strictly_local` Parity (`ADR-20261227-23206D`):**
//!    Resolves optional `tool.driver.rules[].properties.enforcedAdrs` strictly within each `run`,
//!    validating UIDs and repo-relative paths and sanitizing titles (stripping ASCII control and
//!    Unicode bidi/zero-width chars). Formats deterministic repair instructions suitable for
//!    `CORTEX_REPAIR_SARIF_FEEDBACK`, suppressing titles and paths to UID-only under
//!    `strictly_local` (and by default in the fail-closed 1-arg formatter).

#![forbid(unsafe_code)]

use crate::ci_check::adr_attribution::format_enforced_adrs_suffix;
use cortex_core::adr_registry::is_valid_adr_uid;
use cortex_core::fs_safe::read_to_string_nofollow;
use cortex_core::sarif::{
    SarifAdrAttribution, decode_sarif_artifact_uri_to_rel_path, is_non_violation_sarif_rule_id,
    sanitize_sarif_adr_path, sanitize_sarif_adr_title,
};
use cortex_core::yaml_rule_severity::MAX_RULE_ENFORCES_UIDS;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Maximum SARIF file size (`16 MiB`) accepted by `parse_sarif_findings_for_repair`.
pub const MAX_SARIF_REPAIR_BYTES: usize = 16 * 1024 * 1024;

/// A single actionable (non-suppressed) static analysis finding extracted from a SARIF `2.1.0` log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRepairFinding {
    pub rule_id: String,
    pub level: String,
    pub file_path: String,
    pub start_line: usize,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforced_adrs: Vec<SarifAdrAttribution>,
}

struct RunRuleDescriptorLookup {
    by_index: Vec<(Option<String>, Vec<SarifAdrAttribution>)>,
    by_id: BTreeMap<String, Vec<SarifAdrAttribution>>,
}

fn parse_descriptor_enforced_adrs(desc: &Value) -> Vec<SarifAdrAttribution> {
    let Some(arr) = desc
        .pointer("/properties/enforcedAdrs")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut seen_upper = BTreeSet::new();
    let mut out = Vec::new();
    for item in arr {
        let Some(raw_uid) = item.get("uid").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if !is_valid_adr_uid(raw_uid) {
            continue;
        }
        if !seen_upper.insert(raw_uid.to_ascii_uppercase()) {
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .and_then(sanitize_sarif_adr_title)
            .filter(|t| !t.eq_ignore_ascii_case(raw_uid));
        let path = item
            .get("path")
            .and_then(Value::as_str)
            .and_then(sanitize_sarif_adr_path);
        out.push(SarifAdrAttribution {
            uid: raw_uid.to_string(),
            title,
            path,
        });
        if out.len() >= MAX_RULE_ENFORCES_UIDS {
            break;
        }
    }
    out
}

fn build_run_rule_descriptor_lookup(run: &Value) -> RunRuleDescriptorLookup {
    let mut by_index = Vec::new();
    let mut by_id = BTreeMap::new();
    let Some(rules) = run
        .pointer("/tool/driver/rules")
        .and_then(Value::as_array)
    else {
        return RunRuleDescriptorLookup { by_index, by_id };
    };
    for desc in rules {
        let id = desc
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let adrs = parse_descriptor_enforced_adrs(desc);
        if let Some(ref id_str) = id
            && !adrs.is_empty()
        {
            by_id.entry(id_str.clone()).or_insert_with(|| adrs.clone());
        }
        by_index.push((id, adrs));
    }
    RunRuleDescriptorLookup { by_index, by_id }
}

fn resolve_result_rule_id(lookup: &RunRuleDescriptorLookup, result: &Value) -> Option<String> {
    if let Some(id) = result
        .get("ruleId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(id.to_string());
    }
    if let Some(idx_u64) = result.get("ruleIndex").and_then(Value::as_u64)
        && let Ok(idx) = usize::try_from(idx_u64)
        && let Some((Some(desc_id), _)) = lookup.by_index.get(idx)
    {
        return Some(desc_id.clone());
    }
    None
}

fn resolve_result_enforced_adrs(
    lookup: &RunRuleDescriptorLookup,
    result: &Value,
    rule_id: &str,
) -> Vec<SarifAdrAttribution> {
    if let Some(idx_u64) = result.get("ruleIndex").and_then(Value::as_u64)
        && let Ok(idx) = usize::try_from(idx_u64)
        && let Some((desc_id_opt, adrs)) = lookup.by_index.get(idx)
        && desc_id_opt.as_deref() == Some(rule_id)
    {
        return adrs.clone();
    }
    lookup.by_id.get(rule_id).cloned().unwrap_or_default()
}

fn read_sarif_regular_nofollow(path: &Path) -> Result<String, String> {
    read_to_string_nofollow(path, MAX_SARIF_REPAIR_BYTES)
        .map_err(|e| format!("failed reading SARIF file `{}`: {e}", path.display()))
}

/// Open a SARIF `2.1.0` report via `O_NOFOLLOW | O_NONBLOCK` (`<= 16 MiB`) and extract all
/// non-suppressed findings across `runs[].results[]`.
pub fn parse_sarif_findings_for_repair(path: &Path) -> Result<Vec<SarifRepairFinding>, String> {
    let raw_json = read_sarif_regular_nofollow(path)?;
    let root: Value = serde_json::from_str(&raw_json)
        .map_err(|e| format!("invalid SARIF JSON in `{}`: {e}", path.display()))?;

    let Some(runs) = root.get("runs").and_then(Value::as_array) else {
        return Err(format!(
            "invalid SARIF 2.1.0 document `{}`: missing `runs` array",
            path.display()
        ));
    };

    let mut findings = Vec::new();
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        let rule_lookup = build_run_rule_descriptor_lookup(run);
        for result in results {
            // Skip any finding that carries a non-empty `suppressions` array.
            if let Some(supps) = result.get("suppressions").and_then(Value::as_array)
                && !supps.is_empty()
            {
                continue;
            }

            let level = result
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .trim()
                .to_ascii_lowercase();
            if level == "none" || level == "pass" {
                continue;
            }

            let resolved_rule_id = resolve_result_rule_id(&rule_lookup, result);
            let rule_id = resolved_rule_id
                .as_deref()
                .unwrap_or("SARIF-RULE")
                .to_string();
            if is_non_violation_sarif_rule_id(&rule_id) {
                continue;
            }

            let message = result
                .get("message")
                .and_then(|m| {
                    m.get("text")
                        .and_then(Value::as_str)
                        .or_else(|| m.get("markdown").and_then(Value::as_str))
                        .or_else(|| m.as_str())
                })
                .map(str::trim)
                .unwrap_or("static analysis violation")
                .to_string();

            let first_loc = result
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|locs| locs.first());

            let raw_uri = first_loc
                .and_then(|loc| {
                    loc.pointer("/physicalLocation/artifactLocation/uri")
                        .and_then(Value::as_str)
                })
                .unwrap_or("");
            let file_path = decode_sarif_artifact_uri_to_rel_path(raw_uri, "unknown_artifact");

            let start_line = first_loc
                .and_then(|loc| {
                    loc.pointer("/physicalLocation/region/startLine")
                        .and_then(Value::as_u64)
                })
                .unwrap_or(1)
                .max(1) as usize;

            let enforced_adrs = resolved_rule_id
                .as_deref()
                .map(|id| resolve_result_enforced_adrs(&rule_lookup, result, id))
                .unwrap_or_default();

            findings.push(SarifRepairFinding {
                rule_id,
                level,
                file_path,
                start_line,
                message,
                enforced_adrs,
            });
        }
    }

    Ok(findings)
}

/// Format extracted [`SarifRepairFinding`] items into deterministic repair directives suitable
/// for `CORTEX_REPAIR_SARIF_FEEDBACK`. Defaults fail-closed to UID-only ADR attribution
/// (`strictly_local = true`); callers with verified non-`strictly_local` posture should use
/// [`format_sarif_repair_feedback_scoped`].
pub fn format_sarif_repair_feedback(findings: &[SarifRepairFinding]) -> String {
    format_sarif_repair_feedback_scoped(findings, true)
}

/// Format extracted [`SarifRepairFinding`] items into deterministic repair directives while
/// enforcing `strictly_local` `H12` parity (stripping ADR titles and paths to UID-only whenever
/// `strictly_local` is `true`).
pub fn format_sarif_repair_feedback_scoped(
    findings: &[SarifRepairFinding],
    strictly_local: bool,
) -> String {
    if findings.is_empty() {
        return String::new();
    }

    let mut lines = Vec::with_capacity(findings.len() + 1);
    lines.push(format!(
        "SARIF REPAIR DIRECTIVES ({} active finding(s)):",
        findings.len()
    ));
    for (idx, f) in findings.iter().enumerate() {
        let adr_suffix = format_enforced_adrs_suffix(&f.enforced_adrs, strictly_local);
        lines.push(format!(
            "{}. [{} / {}] {}:{}: {}{}",
            idx + 1,
            f.rule_id,
            f.level,
            f.file_path,
            f.start_line,
            f.message,
            adr_suffix
        ));
    }
    lines.join("\n")
}
