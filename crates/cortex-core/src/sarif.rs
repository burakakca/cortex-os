//! OASIS SARIF `2.1.0` Report Builder for `Tier 1` (`ast-grep` + Route-Guard) and `Tier 2`
//! (`scip_path_assertion` Multi-Hop `codeFlows`) (`AC-05.1`, `AC-05.2`).
//!
//! Produces deterministic, schema-compliant SARIF `2.1.0` JSON ready for
//! `github/codeql-action/upload-sarif@v4`:
//! - RFC 3986 relative POSIX `artifactLocation.uri` (never leading `/`, `..`, raw `<...>`
//!   sentinels, or unescaped `%`, space, `#`, `?`).
//! - 1-based `region` coordinates (`startLine >= 1`, `endLine >= startLine`), omitting columns
//!   on file/line-only findings so GitHub Code Scanning highlights the full line.
//! - Deduplicated `tool.driver.rules` descriptors with `name`, `shortDescription` (`<= 1024`
//!   chars), `fullDescription`, `help` (`text` + `markdown`), `helpUri`, and deterministic
//!   `ruleIndex` mapping.
//! - `codeFlows[].threadFlows[].locations[]` encoding multi-hop SCIP reachability witnesses.
//! - Deterministic line-shift-tolerant BLAKE3 `partialFingerprints["cortex/v1"]` (never
//!   colliding with GitHub's reserved `primaryLocationLineHash` key).
//! - Refactor telemetry (`MovedSymbolCandidate`) stays in CLI stderr & `--json` reports rather
//!   than SARIF `results[]` so benign module splits do not open Code Scanning alerts.

#![forbid(unsafe_code)]

mod adr_help;
mod rule_help;
mod uri;

pub use adr_help::{
    MAX_SARIF_ADR_PATH_CHARS, MAX_SARIF_ADR_TITLE_CHARS, SarifAdrAttribution,
    SarifReportingDescriptorProperties, escape_sarif_markdown_text, normalize_enforced_adrs,
    sanitize_sarif_adr_path, sanitize_sarif_adr_title,
};
pub use rule_help::{
    SarifRuleMetadata, apply_rule_adr_attributions_to_metadata,
    collect_tier1_sarif_rule_metadata, collect_tier2_sarif_rule_metadata,
};
pub use uri::{decode_sarif_artifact_uri_to_rel_path, normalize_sarif_artifact_uri};

use crate::CORTEX_VERSION;
use crate::ast_synthesis::AstRuleViolation;
use crate::ci_ast_diff::MovedSymbolCandidate;
use crate::scip_assertion::{ScipAssertionViolation, ScipAssertionViolationKind};
use rule_help::{
    Tier2ConstraintMode, build_tier1_rule_descriptor, build_tier2_rule_descriptor,
    builtin_rule_descriptor,
};
use uri::{
    FingerprintRegistry, make_line_only_region, make_valid_region, try_normalize_sarif_artifact_uri,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const CORTEX_INFORMATION_URI: &str =
    "https://github.com/burakakca/cortex-os/blob/main/docs/integrations-and-isolation.md";
pub const CORTEX_SARIF_FINGERPRINT_KEY: &str = "cortex/v1";
pub const MAX_SARIF_SHORT_DESCRIPTION_CHARS: usize = 1024;
pub const MOVED_SYMBOL_SARIF_RULE_ID: &str = "CORTEX-MOVED-SYMBOL-CANDIDATE";
pub const CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID: &str = "CORTEX-CUSTOM-TIER2A-AUDIT";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifReportingDescriptor {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(
        rename = "fullDescription",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub full_description: Option<SarifMessage>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub help: Option<SarifMultiformatMessage>,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none", default)]
    pub help_uri: Option<String>,
    #[serde(
        rename = "defaultConfiguration",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub default_configuration: Option<SarifReportingConfiguration>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub properties: Option<SarifReportingDescriptorProperties>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifReportingConfiguration {
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMultiformatMessage {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub markdown: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    #[serde(rename = "ruleIndex", skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "codeFlows", skip_serializing_if = "Vec::is_empty", default)]
    pub code_flows: Vec<SarifCodeFlow>,
    #[serde(
        rename = "partialFingerprints",
        skip_serializing_if = "BTreeMap::is_empty",
        default
    )]
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<SarifMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: usize,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none", default)]
    pub start_column: Option<usize>,
    #[serde(rename = "endLine")]
    pub end_line: usize,
    #[serde(rename = "endColumn", skip_serializing_if = "Option::is_none", default)]
    pub end_column: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifCodeFlow {
    #[serde(rename = "threadFlows")]
    pub thread_flows: Vec<SarifThreadFlow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifThreadFlow {
    pub locations: Vec<SarifThreadFlowLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifThreadFlowLocation {
    pub location: SarifLocation,
}

/// Return `true` for informational audit or refactor-telemetry rule IDs that should be
/// skipped by automated repair loops and rule-candidate feedback ingestion.
pub fn is_non_violation_sarif_rule_id(rule_id: &str) -> bool {
    matches!(
        rule_id.trim(),
        CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID | MOVED_SYMBOL_SARIF_RULE_ID
    )
}

/// Normalize policy severity strings (`"block"`, `"error"`, `"warning"`, `"info"`, etc.)
/// to the SARIF `2.1.0` `level` enum (`"error" | "warning" | "note"`).
pub fn normalize_sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "block" | "deny" | "error" | "critical" | "high" => "error",
        "warn" | "warning" | "medium" => "warning",
        _ => "note",
    }
}

fn sarif_level_rank(level: &str) -> u8 {
    match level {
        "error" => 3,
        "warning" => 2,
        _ => 1,
    }
}

fn promote_descriptor_level(desc: &mut SarifReportingDescriptor, level: &str) {
    let cur = desc
        .default_configuration
        .as_ref()
        .map(|c| c.level.as_str())
        .unwrap_or("note");
    if sarif_level_rank(level) > sarif_level_rank(cur) {
        desc.default_configuration = Some(SarifReportingConfiguration {
            level: level.to_string(),
        });
    }
}

#[derive(Default)]
struct RuleRegistry {
    index_by_id: BTreeMap<String, usize>,
    tier2_modes: BTreeMap<String, Tier2ConstraintMode>,
    descriptors: Vec<SarifReportingDescriptor>,
}

impl RuleRegistry {
    fn register_with(
        &mut self,
        rule_id: &str,
        level: &str,
        build: impl FnOnce() -> SarifReportingDescriptor,
    ) -> usize {
        if let Some(&idx) = self.index_by_id.get(rule_id) {
            promote_descriptor_level(&mut self.descriptors[idx], level);
            return idx;
        }
        let idx = self.descriptors.len();
        self.index_by_id.insert(rule_id.to_string(), idx);
        self.descriptors.push(build());
        idx
    }

    fn register_tier2(
        &mut self,
        rule_id: &str,
        kind: ScipAssertionViolationKind,
        level: &str,
        meta: Option<&SarifRuleMetadata>,
    ) -> usize {
        let meta_mode = meta.and_then(|m| {
            (!m.must_reach_any_globs.is_empty() || !m.must_not_reach_globs.is_empty()).then(|| {
                Tier2ConstraintMode::from_flags(
                    !m.must_reach_any_globs.is_empty(),
                    !m.must_not_reach_globs.is_empty(),
                )
            })
        });
        let kind_mode = Tier2ConstraintMode::from_kind(kind);
        let desired_mode = match meta_mode {
            Some(Tier2ConstraintMode::Both) => Tier2ConstraintMode::Both,
            Some(mm) if mm != kind_mode => Tier2ConstraintMode::Both,
            _ => kind_mode,
        };
        if let Some(&idx) = self.index_by_id.get(rule_id) {
            promote_descriptor_level(&mut self.descriptors[idx], level);
            let prev_mode = self.tier2_modes.get(rule_id).copied();
            if prev_mode.is_some_and(|pm| pm != desired_mode && pm != Tier2ConstraintMode::Both) {
                let effective_level = self.descriptors[idx]
                    .default_configuration
                    .as_ref()
                    .map(|c| c.level.as_str())
                    .unwrap_or(level)
                    .to_string();
                self.tier2_modes
                    .insert(rule_id.to_string(), Tier2ConstraintMode::Both);
                self.descriptors[idx] = build_tier2_rule_descriptor(
                    rule_id,
                    Tier2ConstraintMode::Both,
                    &effective_level,
                    meta,
                );
            }
            return idx;
        }
        let idx = self.descriptors.len();
        self.index_by_id.insert(rule_id.to_string(), idx);
        self.tier2_modes.insert(rule_id.to_string(), desired_mode);
        self.descriptors
            .push(build_tier2_rule_descriptor(rule_id, desired_mode, level, meta));
        idx
    }
}

fn push_tier1_entries(
    registry: &mut RuleRegistry,
    fingerprints: &mut FingerprintRegistry,
    results: &mut Vec<SarifResult>,
    violations: &[AstRuleViolation],
    rule_metadata: &BTreeMap<String, SarifRuleMetadata>,
) {
    for v in violations {
        let level = normalize_sarif_level(&v.severity);
        let meta = rule_metadata.get(&v.rule_id);
        let rule_idx = registry.register_with(&v.rule_id, level, || {
            build_tier1_rule_descriptor(&v.rule_id, &v.message, level, meta)
        });
        let uri = normalize_sarif_artifact_uri(&v.file_path, "unknown_file");
        let region = make_valid_region(v.start_line, v.start_col, v.end_line, v.end_col);
        let fp = fingerprints.next_fingerprint(
            &v.rule_id,
            &uri,
            v.enclosing_function.as_deref(),
            &v.matched_snippet,
        );

        results.push(SarifResult {
            rule_id: v.rule_id.clone(),
            rule_index: Some(rule_idx),
            level: level.to_string(),
            message: SarifMessage {
                text: v.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri },
                    region,
                },
                message: v.enclosing_function.as_ref().map(|fn_name| SarifMessage {
                    text: format!("Enclosing symbol: `{fn_name}`"),
                }),
            }],
            code_flows: Vec::new(),
            partial_fingerprints: fp,
        });
    }
}

fn push_tier2_entries(
    registry: &mut RuleRegistry,
    fingerprints: &mut FingerprintRegistry,
    results: &mut Vec<SarifResult>,
    violations: &[ScipAssertionViolation],
    rule_metadata: &BTreeMap<String, SarifRuleMetadata>,
) {
    for v in violations {
        let level = normalize_sarif_level(&v.severity);
        let meta = rule_metadata.get(&v.rule_id);
        let rule_idx = registry.register_tier2(&v.rule_id, v.kind, level, meta);
        let ep_uri = normalize_sarif_artifact_uri(&v.entrypoint_file, "unknown_entrypoint");
        let ep_region = make_line_only_region(v.entrypoint_line, v.entrypoint_line);

        let mut code_flows = Vec::new();
        if !v.witness_path.is_empty() {
            let tf_locs: Vec<SarifThreadFlowLocation> = v
                .witness_path
                .iter()
                .map(|step| {
                    let step_uri = try_normalize_sarif_artifact_uri(&step.file_path)
                        .unwrap_or_else(|| ep_uri.clone());
                    let step_region = make_line_only_region(step.line, step.line);
                    SarifThreadFlowLocation {
                        location: SarifLocation {
                            physical_location: SarifPhysicalLocation {
                                artifact_location: SarifArtifactLocation { uri: step_uri },
                                region: step_region,
                            },
                            message: Some(SarifMessage {
                                text: format!(
                                    "hop {} via {}: `{}` (`{}`)",
                                    step.hop, step.via_rel_kind, step.display_name, step.symbol
                                ),
                            }),
                        },
                    }
                })
                .collect();
            code_flows.push(SarifCodeFlow {
                thread_flows: vec![SarifThreadFlow { locations: tf_locs }],
            });
        }

        let kind_scope = match v.kind {
            ScipAssertionViolationKind::MissingMustReachAny => "MissingMustReachAny",
            ScipAssertionViolationKind::ReachedForbiddenSink => "ReachedForbiddenSink",
        };
        let fp = fingerprints.next_fingerprint(
            &v.rule_id,
            &ep_uri,
            Some(kind_scope),
            &v.entrypoint_symbol,
        );

        results.push(SarifResult {
            rule_id: v.rule_id.clone(),
            rule_index: Some(rule_idx),
            level: level.to_string(),
            message: SarifMessage {
                text: v.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: ep_uri },
                    region: ep_region,
                },
                message: Some(SarifMessage {
                    text: format!("Entrypoint: `{}`", v.entrypoint_symbol),
                }),
            }],
            code_flows,
            partial_fingerprints: fp,
        });
    }
}

fn push_custom_tier2a_audit_entries(
    registry: &mut RuleRegistry,
    fingerprints: &mut FingerprintRegistry,
    results: &mut Vec<SarifResult>,
    custom_tier2a_audit_paths: &[String],
) {
    for raw_path in custom_tier2a_audit_paths {
        let rule_idx = registry.register_with(CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, "note", || {
            builtin_rule_descriptor(CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, "note")
                .expect("built-in custom Tier-2A audit descriptor")
        });
        let uri = normalize_sarif_artifact_uri(raw_path, "unknown_file");
        let region = make_line_only_region(1, 1);
        let fp = fingerprints.next_fingerprint(CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, &uri, None, &uri);
        results.push(SarifResult {
            rule_id: CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID.to_string(),
            rule_index: Some(rule_idx),
            level: "note".to_string(),
            message: SarifMessage {
                text: format!(
                    "Custom Tier-2A protected path `{uri}` modified (policy.lock.json audit note)"
                ),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri },
                    region,
                },
                message: None,
            }],
            code_flows: Vec::new(),
            partial_fingerprints: fp,
        });
    }
}

/// Build a SARIF `2.1.0` report for `Tier 1` (`ast-grep` policy violations and route-guard
/// removals). Refactor telemetry (`_moved_warnings`) is intentionally excluded from SARIF
/// `results[]` and kept in CLI stderr & `--json` reports.
pub fn build_tier1_sarif_log(
    tool_name: &str,
    violations: &[AstRuleViolation],
    _moved_warnings: &[MovedSymbolCandidate],
) -> SarifLog {
    build_combined_sarif_log_with_metadata(tool_name, violations, &[], &[], &[], &BTreeMap::new())
}

/// Build a SARIF `2.1.0` report for `Tier 1` findings plus `CORTEX-CUSTOM-TIER2A-AUDIT` (`level = "note"`)
/// entries for custom `protected_paths_tier2a` touches (`ADR-0011` §3).
pub fn build_tier1_sarif_log_with_audit(
    tool_name: &str,
    violations: &[AstRuleViolation],
    _moved_warnings: &[MovedSymbolCandidate],
    custom_tier2a_audit_paths: &[String],
) -> SarifLog {
    build_combined_sarif_log_with_metadata(
        tool_name,
        violations,
        &[],
        &[],
        custom_tier2a_audit_paths,
        &BTreeMap::new(),
    )
}

/// Build a SARIF `2.1.0` report for `Tier 2` (`scip_path_assertion` multi-hop SCIP violations
/// with `codeFlows` witness traces).
pub fn build_tier2_sarif_log(tool_name: &str, violations: &[ScipAssertionViolation]) -> SarifLog {
    build_combined_sarif_log_with_metadata(tool_name, &[], &[], violations, &[], &BTreeMap::new())
}

/// Build a unified SARIF `2.1.0` report combining `Tier 1` and `Tier 2` findings into a single run.
pub fn build_combined_sarif_log(
    tool_name: &str,
    tier1_violations: &[AstRuleViolation],
    _moved_warnings: &[MovedSymbolCandidate],
    tier2_violations: &[ScipAssertionViolation],
) -> SarifLog {
    build_combined_sarif_log_with_metadata(
        tool_name,
        tier1_violations,
        &[],
        tier2_violations,
        &[],
        &BTreeMap::new(),
    )
}

/// Build a unified SARIF `2.1.0` report combining `Tier 1`, `Tier 2`, and `CORTEX-CUSTOM-TIER2A-AUDIT`
/// (`level = "note"`) entries into a single run (`ADR-0011` §3).
pub fn build_combined_sarif_log_with_audit(
    tool_name: &str,
    tier1_violations: &[AstRuleViolation],
    _moved_warnings: &[MovedSymbolCandidate],
    tier2_violations: &[ScipAssertionViolation],
    custom_tier2a_audit_paths: &[String],
) -> SarifLog {
    build_combined_sarif_log_with_metadata(
        tool_name,
        tier1_violations,
        &[],
        tier2_violations,
        custom_tier2a_audit_paths,
        &BTreeMap::new(),
    )
}

/// Build a unified SARIF `2.1.0` report enriched with optional YAML rule metadata (`note`,
/// `url`, and `scip_path_assertion` contract messages).
pub fn build_combined_sarif_log_with_metadata(
    tool_name: &str,
    tier1_violations: &[AstRuleViolation],
    _moved_warnings: &[MovedSymbolCandidate],
    tier2_violations: &[ScipAssertionViolation],
    custom_tier2a_audit_paths: &[String],
    rule_metadata: &BTreeMap<String, SarifRuleMetadata>,
) -> SarifLog {
    let mut registry = RuleRegistry::default();
    let mut fingerprints = FingerprintRegistry::default();
    let mut results = Vec::with_capacity(
        tier1_violations.len() + tier2_violations.len() + custom_tier2a_audit_paths.len(),
    );

    push_tier1_entries(
        &mut registry,
        &mut fingerprints,
        &mut results,
        tier1_violations,
        rule_metadata,
    );
    push_tier2_entries(
        &mut registry,
        &mut fingerprints,
        &mut results,
        tier2_violations,
        rule_metadata,
    );
    push_custom_tier2a_audit_entries(
        &mut registry,
        &mut fingerprints,
        &mut results,
        custom_tier2a_audit_paths,
    );

    SarifLog {
        schema: SARIF_SCHEMA_URI.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: if tool_name.trim().is_empty() {
                        "cortex-ci-check".to_string()
                    } else {
                        tool_name.trim().to_string()
                    },
                    version: CORTEX_VERSION.to_string(),
                    information_uri: CORTEX_INFORMATION_URI.to_string(),
                    rules: registry.descriptors,
                },
            },
            results,
        }],
    }
}

/// Render a [`SarifLog`] as pretty-printed UTF-8 JSON with a trailing newline.
pub fn render_sarif_json_pretty(log: &SarifLog) -> Result<String, serde_json::Error> {
    let mut s = serde_json::to_string_pretty(log)?;
    s.push('\n');
    Ok(s)
}

/// Write a [`SarifLog`] to `path` via `O_NOFOLLOW` (refusing symlink output targets and syncing).
pub fn write_sarif_file_nofollow(path: &Path, log: &SarifLog) -> io::Result<()> {
    let payload = render_sarif_json_pretty(log)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(path)?;
    f.write_all(payload.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast_synthesis::load_ast_rules_from_yaml_str;
    use crate::scip_assertion::{ScipEntrypointSelector, ScipHopStep, ScipPathAssertionRule, ScipSymbolSelector};

    #[test]
    fn sarif_uri_normalizes_sentinels_dotdot_and_rfc3986_percent_encoding() {
        assert_eq!(
            normalize_sarif_artifact_uri("<route-fanout>", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("<external>", "<route-fanout>"),
            "unknown_artifact"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("./a/b/../c.rs", "unknown_file"),
            "a/c.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("../../etc/passwd", "unknown_file"),
            "etc/passwd"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("../..", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("../..", ""),
            "unknown_artifact"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("src/my file#1?v=2%done.rs", "unknown_file"),
            "src/my%20file%231%3Fv=2%25done.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("C:\\repo\\src\\a.rs", "unknown_file"),
            "C%3A/repo/src/a.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("src/eski_kullanıcı.ts", "unknown_file"),
            "src/eski_kullan%C4%B1c%C4%B1.ts"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path(
                "src/my%20file%231%3Fv=2%25done.rs",
                "unknown_artifact"
            ),
            "src/my file#1?v=2%done.rs"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("a/b/../c.rs", "unknown_artifact"),
            "a/c.rs"
        );
    }

    #[test]
    fn sarif_omits_moved_symbols_uses_cortex_v1_fingerprint_and_populates_rule_help() {
        let moved = MovedSymbolCandidate {
            base_file: "src/old.rs".to_string(),
            base_symbol: "alpha".to_string(),
            base_start_line: 10,
            base_end_line: 25,
            head_file: "src/new.rs".to_string(),
            head_symbol: "alpha".to_string(),
            head_start_line: 5,
            head_end_line: 20,
            jaccard: 1.0,
            normalized_tokens: 40,
            warning_message: "[MOVED_SYMBOL_CANDIDATE] `alpha` (src/old.rs) -> `alpha` (src/new.rs)".to_string(),
        };
        let moved_only_log = build_tier1_sarif_log("cortex-ci-tier1", &[], &[moved]);
        assert!(
            moved_only_log.runs[0].results.is_empty(),
            "moved symbol telemetry must never emit SARIF results"
        );
        assert!(moved_only_log.runs[0].tool.driver.rules.is_empty());

        let yaml_rules = load_ast_rules_from_yaml_str(
            "id: no-raw-sql\nlanguage: TypeScript\nseverity: error\nmessage: Raw SQL queries are forbidden\nnote: Use parameterized query builders instead.\nurl: https://example.com/rules/no-raw-sql\nrule:\n  pattern: rawSqlQuery($$$ARGS)\n",
            "no-raw-sql.yml",
        )
        .expect("compile ast rule");
        let scip_rules = vec![ScipPathAssertionRule {
            id: "api-must-auth".to_string(),
            rule_type: "scip_path_assertion".to_string(),
            severity: "error".to_string(),
            message: Some("API handlers must pass through auth middleware".to_string()),
            entrypoints: vec![ScipEntrypointSelector {
                file_glob: "src/api/**".to_string(),
                pattern: None,
                symbol_glob: None,
            }],
            must_reach_any: vec![ScipSymbolSelector {
                symbol_glob: "*requireAuth*".to_string(),
            }],
            must_not_reach: Vec::new(),
            follow_implementations: true,
            max_hops: 4,
            edge_kinds: Vec::new(),
            enforces: Vec::new(),
        }];

        let mut meta = collect_tier1_sarif_rule_metadata(&yaml_rules);
        meta.extend(collect_tier2_sarif_rule_metadata(&scip_rules));

        let t1_viols = vec![
            AstRuleViolation {
                rule_id: "no-raw-sql".to_string(),
                severity: "error".to_string(),
                message: "Raw SQL queries are forbidden".to_string(),
                file_path: "src/db/orders.ts".to_string(),
                start_line: 14,
                start_col: 12,
                end_line: 14,
                end_col: 30,
                matched_snippet: "rawSqlQuery(q)".to_string(),
                enclosing_function: Some("fetchOrders".to_string()),
            },
            AstRuleViolation {
                rule_id: "route-auth-guard-removed".to_string(),
                severity: "error".to_string(),
                message: "Route registration in `src/routes.ts` is missing auth guard (`HEAD` guarded=0, `BASE` guarded=1)".to_string(),
                file_path: "src/routes.ts".to_string(),
                start_line: 7,
                start_col: 1,
                end_line: 7,
                end_col: 28,
                matched_snippet: "router.post(\"/orders\", h)".to_string(),
                enclosing_function: None,
            },
            AstRuleViolation {
                rule_id: "ROUTE_FANOUT_LIMIT_EXCEEDED".to_string(),
                severity: "error".to_string(),
                message: "Route-guard AST fanout cap exceeded (evaluated 200 of max 200 route file(s))".to_string(),
                file_path: "<route-fanout>".to_string(),
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 1,
                matched_snippet: "max_fanout_files=200".to_string(),
                enclosing_function: None,
            },
            AstRuleViolation {
                rule_id: "TIER1_SYMLINK_SOURCE_FORBIDDEN".to_string(),
                severity: "error".to_string(),
                message: "refusing symlink `src/link.ts`".to_string(),
                file_path: "src/link.ts".to_string(),
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 1,
                matched_snippet: "symlink".to_string(),
                enclosing_function: None,
            },
            AstRuleViolation {
                rule_id: "TIER1_UNSCANNABLE_SOURCE".to_string(),
                severity: "error".to_string(),
                message: "invalid UTF-8 in `src/bin.ts`".to_string(),
                file_path: "src/bin.ts".to_string(),
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 1,
                matched_snippet: "invalid-utf8".to_string(),
                enclosing_function: None,
            },
        ];
        let t2_viols = vec![ScipAssertionViolation {
            rule_id: "api-must-auth".to_string(),
            severity: "error".to_string(),
            kind: ScipAssertionViolationKind::MissingMustReachAny,
            entrypoint_file: "src/api/orders.ts".to_string(),
            entrypoint_symbol: "ordersHandler".to_string(),
            entrypoint_line: 22,
            message: "[api-must-auth] Entrypoint `ordersHandler` in `src/api/orders.ts:22` does not reach guard".to_string(),
            witness_path: vec![ScipHopStep {
                hop: 0,
                file_path: "<external>".to_string(),
                symbol: "ordersHandler".to_string(),
                display_name: "ordersHandler".to_string(),
                line: 22,
                via_rel_kind: "ENTRYPOINT".to_string(),
            }],
            is_new_in_head: true,
        }];

        let log = build_combined_sarif_log_with_metadata(
            "cortex-ci-check",
            &t1_viols,
            &[],
            &t2_viols,
            &["migrations/001.sql".to_string()],
            &meta,
        );
        let run = &log.runs[0];
        assert_eq!(run.tool.driver.information_uri, CORTEX_INFORMATION_URI);
        assert_eq!(run.results.len(), 7);
        assert_eq!(run.tool.driver.rules.len(), 7);

        // Every rule has non-empty help (text + markdown), fullDescription, name, helpUri, and
        // shortDescription <= 1024 UTF-16 code units, with zero per-finding message leakage.
        for rule in &run.tool.driver.rules {
            assert!(rule.name.is_some(), "rule `{}` missing name", rule.id);
            assert!(
                rule.short_description.text.encode_utf16().count()
                    <= MAX_SARIF_SHORT_DESCRIPTION_CHARS
            );
            assert!(
                rule.full_description.as_ref().is_some_and(|d| !d.text.is_empty()),
                "rule `{}` missing fullDescription",
                rule.id
            );
            let help = rule.help.as_ref().expect("rule must carry help");
            assert!(!help.text.is_empty());
            assert!(help.markdown.as_deref().is_some_and(|m| !m.is_empty()));
            assert!(rule.help_uri.as_deref().is_some_and(|u| u.starts_with("https://")));
            if rule.id == "route-auth-guard-removed" {
                assert!(
                    !rule.short_description.text.contains("src/routes.ts"),
                    "synthetic rule shortDescription must not leak finding file paths"
                );
            }
            if rule.id == "no-raw-sql" {
                assert_eq!(
                    rule.help_uri.as_deref(),
                    Some("https://example.com/rules/no-raw-sql")
                );
                assert!(
                    help.markdown
                        .as_deref()
                        .unwrap()
                        .contains("Use parameterized query builders")
                );
            }
            if rule.id == "api-must-auth" {
                assert_eq!(
                    rule.short_description.text,
                    "API handlers must pass through auth middleware"
                );
                assert!(help.markdown.as_deref().unwrap().contains("*requireAuth*"));
            }
        }

        // Never emit reserved `primaryLocationLineHash`; always emit `cortex/v1`.
        for res in &run.results {
            assert!(!res.partial_fingerprints.contains_key("primaryLocationLineHash"));
            assert!(res.partial_fingerprints.contains_key(CORTEX_SARIF_FINGERPRINT_KEY));
            let uri = &res.locations[0].physical_location.artifact_location.uri;
            assert!(!uri.contains('<') && !uri.contains('>'), "invalid URI: {uri}");
        }

        // Exact span keeps columns; file/line-only synthetic, Tier 2, and audit findings omit them.
        assert_eq!(run.results[0].locations[0].physical_location.region.start_column, Some(12));
        assert_eq!(run.results[0].locations[0].physical_location.region.end_column, Some(30));
        assert_eq!(run.results[2].locations[0].physical_location.region.start_column, None);
        assert_eq!(run.results[2].locations[0].physical_location.region.end_column, None);
        assert_eq!(run.results[5].locations[0].physical_location.region.start_column, None);
        assert_eq!(run.results[6].locations[0].physical_location.region.start_column, None);
        assert_eq!(run.results[6].rule_id, CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID);
        assert_eq!(run.results[6].level, "note");

        // Serialized JSON omits null `startColumn`/`endColumn` keys cleanly.
        let json_str = render_sarif_json_pretty(&log).expect("serialize SARIF");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse SARIF");
        assert!(parsed["runs"][0]["results"][2]["locations"][0]["physicalLocation"]["region"]
            .get("startColumn")
            .is_none());
        assert!(parsed["runs"][0]["results"][5]["codeFlows"][0]["threadFlows"][0]["locations"][0]
            ["location"]["physicalLocation"]["region"]
            .get("startColumn")
            .is_none());
    }

    #[test]
    fn sarif_cortex_v1_fingerprint_is_line_shift_tolerant_and_disambiguates_duplicates() {
        let make_viol = |line: usize, enclosing: Option<&str>| AstRuleViolation {
            rule_id: "no-eval".to_string(),
            severity: "error".to_string(),
            message: "no eval".to_string(),
            file_path: "src/app.ts".to_string(),
            start_line: line,
            start_col: 5,
            end_line: line,
            end_col: 12,
            matched_snippet: "eval(x)".to_string(),
            enclosing_function: enclosing.map(str::to_string),
        };

        let log_before = build_tier1_sarif_log(
            "cortex-ci-tier1",
            &[
                make_viol(10, Some("Foo::<anon@8>")),
                make_viol(15, Some("Foo::<anon@8>")),
            ],
            &[],
        );
        let log_shifted = build_tier1_sarif_log(
            "cortex-ci-tier1",
            &[
                make_viol(42, Some("Foo::<anon@40>")),
                make_viol(47, Some("Foo::<anon@40>")),
            ],
            &[],
        );

        let fp_b0 = &log_before.runs[0].results[0].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY];
        let fp_b1 = &log_before.runs[0].results[1].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY];
        let fp_s0 = &log_shifted.runs[0].results[0].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY];
        let fp_s1 = &log_shifted.runs[0].results[1].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY];

        assert_ne!(fp_b0, fp_b1, "duplicate findings in same scope must have distinct fingerprints");
        assert_eq!(fp_b0, fp_s0, "line-shifted finding must keep identical cortex/v1 fingerprint");
        assert_eq!(fp_b1, fp_s1, "second shifted occurrence must keep identical cortex/v1 fingerprint");
    }

    #[test]
    fn sarif_short_description_truncates_utf16_safely_at_1024_and_rejects_unsafe_help_uri() {
        let long_msg = "🔥".repeat(600); // 1200 UTF-16 code units, 600 Unicode scalars
        let meta = BTreeMap::from([(
            "custom-rule".to_string(),
            SarifRuleMetadata {
                name: Some("   ".to_string()),
                short_description: Some(long_msg.clone()),
                full_description: Some(long_msg),
                note: None,
                help_uri: Some("javascript:alert(1)".to_string()),
                ..SarifRuleMetadata::default()
            },
        )]);
        let viol = AstRuleViolation {
            rule_id: "custom-rule".to_string(),
            severity: "warning".to_string(),
            message: "fallback".to_string(),
            file_path: "src/a.ts".to_string(),
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 5,
            matched_snippet: "test".to_string(),
            enclosing_function: None,
        };
        let log = build_combined_sarif_log_with_metadata(
            "cortex-ci-tier1",
            &[viol],
            &[],
            &[],
            &[],
            &meta,
        );
        let desc = &log.runs[0].tool.driver.rules[0];
        assert_eq!(desc.name.as_deref(), Some("CustomRule"));
        assert!(
            desc.short_description.text.encode_utf16().count()
                <= MAX_SARIF_SHORT_DESCRIPTION_CHARS
        );
        assert!(desc.short_description.text.ends_with("..."));
        assert_eq!(desc.help_uri.as_deref(), Some(CORTEX_INFORMATION_URI));

        // Reject empty-host, colon-stuffed host, empty DNS labels, userinfo, brackets in tail,
        // malformed `%` escapes, and illegal RFC 3986 URI characters in helpUri.
        for bad_uri in [
            "https://?foo=1",
            "https://#frag",
            "https://:443/path",
            "https://::443/x",
            "https://:::443/x",
            "https://:443:443/x",
            "https://example.com:80:443/x",
            "https://example..com/x",
            "https://example.com/[bad]",
            "https://example.com/%ZZ",
            "https://example.com/a#b#c",
            "http://[:]/docs",
            "http://[::1::2]/docs",
            "https://user@h/x",
            "https://user@",
            "https://@evil.com/x",
            "https://example.com/<script>alert(1)</script>",
            "https://example.com/a\"b",
            "https://example.com/a\\b",
            "https://example.com:0/x",
            "https://example.com:/x",
            "https://example.com:99999/x",
        ] {
            assert_eq!(
                rule_help::sanitize_help_uri(Some(bad_uri)),
                CORTEX_INFORMATION_URI,
                "unsafe helpUri `{bad_uri}` must fall back to CORTEX_INFORMATION_URI"
            );
        }
        assert_eq!(
            rule_help::sanitize_help_uri(Some("https://example.com:8443/rules%20v1#top")),
            "https://example.com:8443/rules%20v1#top"
        );
        assert_eq!(
            rule_help::sanitize_help_uri(Some("http://[::1]:8080/docs")),
            "http://[::1]:8080/docs"
        );
        assert_eq!(
            rule_help::truncate_sarif_short_description("   ", "   ", 1024),
            "CORTEX-OS policy rule"
        );
        assert_eq!(normalize_sarif_level("deny"), "error");
    }

    #[test]
    fn sarif_uri_rejects_control_injection_decoded_sentinels_and_handles_file_localhost() {
        assert_eq!(
            normalize_sarif_artifact_uri("file://localhost/repo/a.rs", "unknown_file"),
            "repo/a.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("FILE:///repo/a.rs", "unknown_file"),
            "repo/a.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("src/a\0b.rs", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("./<route-fanout>", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("file:///<external>", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("file:///%3Croute-fanout%3E", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("file:///repo/my%20file.rs", "unknown_file"),
            "repo/my%20file.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("file:///repo/a%00b.rs", "unknown_file"),
            "unknown_file"
        );
        assert_eq!(
            normalize_sarif_artifact_uri(
                "file:///src/%2e%2e/%3Croute-fanout%3E",
                "unknown_file"
            ),
            "unknown_file"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("file://localhost/repo/a.rs", "unknown_artifact"),
            "repo/a.rs"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("src/a\0b.rs", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("/%3Cexternal%3E", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("file:///%3Croute-fanout%3E", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("src/a%00b.rs", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("src/a%0db.rs", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path(
                "src/x%0a2.%20[FAKE]%20pwn.rs",
                "unknown_artifact"
            ),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("src/x%1b[31mred.rs", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("%3Croute-fanout%3E", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("./%3Croute-fanout%3E", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("file:///%3Cexternal%3E", "unknown_artifact"),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path(
                "src/%2e%2e/%3Croute-fanout%3E",
                "unknown_artifact"
            ),
            "unknown_artifact"
        );
        assert_eq!(
            decode_sarif_artifact_uri_to_rel_path("src/%2e%2e/%2e%2e/etc/passwd", "unknown_artifact"),
            "etc/passwd"
        );
    }

    #[test]
    fn sarif_tier2_codeflows_no_double_encode_dual_constraints_and_severity_promotion() {
        // 1. Entrypoint with space, UTF-8, `#`, `?`, `%` + `<external>` & control-tainted witness
        //    hops must NOT double-encode `%` and must fall back consistently to `ep_uri`.
        let dual_viols = vec![
            ScipAssertionViolation {
                rule_id: "RISK-019-SCIP".to_string(),
                severity: "warning".to_string(),
                kind: ScipAssertionViolationKind::MissingMustReachAny,
                entrypoint_file: "src/my api/eski_kullanıcı#1?v=2%ok.ts".to_string(),
                entrypoint_symbol: "ordersHandler".to_string(),
                entrypoint_line: 12,
                message: "missing guard".to_string(),
                witness_path: vec![
                    ScipHopStep {
                        hop: 0,
                        file_path: "<external>".to_string(),
                        symbol: "ordersHandler".to_string(),
                        display_name: "ordersHandler".to_string(),
                        line: 12,
                        via_rel_kind: "ENTRYPOINT".to_string(),
                    },
                    ScipHopStep {
                        hop: 1,
                        file_path: "src/bad\0hop.ts".to_string(),
                        symbol: "helper".to_string(),
                        display_name: "helper".to_string(),
                        line: 18,
                        via_rel_kind: "CALLS".to_string(),
                    },
                ],
                is_new_in_head: true,
            },
            ScipAssertionViolation {
                rule_id: "RISK-019-SCIP".to_string(),
                severity: "error".to_string(),
                kind: ScipAssertionViolationKind::ReachedForbiddenSink,
                entrypoint_file: "src/my api/eski_kullanıcı#1?v=2%ok.ts".to_string(),
                entrypoint_symbol: "ordersHandler".to_string(),
                entrypoint_line: 12,
                message: "reached forbidden sink".to_string(),
                witness_path: vec![],
                is_new_in_head: true,
            },
        ];

        // Dual-kind rule without explicit metadata generalizes cleanly and promotes warning -> error.
        let log_no_meta = build_tier2_sarif_log("cortex-ci-tier2", &dual_viols);
        let expected_ep_uri = "src/my%20api/eski_kullan%C4%B1c%C4%B1%231%3Fv=2%25ok.ts";
        for hop in &log_no_meta.runs[0].results[0].code_flows[0].thread_flows[0].locations {
            let hop_uri = &hop.location.physical_location.artifact_location.uri;
            assert_eq!(hop_uri, expected_ep_uri);
            assert!(
                !hop_uri.contains("%2520") && !hop_uri.contains("%2525"),
                "codeFlows fallback must never double-encode `%`"
            );
        }

        // Reversed ordering (`ReachedForbiddenSink`/`error` then `MissingMustReachAny`/`warning`)
        // yields an identical rule descriptor and never demotes `"error"`.
        let reversed_viols = vec![dual_viols[1].clone(), dual_viols[0].clone()];
        let log_reversed = build_tier2_sarif_log("cortex-ci-tier2", &reversed_viols);
        assert_eq!(
            log_no_meta.runs[0].tool.driver.rules[0],
            log_reversed.runs[0].tool.driver.rules[0],
            "dual-constraint rule descriptor must be order-independent"
        );

        let rule_desc = &log_no_meta.runs[0].tool.driver.rules[0];
        assert_eq!(
            rule_desc.default_configuration.as_ref().map(|c| c.level.as_str()),
            Some("error"),
            "defaultConfiguration.level must promote monotonically to strictest severity"
        );
        let md = rule_desc.help.as_ref().and_then(|h| h.markdown.as_deref()).unwrap();
        assert!(md.contains("must_reach_any") && md.contains("must_not_reach"));
        assert!(!md.contains("\n\n\n"));

        // With explicit dual-constraint metadata, globs with `*` are backticked in Markdown.
        let meta = collect_tier2_sarif_rule_metadata(&[ScipPathAssertionRule {
            id: "RISK-019-SCIP".to_string(),
            rule_type: "scip_path_assertion".to_string(),
            severity: "error".to_string(),
            message: None,
            entrypoints: vec![],
            must_reach_any: vec![ScipSymbolSelector {
                symbol_glob: "*::requireAuth(*)".to_string(),
            }],
            must_not_reach: vec![ScipSymbolSelector {
                symbol_glob: "*::rawSqlQuery(*)".to_string(),
            }],
            follow_implementations: true,
            max_hops: 5,
            edge_kinds: vec![],
            enforces: vec![],
        }]);
        let log_with_meta = build_combined_sarif_log_with_metadata(
            "cortex-ci-tier2",
            &[],
            &[],
            &dual_viols[..1],
            &[],
            &meta,
        );
        let md_meta = log_with_meta.runs[0].tool.driver.rules[0]
            .help
            .as_ref()
            .and_then(|h| h.markdown.as_deref())
            .unwrap();
        assert!(md_meta.contains("`*::requireAuth(*)`"));
        assert!(md_meta.contains("`*::rawSqlQuery(*)`"));
        assert!(!md_meta.contains("\n\n\n"));

        // Anonymous class & impl scopes remain line-shift tolerant in `cortex/v1` fingerprints.
        for (scope_a, scope_b) in [
            ("<anon_class@8>::<anon@10>", "<anon_class@28>::<anon@30>"),
            ("<anon_impl@12>::run", "<anon_impl@44>::run"),
        ] {
            let anon_a = AstRuleViolation {
                rule_id: "no-raw-sql".to_string(),
                severity: "error".to_string(),
                message: "ban".to_string(),
                file_path: "src/svc.ts".to_string(),
                start_line: 10,
                start_col: 4,
                end_line: 14,
                end_col: 0,
                matched_snippet: "rawSqlQuery(q)".to_string(),
                enclosing_function: Some(scope_a.to_string()),
            };
            let mut anon_b = anon_a.clone();
            anon_b.start_line = 30;
            anon_b.end_line = 34;
            anon_b.enclosing_function = Some(scope_b.to_string());
            let log_a = build_tier1_sarif_log("cortex-ci-tier1", &[anon_a], &[]);
            let log_b = build_tier1_sarif_log("cortex-ci-tier1", &[anon_b], &[]);
            assert_eq!(
                log_a.runs[0].results[0].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY],
                log_b.runs[0].results[0].partial_fingerprints[CORTEX_SARIF_FINGERPRINT_KEY],
                "scope `{scope_a}` -> `{scope_b}` must be line-shift tolerant"
            );
            // Multi-line span with `end_col == 0` keeps `startColumn` and omits `endColumn`.
            let reg = &log_a.runs[0].results[0].locations[0].physical_location.region;
            assert_eq!(reg.start_column, Some(4));
            assert_eq!(reg.end_column, None);
        }
    }

    #[test]
    fn sarif_enforced_adrs_escaping_inline_code_properties_and_fingerprint_stability() {
        let viol_t1 = AstRuleViolation {
            rule_id: "no-raw-sql".to_string(),
            severity: "error".to_string(),
            message: "Raw SQL forbidden".to_string(),
            file_path: "src/db.rs".to_string(),
            start_line: 12,
            start_col: 5,
            end_line: 12,
            end_col: 28,
            matched_snippet: "raw_sql_query(q)".to_string(),
            enclosing_function: Some("run_query".to_string()),
        };
        let viol_t2 = ScipAssertionViolation {
            rule_id: "api-must-auth".to_string(),
            severity: "error".to_string(),
            kind: ScipAssertionViolationKind::MissingMustReachAny,
            entrypoint_file: "src/api.rs".to_string(),
            entrypoint_symbol: "handle_req".to_string(),
            entrypoint_line: 20,
            message: "missing auth".to_string(),
            witness_path: Vec::new(),
            is_new_in_head: true,
        };

        // Baseline fingerprints without `enforced_adrs` AND omission of `properties` key.
        let baseline_log = build_combined_sarif_log_with_metadata(
            "cortex-ci-check",
            std::slice::from_ref(&viol_t1),
            &[],
            std::slice::from_ref(&viol_t2),
            &[],
            &BTreeMap::new(),
        );
        let baseline_json: serde_json::Value =
            serde_json::from_str(&render_sarif_json_pretty(&baseline_log).unwrap()).unwrap();
        assert!(
            baseline_json["runs"][0]["tool"]["driver"]["rules"][0]
                .get("properties")
                .is_none(),
            "rules without enforces: must omit `properties` completely"
        );

        // Duplicate rule IDs union & deduplicate `enforces:` up to 32 UIDs.
        let dup_rules = load_ast_rules_from_yaml_str(
            "id: wrap\nrules:\n  - id: no-raw-sql\n    language: Rust\n    severity: error\n    enforces: [ADR-0003]\n    message: m1\n    rule:\n      pattern: raw_sql_query($$$A)\n  - id: no-raw-sql\n    language: Rust\n    severity: error\n    enforces: [ADR-0001, ADR-0003]\n    message: m2\n    rule:\n      pattern: query_raw($$$A)\n",
            "dup.yml",
        )
        .unwrap();
        let mut meta = collect_tier1_sarif_rule_metadata(&dup_rules);
        let merged_uids: Vec<&str> = meta["no-raw-sql"]
            .enforced_adrs
            .iter()
            .map(|a| a.uid.as_str())
            .collect();
        assert_eq!(merged_uids, vec!["ADR-0001", "ADR-0003"]);

        let scip_dups = vec![
            ScipPathAssertionRule {
                id: "api-must-auth".to_string(),
                rule_type: "scip_path_assertion".to_string(),
                severity: "error".to_string(),
                message: Some("m".to_string()),
                entrypoints: vec![],
                must_reach_any: vec![],
                must_not_reach: vec![],
                follow_implementations: true,
                max_hops: 4,
                edge_kinds: vec![],
                enforces: vec!["ADR-0010".to_string()],
            },
            ScipPathAssertionRule {
                id: "api-must-auth".to_string(),
                rule_type: "scip_path_assertion".to_string(),
                severity: "error".to_string(),
                message: Some("m".to_string()),
                entrypoints: vec![],
                must_reach_any: vec![],
                must_not_reach: vec![],
                follow_implementations: true,
                max_hops: 4,
                edge_kinds: vec![],
                enforces: vec!["AX-001".to_string(), "ADR-0010".to_string()],
            },
        ];
        meta.extend(collect_tier2_sarif_rule_metadata(&scip_dups));
        let scip_uids: Vec<&str> = meta["api-must-auth"]
            .enforced_adrs
            .iter()
            .map(|a| a.uid.as_str())
            .collect();
        assert_eq!(scip_uids, vec!["ADR-0010", "AX-001"]);

        // Overlay adversarial Markdown/bidi title & valid/invalid paths.
        let attrs = BTreeMap::from([
            (
                "no-raw-sql".to_string(),
                vec![
                    SarifAdrAttribution {
                        uid: "ADR-0003".to_string(),
                        title: Some(
                            "Click [evil](https://evil.test) <script>`code`\r\n\u{202E}\u{200B}\x1b[31m *bold* #h"
                                .to_string(),
                        ),
                        path: Some("docs/adr/ADR-0003-safe.md".to_string()),
                    },
                    SarifAdrAttribution {
                        uid: "ADR-9999".to_string(),
                        title: None,
                        path: Some("../escape.md".to_string()),
                    },
                ],
            ),
            (
                "api-must-auth".to_string(),
                vec![SarifAdrAttribution {
                    uid: "AX-001".to_string(),
                    title: Some("Fail closed on SQL boundaries".to_string()),
                    path: Some("_genesis/constitution.yaml".to_string()),
                }],
            ),
        ]);
        apply_rule_adr_attributions_to_metadata(&mut meta, &attrs);

        let enriched_log = build_combined_sarif_log_with_metadata(
            "cortex-ci-check",
            std::slice::from_ref(&viol_t1),
            &[],
            std::slice::from_ref(&viol_t2),
            &[],
            &meta,
        );
        // Fingerprints remain bit-identical.
        for i in 0..2 {
            assert_eq!(
                baseline_log.runs[0].results[i].partial_fingerprints,
                enriched_log.runs[0].results[i].partial_fingerprints,
                "enforcedAdrs attribution must never alter cortex/v1 fingerprints"
            );
        }

        let t1_desc = &enriched_log.runs[0].tool.driver.rules[0];
        let t1_props = t1_desc.properties.as_ref().expect("properties emitted");
        assert_eq!(t1_props.enforced_adrs.len(), 2);
        assert_eq!(t1_props.enforced_adrs[0].uid, "ADR-0003");
        let clean_title = t1_props.enforced_adrs[0].title.as_deref().unwrap();
        assert!(!clean_title.contains('\r') && !clean_title.contains('\n'));
        assert!(!clean_title.contains('\u{202E}') && !clean_title.contains('\u{200B}'));
        assert!(!clean_title.contains('\x1b'));
        assert_eq!(
            t1_props.enforced_adrs[1],
            SarifAdrAttribution {
                uid: "ADR-9999".to_string(),
                title: None,
                path: None,
            },
            "unsafe traversal path must be dropped fail-closed"
        );

        let t1_md = t1_desc.help.as_ref().unwrap().markdown.as_deref().unwrap();
        assert!(t1_md.contains("### Governing ADRs"));
        assert!(t1_md.contains(r"\[evil\]\(https://evil.test\)"));
        assert!(t1_md.contains(r"\<script\>\`code\`"));
        assert!(t1_md.contains("(`docs/adr/ADR-0003-safe.md`)"));
        assert!(!t1_md.contains("[docs/adr/"));
        assert!(!t1_md.contains("](docs/adr/"));

        let t2_desc = &enriched_log.runs[0].tool.driver.rules[1];
        let t2_md = t2_desc.help.as_ref().unwrap().markdown.as_deref().unwrap();
        assert!(t2_md.contains("`AX-001` — Fail closed on SQL boundaries (`_genesis/constitution.yaml`)"));

        // Path validator rejects traversal, leading slash, backslash, schemes, control/bidi/tags, and non-ADR paths.
        for bad in [
            "",
            "/docs/adr/ADR-0001.md",
            "docs/adr/../secret.md",
            "docs/adr\\ADR-0001.md",
            "https://example.com/ADR-0001.md",
            "docs/adr/ADR-0001.txt",
            "_cortex/decisions/ADR-0001.md",
            "docs/adr/ADR-\u{202E}0001.md",
            "docs/adr/ADR-\u{00AD}0001.md",
            "docs/adr/ADR-\u{E0041}0001.md",
            "docs/adr/ADR-\t0001.md",
            "\ndocs/adr/ADR-0001.md",
            "docs/adr/ADR-0001.md\r",
        ] {
            assert!(
                sanitize_sarif_adr_path(bad).is_none(),
                "expected invalid path `{bad}` to be rejected"
            );
        }
        assert_eq!(
            sanitize_sarif_adr_title("Safe\u{00AD}Title\u{E0001}\u{E007F}!").as_deref(),
            Some("SafeTitle!")
        );
        assert_eq!(
            sanitize_sarif_adr_path("_genesis/constitution.yaml").as_deref(),
            Some("_genesis/constitution.yaml")
        );
        assert_eq!(
            sanitize_sarif_adr_path("docs/adr/nested/ADR-0001.md").as_deref(),
            Some("docs/adr/nested/ADR-0001.md")
        );
    }
}
