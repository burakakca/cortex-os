//! OASIS SARIF `2.1.0` Report Builder for `Tier 1` (`ast-grep` + Route-Guard + Moved Symbols)
//! and `Tier 2` (`scip_path_assertion` Multi-Hop `codeFlows`) (`AC-05.1`, `AC-05.2`).
//!
//! Produces deterministic, schema-compliant SARIF `2.1.0` JSON ready for
//! `github/codeql-action/upload-sarif@v3`:
//! - Relative POSIX `artifactLocation.uri` (never leading `/`, `..`, or `<external>` angle brackets).
//! - 1-based `region` coordinates (`startLine >= 1`, `startColumn >= 1`, `endLine >= startLine`).
//! - Deduplicated `tool.driver.rules` descriptors with deterministic `ruleIndex` mapping.
//! - `codeFlows[].threadFlows[].locations[]` encoding multi-hop SCIP reachability witnesses.
//! - Deterministic `blake3` `partialFingerprints["primaryLocationLineHash"]`.

use crate::ast_synthesis::AstRuleViolation;
use crate::ci_ast_diff::{MOVED_SYMBOL_WARNING_TAG, MovedSymbolCandidate};
use crate::CORTEX_VERSION;
use crate::scip_assertion::ScipAssertionViolation;
use crate::scip_ingest::SCIP_EXTERNAL_FILE_SENTINEL;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const CORTEX_INFORMATION_URI: &str = "https://cortex-os.dev/docs/v3.3/ci-check";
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
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(
        rename = "defaultConfiguration",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_configuration: Option<SarifReportingConfiguration>,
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
    #[serde(rename = "startColumn")]
    pub start_column: usize,
    #[serde(rename = "endLine")]
    pub end_line: usize,
    #[serde(rename = "endColumn")]
    pub end_column: usize,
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

/// Normalize policy severity strings (`"block"`, `"error"`, `"warning"`, `"info"`, etc.)
/// to the SARIF `2.1.0` `level` enum (`"error" | "warning" | "note"`).
pub fn normalize_sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_lowercase().as_str() {
        "block" | "error" | "critical" | "high" => "error",
        "warn" | "warning" | "medium" => "warning",
        _ => "note",
    }
}

/// Sanitize a file path into a relative POSIX SARIF `artifactLocation.uri` accepted by
/// `github/codeql-action/upload-sarif@v3`.
pub fn normalize_sarif_artifact_uri(raw_path: &str, fallback_uri: &str) -> String {
    let candidate = if raw_path.trim().is_empty() || raw_path == SCIP_EXTERNAL_FILE_SENTINEL {
        fallback_uri
    } else {
        raw_path
    };
    let slash_norm = candidate.trim().replace('\\', "/");
    let stripped = slash_norm
        .trim_start_matches("file://")
        .trim_start_matches("./")
        .trim_start_matches('/');
    let clean_segs: Vec<&str> = stripped
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect();
    if clean_segs.is_empty() {
        "unknown_artifact".to_string()
    } else {
        clean_segs.join("/")
    }
}

fn make_valid_region(
    start_line: usize,
    start_col: usize,
    end_line: usize,
    end_col: usize,
) -> SarifRegion {
    let sl = start_line.max(1);
    let sc = start_col.max(1);
    let el = end_line.max(sl);
    let ec = if el == sl {
        end_col.max(sc)
    } else {
        end_col.max(1)
    };
    SarifRegion {
        start_line: sl,
        start_column: sc,
        end_line: el,
        end_column: ec,
    }
}

fn compute_primary_fingerprint(
    rule_id: &str,
    uri: &str,
    start_line: usize,
    anchor_text: &str,
) -> BTreeMap<String, String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(uri.as_bytes());
    hasher.update(b"\0");
    hasher.update(start_line.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(anchor_text.as_bytes());
    let hex = hasher.finalize().to_hex();
    let mut map = BTreeMap::new();
    map.insert(
        "primaryLocationLineHash".to_string(),
        hex.as_str()[..32].to_string(),
    );
    map
}

#[derive(Default)]
struct RuleRegistry {
    index_by_id: BTreeMap<String, usize>,
    descriptors: Vec<SarifReportingDescriptor>,
}

impl RuleRegistry {
    fn register(&mut self, rule_id: &str, short_desc: &str, level: &str) -> usize {
        if let Some(&idx) = self.index_by_id.get(rule_id) {
            return idx;
        }
        let idx = self.descriptors.len();
        self.index_by_id.insert(rule_id.to_string(), idx);
        let summary = short_desc
            .lines()
            .next()
            .unwrap_or(rule_id)
            .trim()
            .to_string();
        self.descriptors.push(SarifReportingDescriptor {
            id: rule_id.to_string(),
            short_description: SarifMessage {
                text: if summary.is_empty() {
                    rule_id.to_string()
                } else {
                    summary
                },
            },
            default_configuration: Some(SarifReportingConfiguration {
                level: level.to_string(),
            }),
        });
        idx
    }
}

fn push_tier1_entries(
    registry: &mut RuleRegistry,
    results: &mut Vec<SarifResult>,
    violations: &[AstRuleViolation],
    moved_warnings: &[MovedSymbolCandidate],
) {
    for v in violations {
        let level = normalize_sarif_level(&v.severity);
        let rule_idx = registry.register(&v.rule_id, &v.message, level);
        let uri = normalize_sarif_artifact_uri(&v.file_path, "unknown_file");
        let region = make_valid_region(v.start_line, v.start_col, v.end_line, v.end_col);
        let fp = compute_primary_fingerprint(&v.rule_id, &uri, region.start_line, &v.matched_snippet);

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

    for mv in moved_warnings {
        let rule_idx = registry.register(
            MOVED_SYMBOL_SARIF_RULE_ID,
            &format!("{MOVED_SYMBOL_WARNING_TAG} Cross-file moved function candidate"),
            "warning",
        );
        let uri = normalize_sarif_artifact_uri(&mv.head_file, "unknown_file");
        let region = make_valid_region(1, 1, 1, 1);
        let fp = compute_primary_fingerprint(
            MOVED_SYMBOL_SARIF_RULE_ID,
            &uri,
            1,
            &mv.warning_message,
        );
        results.push(SarifResult {
            rule_id: MOVED_SYMBOL_SARIF_RULE_ID.to_string(),
            rule_index: Some(rule_idx),
            level: "warning".to_string(),
            message: SarifMessage {
                text: mv.warning_message.clone(),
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

fn push_tier2_entries(
    registry: &mut RuleRegistry,
    results: &mut Vec<SarifResult>,
    violations: &[ScipAssertionViolation],
) {
    for v in violations {
        let level = normalize_sarif_level(&v.severity);
        let rule_idx = registry.register(
            &v.rule_id,
            "SCIP multi-hop architectural reachability contract (`scip_path_assertion`)",
            level,
        );
        let ep_uri = normalize_sarif_artifact_uri(&v.entrypoint_file, "unknown_entrypoint");
        let ep_region = make_valid_region(v.entrypoint_line, 1, v.entrypoint_line, 1);

        let mut code_flows = Vec::new();
        if !v.witness_path.is_empty() {
            let tf_locs: Vec<SarifThreadFlowLocation> = v
                .witness_path
                .iter()
                .map(|step| {
                    let step_uri = normalize_sarif_artifact_uri(&step.file_path, &ep_uri);
                    let step_region = make_valid_region(step.line, 1, step.line, 1);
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

        let fp = compute_primary_fingerprint(
            &v.rule_id,
            &ep_uri,
            ep_region.start_line,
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
    results: &mut Vec<SarifResult>,
    custom_tier2a_audit_paths: &[String],
) {
    for raw_path in custom_tier2a_audit_paths {
        let rule_idx = registry.register(
            CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID,
            "Custom Tier-2A protected path modified (audit note; set ci_block_custom_tier2a=true to fail CI)",
            "note",
        );
        let uri = normalize_sarif_artifact_uri(raw_path, "unknown_file");
        let region = make_valid_region(1, 1, 1, 1);
        let fp = compute_primary_fingerprint(CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, &uri, 1, &uri);
        results.push(SarifResult {
            rule_id: CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID.to_string(),
            rule_index: Some(rule_idx),
            level: "note".to_string(),
            message: SarifMessage {
                text: format!("Custom Tier-2A protected path `{uri}` modified (policy.lock.json audit note)"),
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

/// Build a SARIF `2.1.0` report for `Tier 1` (`ast-grep` policy violations, route-guard removals,
/// and optional `[MOVED_SYMBOL_CANDIDATE]` warnings).
pub fn build_tier1_sarif_log(
    tool_name: &str,
    violations: &[AstRuleViolation],
    moved_warnings: &[MovedSymbolCandidate],
) -> SarifLog {
    build_combined_sarif_log_with_audit(tool_name, violations, moved_warnings, &[], &[])
}

/// Build a SARIF `2.1.0` report for `Tier 1` findings plus `CORTEX-CUSTOM-TIER2A-AUDIT` (`level = "note"`)
/// entries for custom `protected_paths_tier2a` touches (`ADR-0011` §3).
pub fn build_tier1_sarif_log_with_audit(
    tool_name: &str,
    violations: &[AstRuleViolation],
    moved_warnings: &[MovedSymbolCandidate],
    custom_tier2a_audit_paths: &[String],
) -> SarifLog {
    build_combined_sarif_log_with_audit(
        tool_name,
        violations,
        moved_warnings,
        &[],
        custom_tier2a_audit_paths,
    )
}

/// Build a SARIF `2.1.0` report for `Tier 2` (`scip_path_assertion` multi-hop SCIP violations
/// with `codeFlows` witness traces).
pub fn build_tier2_sarif_log(
    tool_name: &str,
    violations: &[ScipAssertionViolation],
) -> SarifLog {
    build_combined_sarif_log_with_audit(tool_name, &[], &[], violations, &[])
}

/// Build a unified SARIF `2.1.0` report combining `Tier 1` and `Tier 2` findings into a single run.
pub fn build_combined_sarif_log(
    tool_name: &str,
    tier1_violations: &[AstRuleViolation],
    moved_warnings: &[MovedSymbolCandidate],
    tier2_violations: &[ScipAssertionViolation],
) -> SarifLog {
    build_combined_sarif_log_with_audit(
        tool_name,
        tier1_violations,
        moved_warnings,
        tier2_violations,
        &[],
    )
}

/// Build a unified SARIF `2.1.0` report combining `Tier 1`, `Tier 2`, and `CORTEX-CUSTOM-TIER2A-AUDIT`
/// (`level = "note"`) entries into a single run (`ADR-0011` §3).
pub fn build_combined_sarif_log_with_audit(
    tool_name: &str,
    tier1_violations: &[AstRuleViolation],
    moved_warnings: &[MovedSymbolCandidate],
    tier2_violations: &[ScipAssertionViolation],
    custom_tier2a_audit_paths: &[String],
) -> SarifLog {
    let mut registry = RuleRegistry::default();
    let mut results = Vec::with_capacity(
        tier1_violations.len()
            + moved_warnings.len()
            + tier2_violations.len()
            + custom_tier2a_audit_paths.len(),
    );

    push_tier1_entries(&mut registry, &mut results, tier1_violations, moved_warnings);
    push_tier2_entries(&mut registry, &mut results, tier2_violations);
    push_custom_tier2a_audit_entries(&mut registry, &mut results, custom_tier2a_audit_paths);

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
