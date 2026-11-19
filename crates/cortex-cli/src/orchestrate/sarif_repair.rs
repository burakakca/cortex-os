//! SARIF `2.1.0` Automated Repair Feedback Parser & Formatter (`P1-DEVFLOW`, `orchestrate --from-sarif`).
//!
//! Guarantees:
//! 1. **Symlink & Size-Bounded Read (`O_NOFOLLOW | O_NONBLOCK`, `<= 16 MiB`):** Rejects symlinks,
//!    FIFOs/devices, and oversized SARIF logs before JSON parsing.
//! 2. **Suppression-Aware Filtering:** Skips any `runs[].results[]` entry carrying a non-empty
//!    `suppressions` array so approved/suppressed findings are never re-injected into subagent
//!    repair loops.
//! 3. **Deterministic Repair Directives:** Formats actionable `file:line [ruleId / level]`
//!    repair instructions suitable for `CORTEX_REPAIR_SARIF_FEEDBACK`.

#![forbid(unsafe_code)]

use cortex_core::sarif::normalize_sarif_artifact_uri;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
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
}

fn read_sarif_regular_nofollow(path: &Path) -> Result<String, String> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed opening SARIF file `{}`: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed reading metadata for SARIF file `{}`: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular SARIF file: `{}`",
            path.display()
        ));
    }
    if meta.len() > MAX_SARIF_REPAIR_BYTES as u64 {
        return Err(format!(
            "SARIF file `{}` exceeds {} bytes limit",
            path.display(),
            MAX_SARIF_REPAIR_BYTES
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((MAX_SARIF_REPAIR_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading SARIF file `{}`: {e}", path.display()))?;
    if buf.len() > MAX_SARIF_REPAIR_BYTES {
        return Err(format!(
            "SARIF file `{}` read exceeded {} bytes limit",
            path.display(),
            MAX_SARIF_REPAIR_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("SARIF file `{}` is not valid UTF-8: {e}", path.display()))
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
        for result in results {
            // Skip any finding that carries a non-empty `suppressions` array.
            if let Some(supps) = result.get("suppressions").and_then(Value::as_array) {
                if !supps.is_empty() {
                    continue;
                }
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

            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("SARIF-RULE")
                .to_string();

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
            let file_path = normalize_sarif_artifact_uri(raw_uri, "unknown_artifact");

            let start_line = first_loc
                .and_then(|loc| {
                    loc.pointer("/physicalLocation/region/startLine")
                        .and_then(Value::as_u64)
                })
                .unwrap_or(1)
                .max(1) as usize;

            findings.push(SarifRepairFinding {
                rule_id,
                level,
                file_path,
                start_line,
                message,
            });
        }
    }

    Ok(findings)
}

/// Format extracted [`SarifRepairFinding`] items into deterministic repair directives suitable
/// for `CORTEX_REPAIR_SARIF_FEEDBACK`.
pub fn format_sarif_repair_feedback(findings: &[SarifRepairFinding]) -> String {
    if findings.is_empty() {
        return String::new();
    }

    let mut lines = Vec::with_capacity(findings.len() + 1);
    lines.push(format!(
        "SARIF REPAIR DIRECTIVES ({} active finding(s)):",
        findings.len()
    ));
    for (idx, f) in findings.iter().enumerate() {
        lines.push(format!(
            "{}. [{} / {}] {}:{}: {}",
            idx + 1,
            f.rule_id,
            f.level,
            f.file_path,
            f.start_line,
            f.message
        ));
    }
    lines.join("\n")
}
