//! Terminal presentation, deduplicated `ACTIONS NEEDED`, and additive JSON action synthesis
//! for `cortex doctor` (`ADR-20261226-DFBCAB`).

#![forbid(unsafe_code)]

use crate::doctor::{DoctorCheckResult, DoctorReport};
use crate::exit_codes::EXIT_OK;
use crate::fmt::{Badge, OutputMode, render_aligned_table};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Deduplicated actionable remediation item emitted in `DoctorReport.next_actions` and the TTY
/// `ACTIONS NEEDED` footer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorNextAction {
    pub ids: Vec<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

fn extract_first_cortex_command(text: &str) -> Option<String> {
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        let snippet = after[..end].trim();
        if snippet.starts_with("cortex ") || snippet.starts_with("git ") {
            return Some(snippet.to_string());
        }
        rest = &after[end + 1..];
    }
    None
}

/// Derive `sandbox_restricted_ids`, `workspace_healthy_in_sandbox`, and deduplicated
/// `next_actions` from evaluated checks (`0` filesystem or DB side effects).
pub(crate) fn derive_doctor_action_summary(
    checks: &[DoctorCheckResult],
    exit_code: u8,
) -> (Vec<String>, bool, Vec<DoctorNextAction>) {
    let mut sandbox_restricted_ids = Vec::new();
    let mut any_non_sandbox_failure = false;
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for chk in checks {
        if chk.status == "sandbox_restricted" {
            sandbox_restricted_ids.push(chk.id.clone());
        } else if matches!(chk.status.as_str(), "failed" | "fail") {
            any_non_sandbox_failure = true;
        }
        // Only sweep non-healthy checks (`warn`, `failed`, `fail`, `sandbox_restricted`) into
        // `next_actions` so a green repository never shouts `ACTIONS NEEDED` for optional tips.
        if !matches!(chk.status.as_str(), "ok" | "skipped_os" | "skipped")
            && let Some(ref rem) = chk.remediation
        {
            let trimmed = rem.trim();
            if !trimmed.is_empty() {
                grouped
                    .entry(trimmed.to_string())
                    .or_default()
                    .push(chk.id.clone());
            }
        }
    }

    let workspace_healthy_in_sandbox = !sandbox_restricted_ids.is_empty()
        && !any_non_sandbox_failure
        && (exit_code == EXIT_OK
            || exit_code == crate::exit_codes::CORTEX_ERR_SANDBOX_UNAVAILABLE);

    let mut next_actions: Vec<DoctorNextAction> = grouped
        .into_iter()
        .map(|(summary, ids)| DoctorNextAction {
            command: extract_first_cortex_command(&summary),
            ids,
            summary,
        })
        .collect();
    next_actions.sort_by(|a, b| a.ids.cmp(&b.ids));

    (
        sandbox_restricted_ids,
        workspace_healthy_in_sandbox,
        next_actions,
    )
}

fn is_env_section_check(id: &str) -> bool {
    matches!(
        id,
        "DOC-01" | "DOC-02" | "DOC-03" | "DOC-04" | "DOC-05" | "DOC-06" | "DOC-11"
    )
}

fn short_subsystem_label(id: &str) -> &'static str {
    match id {
        "DOC-01" => "Git",
        "DOC-02" => "AST Engine",
        "DOC-03" => "Linux Sandbox",
        "DOC-04" => "Seatbelt / UDS",
        "DOC-05" => "SCIP / Models",
        "DOC-06" => "Keys / Run Dir",
        "DOC-07" => "Subagent Sandbox",
        "DOC-08" => "Harnesses",
        "DOC-09" => "MCP Scan",
        "DOC-10" => "Template Drift",
        "DOC-11" => "PATH Shadow",
        "DOC-12" => "Access Grants",
        "DOC-13" => "Policy Lock",
        "DOC-14" => "ADR Health",
        _ => "Check",
    }
}

fn badge_for_status(status: &str, mode: OutputMode) -> String {
    match status {
        "ok" => mode.badge(Badge::Ok),
        "warn" | "sandbox_restricted" => mode.badge(Badge::Warn),
        "skipped_os" | "skipped" => mode.badge(Badge::Skipped),
        _ => mode.badge(Badge::Fail),
    }
}

fn concise_detail(detail: &str, max_chars: usize) -> (String, bool) {
    let trimmed = detail.trim();
    if trimmed.chars().count() <= max_chars {
        return (trimmed.to_string(), false);
    }
    let prefix: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
    (format!("{prefix}..."), true)
}

fn render_section_table(
    title: &str,
    checks: &[&DoctorCheckResult],
    verbose: bool,
    mode: OutputMode,
) -> bool {
    if checks.is_empty() {
        return false;
    }
    println!("\n{}", mode.section_header(title));
    let badge_w = if mode.rich { 3 } else { 7 };
    let detail_budget = if verbose {
        usize::MAX
    } else {
        mode.width.saturating_sub(48 + badge_w).clamp(28, 92)
    };
    let mut any_truncated = false;
    let rows: Vec<Vec<String>> = checks
        .iter()
        .map(|c| {
            let (det, trunc) = if verbose {
                (c.detail.clone(), false)
            } else {
                concise_detail(&c.detail, detail_budget)
            };
            if trunc {
                any_truncated = true;
            }
            vec![
                badge_for_status(&c.status, mode),
                c.id.clone(),
                short_subsystem_label(&c.id).to_string(),
                c.status.clone(),
                det,
            ]
        })
        .collect();
    print!(
        "{}",
        render_aligned_table(&["", "CHECK", "SUBSYSTEM", "STATUS", "DETAIL"], &rows, &mode)
    );
    any_truncated
}

/// Render interactive human TTY output for `cortex doctor`: 2-section aligned table + single
/// deduplicated `ACTIONS NEEDED` block at the bottom on `stdout`.
pub(crate) fn render_doctor_tty(report: &DoctorReport, verbose: bool, mode: OutputMode) {
    let (header_badge, header_status) = if report.exit_code == EXIT_OK
        && !report.workspace_healthy_in_sandbox
    {
        (mode.badge(Badge::Ok), "OK".to_string())
    } else if report.workspace_healthy_in_sandbox {
        (
            mode.badge(Badge::Warn),
            "SANDBOX RESTRICTED (workspace healthy)".to_string(),
        )
    } else {
        (mode.badge(Badge::Fail), report.status.to_ascii_uppercase())
    };
    let scope_note = if report.only_groups.is_empty() {
        String::new()
    } else {
        format!(", only={}", report.only_groups.join(","))
    };
    println!(
        "{header_badge} cortex doctor: {header_status} (v{}, schema={}, embedder={}{scope_note})",
        report.version,
        report.schema_version,
        report.effective_model_id,
    );

    let env_checks: Vec<&DoctorCheckResult> = report
        .checks
        .iter()
        .filter(|c| is_env_section_check(&c.id))
        .collect();
    let gov_checks: Vec<&DoctorCheckResult> = report
        .checks
        .iter()
        .filter(|c| !is_env_section_check(&c.id))
        .collect();

    let trunc_env = render_section_table("Environment & Runtime", &env_checks, verbose, mode);
    let trunc_gov = render_section_table("Harnesses & Governance", &gov_checks, verbose, mode);

    if !report.next_actions.is_empty() {
        println!("\n{}", mode.section_header("ACTIONS NEEDED"));
        for (idx, act) in report.next_actions.iter().enumerate() {
            println!("  {}. [{}] {}", idx + 1, act.ids.join(", "), act.summary);
        }
    }

    let mut optional_notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for chk in &report.checks {
        if chk.status == "ok"
            && let Some(ref rem) = chk.remediation
        {
            let t = rem.trim();
            if !t.is_empty() {
                optional_notes
                    .entry(t.to_string())
                    .or_default()
                    .push(chk.id.clone());
            }
        }
    }
    if !optional_notes.is_empty() {
        println!("\n{}", mode.dim("Notes:"));
        for (note, ids) in optional_notes {
            println!("  - [{}] {}", ids.join(", "), mode.dim(&note));
        }
    }
    if (trunc_env || trunc_gov) && !verbose {
        println!(
            "\n{}",
            mode.dim("Tip: pass --verbose for untruncated check details.")
        );
    }
    if report.exit_code != EXIT_OK && !report.workspace_healthy_in_sandbox
        && let Some(ref msg) = report.error_message
    {
        println!("\ncortex doctor: FAILED — {msg}");
    }
}

/// Render legacy ANSI-free plain output for piped/non-TTY execution, preserving all pinned
/// CI/test assertions (`cortex doctor: OK (...)`).
pub(crate) fn render_doctor_plain(report: &DoctorReport) {
    for chk in &report.checks {
        println!("[{}] {} ({}): {}", chk.id, chk.title, chk.status, chk.detail);
        if let Some(ref rem) = chk.remediation {
            eprintln!("  remediation: {rem}");
        }
    }
    if report.exit_code == EXIT_OK {
        println!("{}", report.format_ok_summary_line());
    } else if let Some(ref msg) = report.error_message {
        eprintln!("cortex doctor: FAILED — {msg}");
    }
}
