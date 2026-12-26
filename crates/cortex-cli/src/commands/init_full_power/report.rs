//! Full-Power Setup disclosure text, outcomes, and the human / JSON summary.

#![forbid(unsafe_code)]

use super::{E5_MODEL_ID, Host};
use crate::fmt::{Badge, OutputMode, render_aligned_table};
use crate::tui::escape_for_terminal_review;
use cortex_core::Sensitivity;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Disclosure lines for the parts that apply. `repo` must already be terminal-escaped.
pub(crate) fn disclosure_lines(
    repo: &str,
    scip_offered: bool,
    model_offered: bool,
    explicit: bool,
) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        "Full-Power Setup (optional)".to_string(),
        format!("  Repository: {repo}"),
        "  Agent sessions run as cloud_llm unless verified strictly_local, so local_only data stays hidden.".to_string(),
    ];
    if scip_offered {
        lines.extend([
            "  - Add `scip_sensitivity: shareable` to _genesis/constitution.yaml".to_string(),
            "    After `cortex scip index`, symbol names, signatures, and docstrings can reach your model provider.".to_string(),
            "    Always local: .env*, .git, .cortex, .ssh, .aws and other secret/governance paths.".to_string(),
            "    Revoke any time: set `scip_sensitivity: local_only` (applies on the next request).".to_string(),
            "    Already strictly_local (e.g. OpenCode/Pi on a local model)? You can skip this.".to_string(),
        ]);
    }
    if model_offered {
        lines.push(format!(
            "  - Install pinned {E5_MODEL_ID} (SHA-256 verified download) for better recall and U-Gate v2"
        ));
        if explicit && scip_offered {
            lines.push(
                "    (installed even if you skip the PIN, because you passed --full-power)"
                    .to_string(),
            );
        }
    }
    lines
}

/// Outcome of the SCIP part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScipOutcome {
    /// Confirmed on `/dev/tty`; becomes `Written`, `Kept`, or `Skipped` once applied.
    Approved,
    Written,
    Kept(Sensitivity),
    Declined,
    Skipped(String),
}

/// Outcome of the model part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModelOutcome {
    /// Accepted; becomes `Installed` or `Failed` once the install runs.
    Pending,
    Installed,
    Present,
    Declined,
    Failed(String),
    Skipped(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub scip: ScipOutcome,
    pub model: ModelOutcome,
    /// A `strictly_local` lock or computed controls keep SCIP and rules local regardless.
    pub strictly_local_floor: bool,
}

impl Outcome {
    pub(crate) fn new(scip: ScipOutcome, model: ModelOutcome) -> Self {
        Self {
            scip,
            model,
            strictly_local_floor: false,
        }
    }

    fn scip_label(&self) -> String {
        match &self.scip {
            ScipOutcome::Approved => "skipped:not applied".into(),
            ScipOutcome::Written => "written".into(),
            ScipOutcome::Kept(v) => format!("kept:{}", v.as_str()),
            ScipOutcome::Declined => "declined".into(),
            ScipOutcome::Skipped(r) => format!("skipped:{r}"),
        }
    }

    fn model_label(&self) -> String {
        match &self.model {
            ModelOutcome::Pending => "skipped:not run".into(),
            ModelOutcome::Installed => "installed".into(),
            ModelOutcome::Present => "present".into(),
            ModelOutcome::Declined => "declined".into(),
            ModelOutcome::Failed(r) => format!("failed:{r}"),
            ModelOutcome::Skipped(r) => format!("skipped:{r}"),
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({ "scip": self.scip_label(), "e5": self.model_label() })
    }

    /// Summary and next-step lines for plain / non-TTY human output (`ADR-20261224-1C58C2` §6).
    pub(crate) fn summary_lines(&self) -> Vec<String> {
        let scip = escape_for_terminal_review(&self.scip_label()).0;
        let model = escape_for_terminal_review(&self.model_label()).0;
        let mut lines = vec![format!("  full-power: scip={scip} e5={model}")];
        self.append_next_step_lines(&mut lines);
        lines
    }

    fn append_next_step_lines(&self, lines: &mut Vec<String>) {
        if self.scip == ScipOutcome::Written {
            lines.push(
                "  next: run `cortex scip index` so cloud agents can see code symbols.".into(),
            );
        }
        if self.model == ModelOutcome::Installed {
            lines.push(
                "  next: if the daemon is running, `cortex service restart` loads the new embedder."
                    .into(),
            );
        }
        let cloud_visible = matches!(
            self.scip,
            ScipOutcome::Written | ScipOutcome::Kept(Sensitivity::Shareable | Sensitivity::Public)
        );
        if cloud_visible && !self.strictly_local_floor {
            lines.push(
                "  note: rules stay local_only by default; approve with `--sensitivity shareable` for cloud agents to recall them."
                    .into(),
            );
        }
    }

    fn scip_table_row(&self, mode: &OutputMode) -> Vec<String> {
        let (badge, state_styled, detail) = match &self.scip {
            ScipOutcome::Written => (
                mode.badge(Badge::Ok),
                mode.green(&format!("{:<9}", "written")),
                "scip_sensitivity: shareable written to _genesis/constitution.yaml".to_string(),
            ),
            ScipOutcome::Kept(v) => (
                mode.badge(Badge::Ok),
                mode.cyan(&format!("{:<9}", "kept")),
                format!("existing explicit scip_sensitivity: {}", v.as_str()),
            ),
            ScipOutcome::Declined => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "declined")),
                "remained unset (default local_only)".to_string(),
            ),
            ScipOutcome::Approved => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "skipped")),
                "not applied".to_string(),
            ),
            ScipOutcome::Skipped(r) => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "skipped")),
                escape_for_terminal_review(r).0,
            ),
        };
        vec!["SCIP ceiling".to_string(), format!("{badge} {state_styled}"), detail]
    }

    fn model_table_row(&self, mode: &OutputMode) -> Vec<String> {
        let (badge, state_styled, detail) = match &self.model {
            ModelOutcome::Installed => (
                mode.badge(Badge::Ok),
                mode.green(&format!("{:<9}", "installed")),
                format!("pinned {E5_MODEL_ID} weights verified and installed"),
            ),
            ModelOutcome::Present => (
                mode.badge(Badge::Ok),
                mode.cyan(&format!("{:<9}", "present")),
                format!("{E5_MODEL_ID} weights already present"),
            ),
            ModelOutcome::Declined => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "declined")),
                "skipped neural model download".to_string(),
            ),
            ModelOutcome::Pending => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "skipped")),
                "not run".to_string(),
            ),
            ModelOutcome::Failed(r) => (
                mode.badge(Badge::Warn),
                mode.yellow(&format!("{:<9}", "failed")),
                escape_for_terminal_review(r).0,
            ),
            ModelOutcome::Skipped(r) => (
                mode.badge(Badge::Skipped),
                mode.dim(&format!("{:<9}", "skipped")),
                escape_for_terminal_review(r).0,
            ),
        };
        vec![
            "Neural embedder".to_string(),
            format!("{badge} {state_styled}"),
            detail,
        ]
    }

    /// Render the Full-Power Setup summary adapting cleanly to TTY vs. plain/piped output:
    /// - Plain/non-TTY preserves exact `ADR-20261224-1C58C2` §6 single-line parity with 0 ANSI.
    /// - Interactive TTY renders an aligned enabled/skipped summary table plus next steps.
    pub(crate) fn render_summary(&self, mode: &OutputMode) -> Vec<String> {
        if !mode.rich {
            return self.summary_lines();
        }
        let scip = escape_for_terminal_review(&self.scip_label()).0;
        let model = escape_for_terminal_review(&self.model_label()).0;
        let mut lines = vec![
            format!("  {}", mode.section_header("Full-Power Setup")),
            format!(
                "  {}",
                mode.dim(&format!("full-power: scip={scip} e5={model}"))
            ),
        ];
        let rows = vec![self.scip_table_row(mode), self.model_table_row(mode)];
        let table = render_aligned_table(&["COMPONENT", "STATE", "DETAIL"], &rows, mode);
        for row_line in table.lines() {
            lines.push(format!("    {row_line}"));
        }
        self.append_next_step_lines(&mut lines);
        lines
    }

    pub(crate) fn print_summary(&self) {
        let mode = OutputMode::detect_stdout();
        for line in self.render_summary(&mode) {
            println!("{line}");
        }
    }
}

/// Install the pinned embedder when the model decision is pending. Never fails `cortex init`.
pub(crate) fn run_model_phase(
    outcome: &mut Outcome,
    cortex_home: Option<PathBuf>,
    host: &mut dyn Host,
) {
    if outcome.model != ModelOutcome::Pending {
        return;
    }
    outcome.model = match host.install_model(cortex_home) {
        Ok(()) => ModelOutcome::Installed,
        Err(e) => {
            eprintln!(
                "cortex init: {E5_MODEL_ID} install failed: {e}\n  offline hosts: cortex toolchain install {E5_MODEL_ID} --from-dir <DIR>"
            );
            ModelOutcome::Failed(e)
        }
    };
}
