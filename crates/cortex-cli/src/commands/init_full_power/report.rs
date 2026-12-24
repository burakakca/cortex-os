//! Full-Power Setup disclosure text, outcomes, and the human / JSON summary.

#![forbid(unsafe_code)]

use super::{E5_MODEL_ID, Host};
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

    /// Summary and next-step lines for human output.
    pub(crate) fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "  full-power: scip={} e5={}",
            self.scip_label(),
            self.model_label()
        )];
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
        lines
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
