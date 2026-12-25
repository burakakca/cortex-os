//! Opt-in Full-Power Setup for `cortex init`: a PIN-confirmed `scip_sensitivity: shareable`
//! opt-in for an unset Tier-1 constitution field plus a non-fatal pinned `multilingual-e5-small`
//! install, offered for the modern harness targets (`antigravity`, `claude`, `cursor`,
//! `opencode`, `pi`, `all`) and never for the deprecated Legacy Gemini CLI target
//! (`ADR-20261224-1C58C2`).
//!
//! The SCIP part only fills an unset field, never writes `public`, and is skipped whenever
//! `policy.lock.json` or `_genesis/maintainers.toml` exists, or the controls this run computes
//! lock `egress_mode=strictly_local`. Planning and the prompt happen before any workspace write;
//! an existing constitution is restored if `cortex init` fails before the change is committed.

#![forbid(unsafe_code)]

mod host;
mod report;
mod yaml;

pub(crate) use host::{Host, SystemHost, TtyError};
#[cfg(test)]
pub(crate) use host::{classify_tty_error, pin_exchange, yes_no_exchange};
pub(crate) use report::{ModelOutcome, Outcome, ScipOutcome};
#[cfg(test)]
pub(crate) use yaml::{append_scip_shareable, scip_key_problem};

use cortex_core::policy_ratchet::{
    POLICY_LOCK_FILENAME, egress_strictness_rank_exact, policy_lock_egress_strictly_local,
    verify_policy_lock_nofollow,
};
use cortex_core::{Constitution, Sensitivity};
use std::borrow::Cow;
use std::io;
use std::path::{Path, PathBuf};

/// Pinned embedder model installed by the Full-Power Setup.
pub(crate) const E5_MODEL_ID: &str = "multilingual-e5-small";
const SKIP_LOCKED: &str = "policy.lock.json seals the constitution; propose `scip_sensitivity: shareable` in a reviewed PR";
const SKIP_UNVERIFIED: &str = "policy.lock.json failed verification; run `cortex doctor`";
const SKIP_TEAM: &str = "team-governed (_genesis/maintainers.toml); propose `scip_sensitivity: shareable` in a reviewed PR";
const SKIP_STRICT: &str = "policy locks egress_mode=strictly_local";
const SKIP_JSON: &str = "`--json` runs never prompt; re-run without `--json` to enable";

/// How the step was requested for this `cortex init` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// Not requested and not offered.
    Off,
    /// Interactive offer during `--target` bootstrap.
    Offer,
    /// Explicit `--full-power`.
    Explicit,
}

/// Inputs that decide whether the interactive offer or an explicit run applies.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TriggerInputs {
    pub full_power: bool,
    pub no_full_power: bool,
    pub has_target: bool,
    /// Deprecated Legacy Gemini CLI target (`gemini` / `gemini-legacy`), which never gets the offer.
    pub legacy_gemini_target: bool,
    pub contributor: bool,
    pub json: bool,
    pub custom_constitution_path: bool,
    pub interactive_terminal: bool,
}

pub(crate) fn resolve_trigger(i: TriggerInputs) -> Trigger {
    if i.contributor || i.custom_constitution_path || i.no_full_power || i.legacy_gemini_target {
        Trigger::Off
    } else if i.full_power {
        Trigger::Explicit
    } else if i.has_target && !i.json && i.interactive_terminal {
        Trigger::Offer
    } else {
        Trigger::Off
    }
}

/// SCIP visibility part of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScipPart {
    Offer,
    Kept(Sensitivity),
    Skipped(Cow<'static, str>),
}

/// Embedder part of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModelPart {
    Offer,
    Present,
    Skipped(&'static str),
}

/// What the constitution looks like when the SCIP part would run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConstitutionState {
    Missing,
    /// Generated from a template earlier in this run (always without `scip_sensitivity`).
    Generating,
    /// On disk with this parsed `scip_sensitivity` and an optional pre-prompt append blocker.
    OnDisk(Option<Sensitivity>, Option<Cow<'static, str>>),
}

/// State of an on-disk `policy.lock.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockState {
    /// Verified, and effective controls or `parent_controls_floor` lock `strictly_local`.
    StrictlyLocal,
    /// Verified without a `strictly_local` floor.
    Sealed,
    /// Present but failed verification.
    Unverified,
}

/// Facts gathered from the workspace before any prompt.
#[derive(Debug, Clone)]
pub(crate) struct PlanInputs {
    pub constitution: ConstitutionState,
    pub team_governed: bool,
    pub lock: Option<LockState>,
    pub controls_strictly_local: bool,
    /// `false` for `--json` runs, which never prompt and therefore never relax SCIP visibility.
    pub prompt_allowed: bool,
    pub model: ModelPart,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub scip: ScipPart,
    pub model: ModelPart,
}

pub(crate) fn plan(inputs: &PlanInputs) -> Plan {
    let unset = match &inputs.constitution {
        ConstitutionState::Missing => Err(ScipPart::Skipped(Cow::Borrowed(
            "no _genesis/constitution.yaml (run `cortex init --target <harness> --full-power`)",
        ))),
        ConstitutionState::OnDisk(Some(existing), _) => Err(ScipPart::Kept(*existing)),
        ConstitutionState::OnDisk(None, Some(problem)) => Err(ScipPart::Skipped(problem.clone())),
        ConstitutionState::OnDisk(None, None) | ConstitutionState::Generating => Ok(()),
    };
    let scip = match (unset, inputs.lock) {
        (Err(part), _) => part,
        (Ok(()), Some(LockState::StrictlyLocal)) => ScipPart::Skipped(Cow::Borrowed(SKIP_STRICT)),
        (Ok(()), _) if inputs.controls_strictly_local => {
            ScipPart::Skipped(Cow::Borrowed(SKIP_STRICT))
        }
        (Ok(()), Some(LockState::Unverified)) => ScipPart::Skipped(Cow::Borrowed(SKIP_UNVERIFIED)),
        (Ok(()), Some(LockState::Sealed)) => ScipPart::Skipped(Cow::Borrowed(SKIP_LOCKED)),
        (Ok(()), None) if inputs.team_governed => ScipPart::Skipped(Cow::Borrowed(SKIP_TEAM)),
        (Ok(()), None) if !inputs.prompt_allowed => ScipPart::Skipped(Cow::Borrowed(SKIP_JSON)),
        (Ok(()), None) => ScipPart::Offer,
    };
    Plan {
        scip,
        model: inputs.model.clone(),
    }
}

/// Whether a computed or locked `egress_mode` blocks cloud SCIP visibility. Anything other than
/// the exact canonical `cloud_llm` fails closed (`ADR-0026` exact egress ranks).
pub(crate) fn egress_floor_blocks(egress: &str) -> bool {
    egress_strictness_rank_exact(egress).map_or(true, |rank| rank >= 2)
}

/// Decide both parts with at most one prompt (`Err` = `/dev/tty` tamper -> `EXIT 78`).
pub(crate) fn decide(
    plan: &Plan,
    trigger: Trigger,
    repo: &str,
    host: &mut dyn Host,
) -> Result<Outcome, String> {
    let explicit = trigger == Trigger::Explicit;
    let model_offered = plan.model == ModelPart::Offer;
    let needs_tty = plan.scip == ScipPart::Offer || (model_offered && !explicit);
    let tty = if needs_tty {
        host.tty_available()?
    } else {
        false
    };
    let scip_offered = plan.scip == ScipPart::Offer && tty;
    let mut scip = match &plan.scip {
        ScipPart::Kept(s) => ScipOutcome::Kept(*s),
        ScipPart::Skipped(r) => ScipOutcome::Skipped(r.as_ref().to_string()),
        ScipPart::Offer if !tty => {
            ScipOutcome::Skipped("needs an interactive terminal for the PIN".to_string())
        }
        ScipPart::Offer => ScipOutcome::Declined,
    };
    let mut model = match &plan.model {
        ModelPart::Present => ModelOutcome::Present,
        ModelPart::Skipped(r) => ModelOutcome::Skipped((*r).to_string()),
        ModelPart::Offer if explicit => ModelOutcome::Pending,
        ModelPart::Offer if !tty => {
            ModelOutcome::Skipped("needs an interactive terminal".to_string())
        }
        ModelPart::Offer => ModelOutcome::Declined,
    };
    let model_needs_answer = model == ModelOutcome::Declined;
    if !scip_offered && !model_needs_answer {
        return Ok(Outcome::new(scip, model));
    }
    let lines = report::disclosure_lines(repo, scip_offered, model_offered, explicit);
    let answer = if scip_offered {
        host.pin(&lines)
    } else {
        host.yes_no(&lines)
    };
    match answer {
        Ok(true) => {
            if scip_offered {
                scip = ScipOutcome::Approved;
            }
            if model_needs_answer {
                model = ModelOutcome::Pending;
            }
        }
        Ok(false) => {}
        Err(TtyError::Tamper(msg)) => return Err(msg),
        Err(TtyError::Unavailable(e)) => {
            if scip_offered {
                scip = ScipOutcome::Skipped(e.clone());
            }
            if model_needs_answer {
                model = ModelOutcome::Skipped(e);
            }
        }
    }
    Ok(Outcome::new(scip, model))
}

/// Workspace facts the SCIP decision was based on; re-checked after the PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    raw: Option<String>,
    lock_exists: bool,
    team_governed: bool,
}

fn take_snapshot(workspace: &Path) -> io::Result<Snapshot> {
    Ok(Snapshot {
        raw: Constitution::read_yaml_text_from_workspace(workspace)?,
        lock_exists: path_exists(&workspace.join(POLICY_LOCK_FILENAME))?,
        team_governed: path_exists(&workspace.join("_genesis").join("maintainers.toml"))?,
    })
}

fn path_exists(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Context `cortex init` passes to [`start`].
pub(crate) struct StartContext<'a> {
    pub full_power: bool,
    pub no_full_power: bool,
    pub has_target: bool,
    pub json: bool,
    pub contributor: bool,
    pub legacy_gemini_target: bool,
    pub custom_constitution_path: bool,
    /// This run writes a template constitution.
    pub generating: bool,
    /// Egress mode of controls this run computes (`--write-policy-lock`, `--template`,
    /// `--preset`, or `--parent-policy`), if any.
    pub controls_egress: Option<&'a str>,
    pub cortex_home: Option<PathBuf>,
}

/// Planned and confirmed Full-Power Setup. Dropping it after [`Prepared::apply_existing`] wrote
/// an operator constitution, without [`Prepared::commit`], restores the original bytes.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub outcome: Outcome,
    workspace: PathBuf,
    generating: bool,
    cortex_home: Option<PathBuf>,
    snapshot: Snapshot,
    restore: Option<Restore>,
}

/// Original and written constitution text kept until [`Prepared::commit`].
#[derive(Debug)]
struct Restore {
    original: String,
    written: String,
}

/// Resolve the trigger, then plan and confirm both parts with zero workspace writes. `Err` is a
/// tamper message (`EXIT 78`); every other problem becomes a skip or `Ok(None)`.
pub(crate) fn start(
    workspace: &Path,
    ctx: StartContext<'_>,
    host: &mut dyn Host,
) -> Result<Option<Prepared>, String> {
    let trigger = resolve_trigger(TriggerInputs {
        full_power: ctx.full_power,
        no_full_power: ctx.no_full_power,
        has_target: ctx.has_target,
        legacy_gemini_target: ctx.legacy_gemini_target,
        contributor: ctx.contributor,
        json: ctx.json,
        custom_constitution_path: ctx.custom_constitution_path,
        interactive_terminal: host.interactive(),
    });
    if trigger == Trigger::Off {
        if ctx.full_power && ctx.custom_constitution_path {
            eprintln!("cortex init: Full-Power Setup skipped for a custom constitution path");
        }
        return Ok(None);
    }
    match prepare(workspace, trigger, &ctx, host) {
        Ok(p) => Ok(Some(p)),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(e.to_string()),
        Err(e) => {
            eprintln!("cortex init: Full-Power Setup skipped: {e}");
            Ok(None)
        }
    }
}

fn prepare(
    workspace: &Path,
    trigger: Trigger,
    ctx: &StartContext<'_>,
    host: &mut dyn Host,
) -> io::Result<Prepared> {
    let snapshot = take_snapshot(workspace)?;
    let constitution = match (ctx.generating, snapshot.raw.as_deref()) {
        (true, existing) => match existing
            .and_then(|text| Constitution::from_yaml_str(text).ok())
            .and_then(|c| c.scip_sensitivity)
        {
            // A template rewrite keeps an explicit value instead of offering to relax it.
            Some(explicit) => ConstitutionState::OnDisk(Some(explicit), None),
            None => ConstitutionState::Generating,
        },
        (false, None) => ConstitutionState::Missing,
        (false, Some(text)) => {
            let parsed = Constitution::from_yaml_str(text)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
            let problem = if parsed.scip_sensitivity.is_none() {
                yaml::append_scip_shareable(text).err().map(Cow::Owned)
            } else {
                None
            };
            ConstitutionState::OnDisk(parsed.scip_sensitivity, problem)
        }
    };
    let lock = snapshot
        .lock_exists
        .then(|| match verify_policy_lock_nofollow(workspace) {
            Ok(Some(l)) => match policy_lock_egress_strictly_local(&l) {
                Ok(true) => LockState::StrictlyLocal,
                Ok(false) => LockState::Sealed,
                Err(_) => LockState::Unverified,
            },
            Ok(None) | Err(_) => LockState::Unverified,
        });
    let inputs = PlanInputs {
        constitution,
        team_governed: snapshot.team_governed,
        lock,
        controls_strictly_local: ctx.controls_egress.is_some_and(egress_floor_blocks),
        prompt_allowed: !ctx.json,
        model: host.probe_model(ctx.cortex_home.as_deref()),
    };
    let repo = crate::tui::sanitize::escape_for_terminal_review(&workspace.display().to_string()).0;
    let mut outcome = decide(&plan(&inputs), trigger, &repo, host)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    outcome.strictly_local_floor =
        lock == Some(LockState::StrictlyLocal) || inputs.controls_strictly_local;
    Ok(Prepared {
        outcome,
        workspace: workspace.to_path_buf(),
        generating: ctx.generating,
        cortex_home: ctx.cortex_home.clone(),
        snapshot,
        restore: None,
    })
}

impl Prepared {
    /// Re-check every predicate after the human answered. Drift or a non-tamper read error
    /// skips the SCIP part; tamper (`PermissionDenied`) is returned as `Err`.
    fn revalidate(&mut self) -> Result<bool, String> {
        if self.outcome.scip != ScipOutcome::Approved {
            return Ok(false);
        }
        match take_snapshot(&self.workspace) {
            Ok(now) if now == self.snapshot => Ok(true),
            Ok(_) => {
                self.outcome.scip = ScipOutcome::Skipped(
                    "workspace changed while waiting for confirmation; re-run `cortex init --full-power`".into(),
                );
                Ok(false)
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(e.to_string()),
            Err(e) => {
                self.outcome.scip = ScipOutcome::Skipped(e.to_string());
                Ok(false)
            }
        }
    }

    /// Stamp `shareable` on a constitution generated in this run, before it is rendered. An
    /// explicit value from the file being replaced is carried over instead.
    pub(crate) fn stamp_generated(&mut self, doc: &mut Constitution) -> Result<(), String> {
        if !self.generating {
            return Ok(());
        }
        if let ScipOutcome::Kept(explicit) = self.outcome.scip {
            doc.scip_sensitivity.get_or_insert(explicit);
            return Ok(());
        }
        if !self.revalidate()? {
            return Ok(());
        }
        self.outcome.scip = match doc.scip_sensitivity {
            Some(existing) => ScipOutcome::Kept(existing),
            None => {
                doc.scip_sensitivity = Some(Sensitivity::Shareable);
                ScipOutcome::Written
            }
        };
        Ok(())
    }

    /// Append `shareable` to an existing operator constitution and arm the restore-on-drop
    /// guard. Non-tamper failures become a skipped outcome without writing.
    pub(crate) fn apply_existing(&mut self) -> Result<(), String> {
        if self.generating || !self.revalidate()? {
            return Ok(());
        }
        let raw = self.snapshot.raw.clone().unwrap_or_default();
        let workspace = self.workspace.clone();
        let result = yaml::append_scip_shareable(&raw)
            .map_err(io::Error::other)
            .and_then(|next| {
                crate::upgrade::manifest::ensure_manifest_allows_write_for_current_cli(&workspace)?;
                Constitution::write_yaml_text_to_workspace_nofollow(&workspace, &next)?;
                Ok(next)
            });
        self.outcome.scip = match result {
            Ok(written) => {
                self.restore = Some(Restore {
                    original: raw,
                    written,
                });
                ScipOutcome::Written
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e.to_string()),
            Err(e) => ScipOutcome::Skipped(e.to_string()),
        };
        Ok(())
    }

    /// Keep the written constitution (disarm the restore guard).
    pub(crate) fn commit(&mut self) {
        self.restore = None;
    }

    /// Install the pinned embedder when the model decision is pending. Never fails `cortex init`.
    pub(crate) fn run_model_phase(&mut self, host: &mut dyn Host) {
        report::run_model_phase(&mut self.outcome, self.cortex_home.clone(), host);
    }
}

/// Format a tamper message without duplicating an existing `POLICY_TAMPER_DETECTED:` prefix.
pub(crate) fn format_tamper_error(msg: &str) -> String {
    if msg.starts_with("POLICY_TAMPER_DETECTED:") {
        msg.to_string()
    } else {
        format!("POLICY_TAMPER_DETECTED: {msg}")
    }
}

/// Re-verify after any blocking `/dev/tty` prompt that `policy.lock.json` neither appeared nor
/// mutated when `--write-policy-lock` runs without `--force-reset-policy` (`ADR-0024` §3.3).
pub(crate) fn verify_policy_lock_unchanged_post_prompt(
    workspace: &Path,
    expected_lock_blake3: Option<&str>,
    write_policy_lock: bool,
    force_reset_policy: bool,
) -> Result<(), String> {
    if !write_policy_lock || force_reset_policy {
        return Ok(());
    }
    match expected_lock_blake3 {
        None => match std::fs::symlink_metadata(workspace.join(POLICY_LOCK_FILENAME)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(format!(
                "`{POLICY_LOCK_FILENAME}` appeared while waiting for confirmation; re-run `cortex init` so ratchet checks evaluate the new lockfile"
            )),
            Err(e) => Err(format!("failed checking `{POLICY_LOCK_FILENAME}`: {e}")),
        },
        Some(expected_hex) => match verify_policy_lock_nofollow(workspace)? {
            Some(current) if current.lock_blake3 == expected_hex => Ok(()),
            Some(_) => Err(format!(
                "`{POLICY_LOCK_FILENAME}` changed while waiting for confirmation; re-run `cortex init` so ratchet checks evaluate the updated lockfile"
            )),
            None => Err(format!(
                "`{POLICY_LOCK_FILENAME}` disappeared while waiting for confirmation; re-run `cortex init`"
            )),
        },
    }
}

/// Re-verify `ADR-0024` §3.3 clobber-before-fail invariants after any blocking `/dev/tty` prompt,
/// carry over an explicit `scip_sensitivity` from a replaced on-disk constitution across all runs
/// (including `--no-full-power` / non-interactive runs), and stamp Full-Power `shareable` when
/// approved.
pub(crate) fn prepare_generated_constitution_write(
    workspace: &Path,
    tpl_doc: &mut Constitution,
    full_power: Option<&mut Prepared>,
    write_policy_lock: bool,
    is_contributor: bool,
    custom_constitution_path: bool,
    auto_default_constitution: bool,
) -> Result<(), String> {
    if !is_contributor && !custom_constitution_path {
        if !write_policy_lock {
            let lock_path = workspace.join(POLICY_LOCK_FILENAME);
            match std::fs::symlink_metadata(&lock_path) {
                Ok(_) => {
                    return Err(format!(
                        "refusing to mutate `_genesis/constitution.yaml` because `{POLICY_LOCK_FILENAME}` appeared without `--write-policy-lock`"
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!("failed checking `{POLICY_LOCK_FILENAME}`: {e}"));
                }
            }
        }
        if auto_default_constitution {
            match super::init_bootstrap::workspace_has_constitution_nofollow(workspace) {
                Ok(true) => {
                    return Err(
                        "refusing to overwrite `_genesis/constitution.yaml` that appeared while waiting for confirmation".into(),
                    );
                }
                Ok(false) => {}
                Err((_, msg)) => return Err(msg),
            }
        } else {
            match Constitution::read_yaml_text_from_workspace(workspace) {
                Ok(Some(existing_raw)) => {
                    if let Ok(existing_doc) = Constitution::from_yaml_str(&existing_raw)
                        && let Some(explicit) = existing_doc.scip_sensitivity
                    {
                        tpl_doc.scip_sensitivity.get_or_insert(explicit);
                    }
                }
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e.to_string()),
                Err(_) => {}
            }
        }
    }
    if let Some(prepared) = full_power {
        prepared.stamp_generated(tpl_doc)?;
    }
    Ok(())
}

impl Drop for Prepared {
    /// Restore the operator's original bytes only while the file still holds exactly what this run
    /// wrote and no `policy.lock.json` has appeared; otherwise warn and leave the newer state.
    fn drop(&mut self) {
        let Some(Restore { original, written }) = self.restore.take() else {
            return;
        };
        let current = Constitution::read_yaml_text_from_workspace(&self.workspace)
            .ok()
            .flatten();
        let lock_appeared = path_exists(&self.workspace.join(POLICY_LOCK_FILENAME)).unwrap_or(true);
        if current.as_deref() != Some(written.as_str()) || lock_appeared {
            eprintln!(
                "cortex init: _genesis/constitution.yaml or policy.lock.json changed after the failed run; review the `scip_sensitivity: shareable` line manually"
            );
            return;
        }
        match Constitution::write_yaml_text_to_workspace_nofollow(&self.workspace, &original) {
            Ok(_) => {
                eprintln!("cortex init: restored _genesis/constitution.yaml after a failed run")
            }
            Err(e) => eprintln!(
                "cortex init: failed restoring _genesis/constitution.yaml ({e}); remove the `scip_sensitivity: shareable` line manually"
            ),
        }
    }
}

#[cfg(test)]
#[path = "init_full_power_tests.rs"]
mod tests;
