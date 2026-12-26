use super::*;
use crate::cli::InitArgs;
use crate::cli::args_hooks::BootstrapTarget;
use crate::commands::init_cmd::run_init_with_template_and_host;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
    write_policy_lock_nofollow,
};
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;

#[derive(Default)]
struct FakeHost {
    interactive: bool,
    tty: bool,
    tty_tamper: Option<String>,
    pin_answer: Option<Result<bool, TtyError>>,
    yes_no_answer: Option<Result<bool, TtyError>>,
    model: Option<ModelPart>,
    install_result: Option<Result<(), String>>,
    pins: Vec<Vec<String>>,
    yes_nos: Vec<Vec<String>>,
    installs: usize,
}

impl Host for FakeHost {
    fn interactive(&mut self) -> bool {
        self.interactive
    }
    fn tty_available(&mut self) -> Result<bool, String> {
        if let Some(ref msg) = self.tty_tamper {
            return Err(msg.clone());
        }
        Ok(self.tty)
    }
    fn pin(&mut self, lines: &[String]) -> Result<bool, TtyError> {
        self.pins.push(lines.to_vec());
        self.pin_answer.clone().unwrap_or(Ok(false))
    }
    fn yes_no(&mut self, lines: &[String]) -> Result<bool, TtyError> {
        self.yes_nos.push(lines.to_vec());
        self.yes_no_answer.clone().unwrap_or(Ok(false))
    }
    fn probe_model(&mut self, _cortex_home: Option<&Path>) -> ModelPart {
        self.model.clone().unwrap_or(ModelPart::Present)
    }
    fn install_model(&mut self, _cortex_home: Option<PathBuf>) -> Result<(), String> {
        self.installs += 1;
        self.install_result.clone().unwrap_or(Ok(()))
    }
}

fn confirming_host() -> FakeHost {
    FakeHost {
        tty: true,
        pin_answer: Some(Ok(true)),
        ..Default::default()
    }
}

fn scratch(label: &str) -> PathBuf {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let dir = std::env::temp_dir().join(format!("cortex-full-power-{label}-{}", &nonce[..16]));
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn cortex_home(base: &Path) -> PathBuf {
    let ch = base.join("cortex-home");
    fs::create_dir_all(&ch).expect("cortex home");
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).expect("chmod");
    ch
}

const COMMENTED: &str = "# team notes: keep this comment\n";

fn write_constitution(ws: &Path, with_comment: bool) -> String {
    let doc = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo/app"));
    doc.write_to_workspace_nofollow(ws)
        .expect("write constitution");
    let path = ws.join("_genesis/constitution.yaml");
    if with_comment {
        let body = format!("{COMMENTED}{}", fs::read_to_string(&path).unwrap());
        fs::write(&path, &body).unwrap();
    }
    fs::read_to_string(&path).unwrap()
}

fn constitution_text(ws: &Path) -> String {
    fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap()
}

fn plan_inputs(constitution: ConstitutionState) -> PlanInputs {
    PlanInputs {
        constitution,
        team_governed: false,
        lock: None,
        controls_strictly_local: false,
        prompt_allowed: true,
        model: ModelPart::Offer,
    }
}

fn prepare_for(
    ws: &Path,
    generating: bool,
    controls_egress: Option<&str>,
    host: &mut FakeHost,
) -> io::Result<Prepared> {
    prepare_with_json(ws, generating, controls_egress, false, host)
}

fn prepare_with_json(
    ws: &Path,
    generating: bool,
    controls_egress: Option<&str>,
    json: bool,
    host: &mut FakeHost,
) -> io::Result<Prepared> {
    let ctx = StartContext {
        full_power: true,
        no_full_power: false,
        has_target: false,
        json,
        contributor: false,
        legacy_gemini_target: false,
        custom_constitution_path: false,
        generating,
        controls_egress,
        cortex_home: None,
    };
    prepare(ws, Trigger::Explicit, &ctx, host)
}

#[test]
fn trigger_matrix_respects_flags_json_terminal_and_legacy_gemini() {
    let base = TriggerInputs {
        has_target: true,
        interactive_terminal: true,
        ..Default::default()
    };
    assert_eq!(resolve_trigger(base), Trigger::Offer);
    for off in [
        TriggerInputs { json: true, ..base },
        TriggerInputs {
            interactive_terminal: false,
            ..base
        },
        TriggerInputs {
            has_target: false,
            ..base
        },
        TriggerInputs {
            no_full_power: true,
            ..base
        },
        TriggerInputs {
            legacy_gemini_target: true,
            ..base
        },
        TriggerInputs {
            legacy_gemini_target: true,
            full_power: true,
            ..base
        },
        TriggerInputs {
            contributor: true,
            full_power: true,
            ..base
        },
        TriggerInputs {
            custom_constitution_path: true,
            full_power: true,
            ..base
        },
    ] {
        assert_eq!(resolve_trigger(off), Trigger::Off, "{off:?}");
    }
    let explicit = TriggerInputs {
        full_power: true,
        ..TriggerInputs::default()
    };
    assert_eq!(resolve_trigger(explicit), Trigger::Explicit);
}

#[test]
fn plan_offers_only_unset_unlocked_non_team_constitutions() {
    assert_eq!(
        plan(&plan_inputs(ConstitutionState::Generating)).scip,
        ScipPart::Offer
    );
    assert_eq!(
        plan(&plan_inputs(ConstitutionState::OnDisk(None, None))).scip,
        ScipPart::Offer
    );
    assert!(matches!(
        plan(&plan_inputs(ConstitutionState::Missing)).scip,
        ScipPart::Skipped(_)
    ));
    for kept in [
        Sensitivity::LocalOnly,
        Sensitivity::Shareable,
        Sensitivity::Public,
    ] {
        let p = plan(&plan_inputs(ConstitutionState::OnDisk(Some(kept), None)));
        assert_eq!(p.scip, ScipPart::Kept(kept));
    }
    let bad_key = plan(&plan_inputs(ConstitutionState::OnDisk(
        None,
        Some(Cow::Borrowed("bad key")),
    )));
    assert_eq!(bad_key.scip, ScipPart::Skipped(Cow::Borrowed("bad key")));
    let with = |f: fn(&mut PlanInputs)| {
        let mut i = plan_inputs(ConstitutionState::Generating);
        f(&mut i);
        plan(&i).scip
    };
    assert_eq!(
        with(|i| i.team_governed = true),
        ScipPart::Skipped(Cow::Borrowed(SKIP_TEAM))
    );
    assert_eq!(
        with(|i| i.lock = Some(LockState::Sealed)),
        ScipPart::Skipped(Cow::Borrowed(SKIP_LOCKED))
    );
    assert_eq!(
        with(|i| i.lock = Some(LockState::Unverified)),
        ScipPart::Skipped(Cow::Borrowed(SKIP_UNVERIFIED))
    );
    assert_eq!(
        with(|i| i.lock = Some(LockState::StrictlyLocal)),
        ScipPart::Skipped(Cow::Borrowed(SKIP_STRICT))
    );
    assert_eq!(
        with(|i| i.controls_strictly_local = true),
        ScipPart::Skipped(Cow::Borrowed(SKIP_STRICT))
    );
    assert_eq!(
        with(|i| i.prompt_allowed = false),
        ScipPart::Skipped(Cow::Borrowed(SKIP_JSON))
    );
    assert!(egress_floor_blocks("strictly_local"));
    assert!(!egress_floor_blocks("cloud_llm"));
    for unknown in ["", "CLOUD_LLM", " cloud_llm", "hybrid"] {
        assert!(egress_floor_blocks(unknown), "{unknown:?} must fail closed");
    }
}

#[test]
fn append_preserves_comments_line_endings_and_only_changes_scip() {
    let ws = scratch("append");
    let raw = write_constitution(&ws, true);
    let out = append_scip_shareable(&raw).expect("append");
    assert!(out.starts_with(COMMENTED));
    assert!(out.ends_with("scip_sensitivity: shareable\n"));
    assert_eq!(
        Constitution::from_yaml_str(&out).unwrap().scip_sensitivity,
        Some(Sensitivity::Shareable)
    );
    let no_trailing = raw.trim_end_matches('\n').to_string();
    assert!(
        append_scip_shareable(&no_trailing)
            .unwrap()
            .contains("\nscip_sensitivity: shareable\n")
    );
    let crlf = raw.replace('\n', "\r\n");
    Constitution::from_yaml_str(&crlf).expect("yaml_lite accepts CRLF constitutions");
    assert!(
        append_scip_shareable(&crlf)
            .unwrap()
            .ends_with("scip_sensitivity: shareable\r\n")
    );
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn append_refuses_existing_null_misspelled_or_multi_document_yaml() {
    let ws = scratch("append-refuse");
    let raw = write_constitution(&ws, false);
    assert!(append_scip_shareable(&format!("{raw}scip_sensitivity: local_only\n")).is_err());
    for empty in [
        "scip_sensitivity:\n",
        "scip_sensitivity: null\n",
        "scip_sensitivity: ~\n",
    ] {
        let doc = format!("{raw}{empty}");
        let parsed = Constitution::from_yaml_str(&doc).expect("empty/null optional field parses");
        assert_eq!(parsed.scip_sensitivity, None, "{empty:?} parses as unset");
        assert!(
            scip_key_problem(&doc).is_some(),
            "{empty:?} must be flagged"
        );
        assert!(append_scip_shareable(&doc).is_err());
    }
    let typo = format!("{raw}scip-sensitivity: local_only\n");
    assert!(scip_key_problem(&typo).is_some());
    assert!(append_scip_shareable(&typo).is_err());
    let multi = format!("{raw}---\nversion: \"9\"\n");
    Constitution::from_yaml_str(&multi).expect("yaml_lite reads the first document");
    assert!(append_scip_shareable(&multi).is_err());
    let indented: String = raw
        .lines()
        .map(|l| {
            if l.trim().is_empty() || l.starts_with('#') {
                format!("{l}\n")
            } else {
                format!("  {l}\n")
            }
        })
        .collect();
    let indented_null = format!("{indented}  scip_sensitivity: null\n");
    assert!(
        scip_key_problem(&indented_null).is_some(),
        "indented root must be refused"
    );
    assert!(append_scip_shareable(&indented_null).is_err());
    assert!(scip_key_problem(&format!("{raw}# scip_sensitivity: shareable\n")).is_none());
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn pin_and_yes_no_exchanges_skip_on_enter_or_mismatch() {
    let lines = vec!["ctx".to_string()];
    let mut out = Vec::new();
    assert!(pin_exchange(&mut Cursor::new("4821\n"), &mut out, &lines, "4821").unwrap());
    assert!(!pin_exchange(&mut Cursor::new("\n"), &mut out, &lines, "4821").unwrap());
    assert!(!pin_exchange(&mut Cursor::new("1111\n"), &mut out, &lines, "4821").unwrap());
    assert!(!pin_exchange(&mut Cursor::new("y\n"), &mut out, &lines, "4821").unwrap());
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("ctx") && rendered.contains("Type 4821 to enable"));
    // An overlong pasted answer is drained to its newline and declined, so the next exchange
    // reads only its own line.
    let mut pasted = Cursor::new(format!("{}\n4821\n", "9".repeat(200)));
    assert!(!pin_exchange(&mut pasted, &mut Vec::new(), &lines, "4821").unwrap());
    assert!(pin_exchange(&mut pasted, &mut Vec::new(), &lines, "4821").unwrap());
    assert!(yes_no_exchange(&mut Cursor::new("Y\n"), &mut Vec::new(), &lines).unwrap());
    assert!(!yes_no_exchange(&mut Cursor::new("\n"), &mut Vec::new(), &lines).unwrap());
}

#[test]
fn decide_uses_one_prompt_and_never_relaxes_without_a_pin() {
    let both = Plan {
        scip: ScipPart::Offer,
        model: ModelPart::Offer,
    };
    let mut yes = confirming_host();
    let o = decide(&both, Trigger::Offer, "/repo", &mut yes).expect("decide ok");
    assert_eq!(
        (o.scip, o.model),
        (ScipOutcome::Approved, ModelOutcome::Pending)
    );
    assert_eq!((yes.pins.len(), yes.yes_nos.len()), (1, 0));
    assert!(yes.pins[0].iter().any(|l| l.contains("Repository: /repo")));

    let mut enter = FakeHost {
        tty: true,
        ..Default::default()
    };
    let o = decide(&both, Trigger::Offer, "/repo", &mut enter).expect("decide ok");
    assert_eq!(
        (o.scip, o.model),
        (ScipOutcome::Declined, ModelOutcome::Declined)
    );

    let mut explicit_no_tty = FakeHost::default();
    let o = decide(&both, Trigger::Explicit, "/repo", &mut explicit_no_tty).expect("decide ok");
    assert!(matches!(o.scip, ScipOutcome::Skipped(_)));
    assert_eq!(o.model, ModelOutcome::Pending);
    assert!(explicit_no_tty.pins.is_empty());

    let mut explicit_declined = FakeHost {
        tty: true,
        ..Default::default()
    };
    let o = decide(&both, Trigger::Explicit, "/repo", &mut explicit_declined).expect("decide ok");
    assert_eq!(
        (o.scip, o.model),
        (ScipOutcome::Declined, ModelOutcome::Pending)
    );

    let model_only = Plan {
        scip: ScipPart::Kept(Sensitivity::Shareable),
        model: ModelPart::Offer,
    };
    let mut y = FakeHost {
        tty: true,
        yes_no_answer: Some(Ok(true)),
        ..Default::default()
    };
    let o = decide(&model_only, Trigger::Offer, "/repo", &mut y).expect("decide ok");
    assert_eq!(
        (o.model, y.pins.len(), y.yes_nos.len()),
        (ModelOutcome::Pending, 0, 1)
    );
    let mut silent = FakeHost {
        tty: true,
        ..Default::default()
    };
    let o = decide(&model_only, Trigger::Explicit, "/repo", &mut silent).expect("decide ok");
    assert_eq!((o.model, silent.yes_nos.len()), (ModelOutcome::Pending, 0));

    let nothing = Plan {
        scip: ScipPart::Kept(Sensitivity::LocalOnly),
        model: ModelPart::Present,
    };
    let mut quiet = FakeHost {
        tty: true,
        ..Default::default()
    };
    let o = decide(&nothing, Trigger::Offer, "/repo", &mut quiet).expect("decide ok");
    assert_eq!(o.scip, ScipOutcome::Kept(Sensitivity::LocalOnly));
    assert!(quiet.pins.is_empty() && quiet.yes_nos.is_empty());
}

#[test]
fn apply_existing_writes_commits_or_restores_on_drop() {
    let ws = scratch("apply");
    let raw = write_constitution(&ws, true);
    let mut p = prepare_for(&ws, false, None, &mut confirming_host()).unwrap();
    assert_eq!(p.outcome.scip, ScipOutcome::Approved);
    p.apply_existing().unwrap();
    assert_eq!(p.outcome.scip, ScipOutcome::Written);
    assert_eq!(
        constitution_text(&ws),
        format!("{raw}scip_sensitivity: shareable\n")
    );
    drop(p);
    assert_eq!(
        constitution_text(&ws),
        raw,
        "uncommitted write must be restored"
    );

    let mut committed = prepare_for(&ws, false, None, &mut confirming_host()).unwrap();
    committed.apply_existing().unwrap();
    committed.commit();
    drop(committed);
    assert_eq!(
        constitution_text(&ws),
        format!("{raw}scip_sensitivity: shareable\n")
    );

    // A file changed by someone else after the write is never clobbered by the rollback.
    let ws2 = scratch("apply-no-clobber");
    let raw2 = write_constitution(&ws2, false);
    let mut p2 = prepare_for(&ws2, false, None, &mut confirming_host()).unwrap();
    p2.apply_existing().unwrap();
    let newer = format!("{raw2}scip_sensitivity: shareable\n# edited elsewhere\n");
    fs::write(ws2.join("_genesis/constitution.yaml"), &newer).unwrap();
    drop(p2);
    assert_eq!(constitution_text(&ws2), newer);

    // A `policy.lock.json` that appears before the failure also blocks the rollback.
    let ws3 = scratch("apply-lock-appeared");
    let raw3 = write_constitution(&ws3, false);
    let mut p3 = prepare_for(&ws3, false, None, &mut confirming_host()).unwrap();
    p3.apply_existing().unwrap();
    fs::write(ws3.join("policy.lock.json"), "{}").unwrap();
    drop(p3);
    assert_eq!(
        constitution_text(&ws3),
        format!("{raw3}scip_sensitivity: shareable\n")
    );
    let _ = fs::remove_dir_all(&ws3);
    let _ = fs::remove_dir_all(&ws2);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn apply_existing_skips_on_drift_and_propagates_tamper() {
    let ws = scratch("apply-drift");
    write_constitution(&ws, false);
    let mut p = prepare_for(&ws, false, None, &mut confirming_host()).unwrap();
    fs::write(ws.join("_genesis/maintainers.toml"), "").unwrap();
    p.apply_existing().unwrap();
    assert!(matches!(p.outcome.scip, ScipOutcome::Skipped(ref r) if r.contains("changed")));
    assert!(!constitution_text(&ws).contains("scip_sensitivity"));
    assert_eq!(
        p.outcome.to_json()["scip"]
            .as_str()
            .unwrap()
            .split(':')
            .next(),
        Some("skipped")
    );

    let ws2 = scratch("apply-tamper");
    let raw2 = write_constitution(&ws2, false);
    let mut p2 = prepare_for(&ws2, false, None, &mut confirming_host()).unwrap();
    let real = ws2.join("_genesis-real");
    fs::rename(ws2.join("_genesis"), &real).unwrap();
    std::os::unix::fs::symlink(&real, ws2.join("_genesis")).unwrap();
    assert!(
        p2.apply_existing().is_err(),
        "symlinked _genesis must be tamper"
    );
    assert_eq!(
        fs::read_to_string(real.join("constitution.yaml")).unwrap(),
        raw2
    );
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&ws2);
}

#[test]
fn stamp_generated_sets_shareable_or_keeps_existing_values() {
    let ws = scratch("stamp");
    let mut p = prepare_for(&ws, true, None, &mut confirming_host()).unwrap();
    let mut doc = Constitution::neutral_uncalibrated_fallback();
    p.stamp_generated(&mut doc).unwrap();
    assert_eq!(doc.scip_sensitivity, Some(Sensitivity::Shareable));
    assert_eq!(p.outcome.scip, ScipOutcome::Written);
    p.apply_existing().unwrap();
    assert!(
        !ws.join("_genesis").exists(),
        "generating runs never append"
    );

    let mut keep = prepare_for(&ws, true, None, &mut confirming_host()).unwrap();
    let mut preset_doc = Constitution::neutral_uncalibrated_fallback();
    preset_doc.scip_sensitivity = Some(Sensitivity::LocalOnly);
    keep.stamp_generated(&mut preset_doc).unwrap();
    assert_eq!(preset_doc.scip_sensitivity, Some(Sensitivity::LocalOnly));
    assert_eq!(keep.outcome.scip, ScipOutcome::Kept(Sensitivity::LocalOnly));

    // `--template` over a file with an explicit value: no offer, and the value is carried over.
    let ws2 = scratch("stamp-explicit");
    let raw = write_constitution(&ws2, false);
    fs::write(
        ws2.join("_genesis/constitution.yaml"),
        format!("{raw}scip_sensitivity: local_only\n"),
    )
    .unwrap();
    let mut host = confirming_host();
    let mut explicit = prepare_for(&ws2, true, None, &mut host).unwrap();
    assert_eq!(
        explicit.outcome.scip,
        ScipOutcome::Kept(Sensitivity::LocalOnly)
    );
    assert!(host.pins.is_empty());
    let mut template_doc = Constitution::neutral_uncalibrated_fallback();
    explicit.stamp_generated(&mut template_doc).unwrap();
    assert_eq!(template_doc.scip_sensitivity, Some(Sensitivity::LocalOnly));

    // An explicit `public` survives a template rewrite as-is; the step itself never introduces it.
    let raw_public = format!("{raw}scip_sensitivity: public\n");
    fs::write(ws2.join("_genesis/constitution.yaml"), &raw_public).unwrap();
    let mut public = prepare_for(&ws2, true, None, &mut confirming_host()).unwrap();
    assert_eq!(public.outcome.scip, ScipOutcome::Kept(Sensitivity::Public));
    let mut public_doc = Constitution::neutral_uncalibrated_fallback();
    public.stamp_generated(&mut public_doc).unwrap();
    assert_eq!(public_doc.scip_sensitivity, Some(Sensitivity::Public));
    let _ = fs::remove_dir_all(&ws2);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn prepare_skips_locked_strict_and_unparseable_workspaces_without_prompting() {
    let ws = scratch("locked");
    write_constitution(&ws, false);
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();
    let mut host = confirming_host();
    let p = prepare_for(&ws, false, Some("cloud_llm"), &mut host).unwrap();
    assert_eq!(
        p.outcome.scip,
        ScipOutcome::Skipped(SKIP_LOCKED.to_string())
    );
    assert!(host.pins.is_empty());

    let ws2 = scratch("strict-controls");
    let mut host2 = confirming_host();
    let p2 = prepare_for(&ws2, true, Some("strictly_local"), &mut host2).unwrap();
    assert_eq!(
        p2.outcome.scip,
        ScipOutcome::Skipped(SKIP_STRICT.to_string())
    );
    assert!(host2.pins.is_empty());
    assert!(p2.outcome.strictly_local_floor);
    let unknown = prepare_for(&ws2, true, Some("hybrid"), &mut confirming_host()).unwrap();
    assert_eq!(
        unknown.outcome.scip,
        ScipOutcome::Skipped(SKIP_STRICT.to_string())
    );

    let ws4 = scratch("strict-lock");
    write_constitution(&ws4, false);
    let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let strict_lock = compute_policy_lock(&ws4, &strict, &["template:strict".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws4, &strict_lock).unwrap();
    let p4 = prepare_for(&ws4, false, None, &mut confirming_host()).unwrap();
    assert_eq!(
        p4.outcome.scip,
        ScipOutcome::Skipped(SKIP_STRICT.to_string())
    );
    let path4 = ws4.join("_genesis/constitution.yaml");
    let drifted = format!("{}# drift\n", fs::read_to_string(&path4).unwrap());
    fs::write(&path4, drifted).unwrap();
    let unverified = prepare_for(&ws4, false, None, &mut confirming_host()).unwrap();
    assert_eq!(
        unverified.outcome.scip,
        ScipOutcome::Skipped(SKIP_UNVERIFIED.to_string())
    );

    let ws5 = scratch("team");
    write_constitution(&ws5, false);
    fs::write(ws5.join("_genesis/maintainers.toml"), "").unwrap();
    let mut host5 = confirming_host();
    let p5 = prepare_for(&ws5, false, None, &mut host5).unwrap();
    assert_eq!(p5.outcome.scip, ScipOutcome::Skipped(SKIP_TEAM.to_string()));
    assert!(host5.pins.is_empty());

    let ws3 = scratch("unparseable");
    fs::create_dir_all(ws3.join("_genesis")).unwrap();
    fs::write(ws3.join("_genesis/constitution.yaml"), "version: [\n").unwrap();
    let err = prepare_for(&ws3, false, None, &mut confirming_host()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(constitution_text(&ws3), "version: [\n");

    // `--json` never prompts, so it never relaxes SCIP; the explicit model install still runs.
    let ws6 = scratch("json");
    write_constitution(&ws6, false);
    let mut host6 = FakeHost {
        model: Some(ModelPart::Offer),
        ..confirming_host()
    };
    let p6 = prepare_with_json(&ws6, false, None, true, &mut host6).unwrap();
    assert_eq!(p6.outcome.scip, ScipOutcome::Skipped(SKIP_JSON.to_string()));
    assert_eq!(p6.outcome.model, ModelOutcome::Pending);
    assert!(host6.pins.is_empty() && host6.yes_nos.is_empty());
    for dir in [ws, ws2, ws3, ws4, ws5, ws6] {
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn model_phase_and_summary_report_final_states_only() {
    let mut failing = Outcome::new(ScipOutcome::Declined, ModelOutcome::Pending);
    let mut host = FakeHost {
        install_result: Some(Err("offline".into())),
        ..Default::default()
    };
    report::run_model_phase(&mut failing, None, &mut host);
    assert_eq!(failing.model, ModelOutcome::Failed("offline".into()));
    assert_eq!(failing.to_json()["e5"], "failed:offline");

    let mut done = Outcome::new(ScipOutcome::Written, ModelOutcome::Pending);
    report::run_model_phase(&mut done, None, &mut FakeHost::default());
    let lines = done.summary_lines().join("\n");
    assert!(lines.contains("scip=written e5=installed"));
    assert!(lines.contains("cortex scip index") && lines.contains("cortex service restart"));
    assert!(lines.contains("--sensitivity shareable"));

    let leftover = Outcome::new(ScipOutcome::Approved, ModelOutcome::Pending);
    let json = leftover.to_json();
    assert!(json["scip"].as_str().unwrap().starts_with("skipped:"));
    assert!(json["e5"].as_str().unwrap().starts_with("skipped:"));

    let mut strict = Outcome::new(
        ScipOutcome::Kept(Sensitivity::Shareable),
        ModelOutcome::Present,
    );
    strict.strictly_local_floor = true;
    assert!(
        !strict
            .summary_lines()
            .join("\n")
            .contains("--sensitivity shareable")
    );

    // Non-TTY / plain mode keeps exact single-line parity with zero ANSI escapes.
    let plain_mode = crate::fmt::OutputMode::plain();
    let plain_rendered = done.render_summary(&plain_mode);
    assert_eq!(plain_rendered, done.summary_lines());
    assert!(!plain_rendered.join("\n").contains('\x1b'));

    // Rich TTY mode renders aligned summary table, escapes untrusted ANSI in reasons,
    // and respects NO_COLOR=1 with zero ANSI escapes.
    let poisoned = Outcome::new(
        ScipOutcome::Skipped("locked\x1b[31mred\x1b[0m".into()),
        ModelOutcome::Failed("offline\x1b]0;osc\x07".into()),
    );
    let tty_color = crate::fmt::OutputMode::detect_from(
        true,
        100,
        None,
        Some("xterm-256color"),
        None,
        None,
    );
    let rich_out = poisoned.render_summary(&tty_color).join("\n");
    assert!(rich_out.contains("COMPONENT") && rich_out.contains("SCIP ceiling"));
    assert!(rich_out.contains("Neural embedder"));
    assert!(rich_out.contains("locked<U+001B>[31mred<U+001B>[0m"), "{rich_out}");
    assert!(rich_out.contains("offline<U+001B>]0;osc<U+0007>"), "{rich_out}");
    assert!(!rich_out.contains("\x1b[31m"));
    assert!(!rich_out.as_bytes().contains(&0x07));

    let tty_no_color = crate::fmt::OutputMode::detect_from(true, 100, Some("1"), None, None, None);
    let no_color_out = done.render_summary(&tty_no_color).join("\n");
    assert!(no_color_out.contains("COMPONENT") && no_color_out.contains("SCIP ceiling"));
    assert!(!no_color_out.contains('\x1b'), "NO_COLOR=1 must emit 0 ANSI bytes");
}

fn init_args(ws: &Path, ch: &Path) -> InitArgs {
    InitArgs {
        workspace: Some(ws.to_path_buf()),
        cortex_home: Some(ch.to_path_buf()),
        json: true,
        ..InitArgs::default()
    }
}

fn run_init(args: InitArgs, host: &mut FakeHost) -> ExitCode {
    run_init_with_template_and_host(args, None, None, false, None, None, host)
}

// The `run_init*` tests below need a verified human, non-subagent process (as `cortex init`
// itself does), so they fail closed with `EXIT 78` inside agent sandboxes.

#[test]
fn init_full_power_alone_updates_existing_repo_without_harness_files() {
    let base = scratch("init-alone");
    let ws = base.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let ch = cortex_home(&base);
    let raw = write_constitution(&ws, true);
    let mut host = FakeHost {
        model: Some(ModelPart::Offer),
        install_result: Some(Err("offline".into())),
        ..confirming_host()
    };
    let code = run_init(
        InitArgs {
            full_power: true,
            json: false,
            ..init_args(&ws, &ch)
        },
        &mut host,
    );
    assert_eq!(code, ExitCode::from(EXIT_OK));
    assert_eq!(
        constitution_text(&ws),
        format!("{raw}scip_sensitivity: shareable\n")
    );
    assert_eq!(host.installs, 1);
    assert!(!ws.join(".claude").exists() && !ws.join(".mcp.json").exists());

    // `--full-power --json` never prompts and leaves the constitution untouched.
    let ws_json = base.join("ws-json");
    fs::create_dir_all(&ws_json).unwrap();
    let raw_json = write_constitution(&ws_json, false);
    let mut json_host = confirming_host();
    let json_args = InitArgs {
        full_power: true,
        ..init_args(&ws_json, &ch)
    };
    assert_eq!(run_init(json_args, &mut json_host), ExitCode::from(EXIT_OK));
    assert!(json_host.pins.is_empty());
    assert_eq!(constitution_text(&ws_json), raw_json);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn init_target_offer_stamps_generated_constitution_and_keeps_doc10_clean() {
    let base = scratch("init-offer");
    let ch = cortex_home(&base);
    let ws = base.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let mut host = FakeHost {
        interactive: true,
        ..confirming_host()
    };
    let args = InitArgs {
        target: Some(BootstrapTarget::Claude),
        json: false,
        ..init_args(&ws, &ch)
    };
    assert_eq!(run_init(args, &mut host), ExitCode::from(EXIT_OK));
    let (c, on_disk) = Constitution::load_from_workspace(&ws).unwrap();
    assert!(on_disk);
    assert_eq!(c.scip_sensitivity, Some(Sensitivity::Shareable));
    assert_eq!(host.pins.len(), 1);
    let mut fail = None;
    let doc10 = crate::doctor::run_doc10_template_drift_check(&ws, None, &mut fail);
    assert!(fail.is_none(), "unexpected DOC-10 failure: {fail:?}");
    assert_eq!(
        doc10.check.status, "ok",
        "DOC-10 detail: {}",
        doc10.check.detail
    );

    let ws2 = base.join("ws2");
    fs::create_dir_all(&ws2).unwrap();
    let mut decline = FakeHost {
        interactive: true,
        tty: true,
        ..Default::default()
    };
    let args2 = InitArgs {
        target: Some(BootstrapTarget::Cursor),
        json: false,
        ..init_args(&ws2, &ch)
    };
    assert_eq!(run_init(args2, &mut decline), ExitCode::from(EXIT_OK));
    assert_eq!(
        Constitution::load_from_workspace(&ws2)
            .unwrap()
            .0
            .scip_sensitivity,
        None
    );
    assert_eq!(decline.pins.len(), 1);

    let ws3 = base.join("ws3");
    fs::create_dir_all(&ws3).unwrap();
    let mut headless = confirming_host();
    let args3 = InitArgs {
        target: Some(BootstrapTarget::All),
        ..init_args(&ws3, &ch)
    };
    assert_eq!(run_init(args3, &mut headless), ExitCode::from(EXIT_OK));
    assert!(headless.pins.is_empty());
    assert_eq!(
        Constitution::load_from_workspace(&ws3)
            .unwrap()
            .0
            .scip_sensitivity,
        None
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn init_legacy_gemini_targets_never_get_full_power() {
    let base = scratch("init-gemini");
    let ch = cortex_home(&base);
    for target in [BootstrapTarget::Gemini, BootstrapTarget::GeminiLegacy] {
        let ws = base.join(target.as_str());
        fs::create_dir_all(&ws).unwrap();
        let mut host = confirming_host();
        let explicit = InitArgs {
            target: Some(target),
            full_power: true,
            ..init_args(&ws, &ch)
        };
        assert_eq!(
            run_init(explicit, &mut host),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert!(!ws.join("_genesis").exists());
        let mut offered = FakeHost {
            interactive: true,
            ..confirming_host()
        };
        let interactive = InitArgs {
            target: Some(target),
            json: false,
            ..init_args(&ws, &ch)
        };
        assert_eq!(run_init(interactive, &mut offered), ExitCode::from(EXIT_OK));
        assert!(offered.pins.is_empty());
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn clap_full_power_flags_conflict_with_contributor_and_each_other() {
    use crate::cli::Cli;
    use clap::Parser;
    assert!(Cli::try_parse_from(["cortex", "init", "--full-power"]).is_ok());
    assert!(Cli::try_parse_from(["cortex", "init", "--target", "pi", "--full-power"]).is_ok());
    assert!(Cli::try_parse_from(["cortex", "init", "--full-power", "--no-full-power"]).is_err());
    assert!(Cli::try_parse_from(["cortex", "init", "--contributor", "--full-power"]).is_err());
    assert!(
        Cli::try_parse_from(["cortex", "init", "--oss-contributor", "--no-full-power"]).is_err()
    );
}

#[test]
fn tty_tamper_fails_closed_pre_prompt_dry_run_skips_and_generated_toctou_is_guarded() {
    let base = scratch("hardening");
    let ws = base.join("ws");
    fs::create_dir_all(&ws).unwrap();

    // 1. `/dev/tty` tamper classification & fail-closed propagation (never collapses into Skipped).
    assert!(matches!(
        classify_tty_error("POLICY_TAMPER_DETECTED: `/dev/tty` is a symlink".into()),
        TtyError::Tamper(_)
    ));
    assert!(matches!(
        classify_tty_error("SelfCorroborationForbidden: subagent ancestry".into()),
        TtyError::Tamper(_)
    ));
    assert!(matches!(
        classify_tty_error("controlling terminal `/dev/tty` unavailable (ENXIO)".into()),
        TtyError::Unavailable(_)
    ));

    let both = Plan {
        scip: ScipPart::Offer,
        model: ModelPart::Offer,
    };
    let mut tamper_probe = FakeHost {
        tty_tamper: Some("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".into()),
        ..Default::default()
    };
    assert!(decide(&both, Trigger::Explicit, "/repo", &mut tamper_probe).is_err());

    let mut tamper_pin = FakeHost {
        tty: true,
        pin_answer: Some(Err(TtyError::Tamper(
            "SelfCorroborationForbidden: reparented".into(),
        ))),
        ..Default::default()
    };
    assert!(decide(&both, Trigger::Explicit, "/repo", &mut tamper_pin).is_err());

    let model_only = Plan {
        scip: ScipPart::Kept(Sensitivity::Shareable),
        model: ModelPart::Offer,
    };
    let mut tamper_yesno = FakeHost {
        tty: true,
        yes_no_answer: Some(Err(TtyError::Tamper(
            "POLICY_TAMPER_DETECTED: `/dev/tty` is a symlink".into(),
        ))),
        ..Default::default()
    };
    assert!(decide(&model_only, Trigger::Offer, "/repo", &mut tamper_yesno).is_err());

    // End-to-end `start()` propagates `/dev/tty` tamper as `Err` (`EXIT 78`).
    write_constitution(&ws, false);
    let mut start_tamper_host = FakeHost {
        tty_tamper: Some("POLICY_TAMPER_DETECTED: `/dev/tty` is a symlink".into()),
        ..Default::default()
    };
    let start_err = start(
        &ws,
        StartContext {
            full_power: true,
            no_full_power: false,
            has_target: false,
            json: false,
            contributor: false,
            legacy_gemini_target: false,
            custom_constitution_path: false,
            generating: false,
            controls_egress: None,
            cortex_home: None,
        },
        &mut start_tamper_host,
    )
    .expect_err("start() must propagate /dev/tty tamper as Err");
    assert!(start_err.contains("POLICY_TAMPER_DETECTED"));

    // 2. Dry-run in `prepare()` rejects YAML `...` footer and near-50 KiB files BEFORE prompting.
    let orig = constitution_text(&ws);
    fs::write(ws.join("_genesis/constitution.yaml"), format!("{orig}...\n")).unwrap();
    let mut host_dots = confirming_host();
    let prep_dots = start(
        &ws,
        StartContext {
            full_power: true,
            no_full_power: false,
            has_target: false,
            json: false,
            contributor: false,
            legacy_gemini_target: false,
            custom_constitution_path: false,
            generating: false,
            controls_egress: None,
            cortex_home: None,
        },
        &mut host_dots,
    )
    .expect("no tamper")
    .expect("prepared");
    assert!(
        host_dots.pins.is_empty(),
        "trailing `...` constitution must skip before prompting for a PIN"
    );
    assert!(matches!(prep_dots.outcome.scip, ScipOutcome::Skipped(_)));

    let pad_len = cortex_core::MAX_CONSTITUTION_BYTES.saturating_sub(orig.len() + 10);
    let near_limit = format!("{orig}# {}\n", "x".repeat(pad_len));
    assert!(near_limit.len() <= cortex_core::MAX_CONSTITUTION_BYTES);
    fs::write(ws.join("_genesis/constitution.yaml"), &near_limit).unwrap();
    let mut host_big = confirming_host();
    let prep_big = start(
        &ws,
        StartContext {
            full_power: true,
            no_full_power: false,
            has_target: false,
            json: false,
            contributor: false,
            legacy_gemini_target: false,
            custom_constitution_path: false,
            generating: false,
            controls_egress: None,
            cortex_home: None,
        },
        &mut host_big,
    )
    .expect("no tamper")
    .expect("prepared");
    assert!(
        host_big.pins.is_empty(),
        "near-limit constitution must skip before prompting for a PIN"
    );
    match &prep_big.outcome.scip {
        ScipOutcome::Skipped(reason) => assert!(
            reason.contains("50 KiB constitution size limit"),
            "expected explicit 50 KiB limit reason, got: {reason}"
        ),
        other => panic!("expected Skipped for near-limit constitution, got {other:?}"),
    }

    // 3. `prepare_generated_constitution_write` carries over explicit `scip_sensitivity` even when
    //    `full_power` is `None`, stamps `Shareable` when `full_power = Some(&mut prepared)` is
    //    approved, and blocks post-PIN TOCTOU for regular, oversized, or non-UTF-8 constitutions
    //    as well as concurrent `policy.lock.json` creation/mutation.
    let gen_ws = base.join("gen-ws");
    fs::create_dir_all(&gen_ws).unwrap();
    let mut approve_host = confirming_host();
    let mut gen_prep = start(
        &gen_ws,
        StartContext {
            full_power: true,
            no_full_power: false,
            has_target: true,
            json: false,
            contributor: false,
            legacy_gemini_target: false,
            custom_constitution_path: false,
            generating: true,
            controls_egress: Some("cloud_llm"),
            cortex_home: None,
        },
        &mut approve_host,
    )
    .expect("no tamper")
    .expect("prepared");
    let mut gen_doc =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo/app"));
    prepare_generated_constitution_write(
        &gen_ws,
        &mut gen_doc,
        Some(&mut gen_prep),
        false,
        false,
        false,
        true,
    )
    .expect("approved generated constitution succeeds");
    assert_eq!(gen_doc.scip_sensitivity, Some(Sensitivity::Shareable));
    assert_eq!(gen_prep.outcome.scip, ScipOutcome::Written);

    // Oversized / invalid-UTF-8 constitution appearing concurrently must still block auto-default.
    fs::create_dir_all(gen_ws.join("_genesis")).unwrap();
    fs::write(gen_ws.join("_genesis/constitution.yaml"), [0xffu8; 64]).unwrap();
    let err_non_utf8 =
        prepare_generated_constitution_write(&gen_ws, &mut gen_doc, None, false, false, false, true)
            .expect_err("non-UTF-8 newly appeared constitution must not be clobbered");
    assert!(err_non_utf8.contains("refusing to overwrite"));

    let mut doc_with_shareable =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo/app"));
    doc_with_shareable.scip_sensitivity = Some(Sensitivity::Shareable);
    doc_with_shareable.write_to_workspace_nofollow(&ws).unwrap();

    let mut fresh_tpl =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo/app"));
    assert_eq!(fresh_tpl.scip_sensitivity, None);
    prepare_generated_constitution_write(&ws, &mut fresh_tpl, None, false, false, false, false)
        .expect("template rewrite without full_power succeeds");
    assert_eq!(
        fresh_tpl.scip_sensitivity,
        Some(Sensitivity::Shareable),
        "explicit scip_sensitivity must be preserved across --template rewrites even when full_power=None"
    );

    let err_auto =
        prepare_generated_constitution_write(&ws, &mut fresh_tpl, None, false, false, false, true)
            .expect_err("auto_default_constitution must refuse clobbering newly appeared constitution");
    assert!(err_auto.contains("refusing to overwrite"));

    // 4. `verify_policy_lock_unchanged_post_prompt` catches lockfiles appearing or mutating under
    //    `--write-policy-lock` without `--force-reset-policy`.
    let lock = compute_policy_lock(&ws, &PolicyControls::from_template(PolicyTemplateKind::Balanced), &[])
        .expect("compute lock");
    write_policy_lock_nofollow(&ws, &lock).expect("write lock");
    let err_lock =
        prepare_generated_constitution_write(&ws, &mut fresh_tpl, None, false, false, false, false)
            .expect_err("appearing policy.lock.json without --write-policy-lock must fail closed");
    assert!(err_lock.contains("policy.lock.json"));

    let err_appeared = verify_policy_lock_unchanged_post_prompt(&ws, None, true, false)
        .expect_err("concurrently appeared policy.lock.json must fail closed under --write-policy-lock");
    assert!(err_appeared.contains("appeared"));

    verify_policy_lock_unchanged_post_prompt(&ws, Some(&lock.lock_blake3), true, false)
        .expect("unchanged policy.lock.json passes");

    let stricter_lock =
        compute_policy_lock(&ws, &PolicyControls::from_template(PolicyTemplateKind::Strict), &[])
            .expect("compute strict lock");
    write_policy_lock_nofollow(&ws, &stricter_lock).expect("write strict lock");
    let err_changed =
        verify_policy_lock_unchanged_post_prompt(&ws, Some(&lock.lock_blake3), true, false)
            .expect_err("concurrently tightened policy.lock.json must fail closed");
    assert!(err_changed.contains("changed"));

    assert_eq!(
        format_tamper_error("POLICY_TAMPER_DETECTED: already prefixed"),
        "POLICY_TAMPER_DETECTED: already prefixed"
    );
    assert_eq!(
        format_tamper_error("plain reason"),
        "POLICY_TAMPER_DETECTED: plain reason"
    );

    let _ = fs::remove_dir_all(&base);
}
