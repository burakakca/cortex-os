//! Human-only `StatelessZeroDb` `cortex policy` CLI (`show`, `verify`, `reseal`, `protect`,
//! `relax-default`, `ci-block-tier2a`, `external-host`, `git-local-write`, `sign`;
//! `ADR-0011` §4, `ADR-0020` §3, `ADR-0021` §3, `D3=A`).

#![forbid(unsafe_code)]

use super::common::resolve_workspace_or_cwd;
use super::policy_cmd_ops::{
    MutationFinishCtx, PolicyInitBaseline, append_dedup_ratchet_signature,
    apply_parent_floor_and_ratchet, emit_policy_err, finish_policy_mutation,
    load_canonical_lock_for_reseal, load_or_init_controls_for_mutation,
    resolve_base_lock_for_signing, verify_policy_weakening_tty_pin,
    verify_workspace_axioms_for_controls,
};
use crate::cli::{PolicyArgs, PolicyListOp, PolicySubcommand, PolicyToggleOp};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use cortex_core::path_policy_glob::{
    validate_path_policy_pattern, validate_relaxed_default_tier2a_pattern,
};
use cortex_core::policy_ratchet::{
    ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_SCHEMA_VERSION, PolicyControls,
    merge_policy_ratchet, verify_policy_lock_nofollow,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run_policy_cli(args: PolicyArgs) -> ExitCode {
    run_policy_cli_with_tty_gate(args, verify_policy_weakening_tty_pin)
}

fn resolve_ws(ws_opt: Option<PathBuf>, json: bool) -> Result<PathBuf, ExitCode> {
    resolve_workspace_or_cwd(ws_opt)
        .map_err(|e| emit_policy_err(json, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), &e))
}

fn parse_baseline(raw: Option<&str>, json: bool) -> Result<PolicyInitBaseline, ExitCode> {
    PolicyInitBaseline::parse(raw)
        .map_err(|e| emit_policy_err(json, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), &e))
}

fn usage_err(json: bool, msg: &str) -> ExitCode {
    emit_policy_err(json, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), msg)
}

fn tamper_err(json: bool, msg: &str) -> ExitCode {
    emit_policy_err(json, ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg)
}

pub fn run_policy_cli_with_tty_gate<F>(args: PolicyArgs, tty_pin_gate: F) -> ExitCode
where
    F: FnOnce(&str, &str) -> Result<(), String>,
{
    let json_flag = matches!(
        &args.action,
        PolicySubcommand::Show { json: true, .. }
            | PolicySubcommand::Verify { json: true, .. }
            | PolicySubcommand::Reseal { json: true, .. }
            | PolicySubcommand::Protect { json: true, .. }
            | PolicySubcommand::RelaxDefault { json: true, .. }
            | PolicySubcommand::CiBlockTier2a { json: true, .. }
            | PolicySubcommand::ExternalHost { json: true, .. }
            | PolicySubcommand::GitLocalWrite { json: true, .. }
            | PolicySubcommand::Sign { json: true, .. }
    );
    if let Err(msg) = ensure_human_non_subagent_process("cortex policy") {
        return tamper_err(json_flag, &msg);
    }

    match args.action {
        PolicySubcommand::Show { workspace, json } => {
            let ws = match resolve_ws(workspace, json) { Ok(w) => w, Err(c) => return c };
            match verify_policy_lock_nofollow(&ws) {
                Ok(Some(lock)) => {
                    let host_pol = lock.effective_controls.effective_external_host_policy();
                    let git_pol = lock.effective_controls.effective_git_local_write_policy();
                    if json {
                        println!(
                            "{}",
                            json!({
                                "status": "ok",
                                "present": true,
                                "external_host_policy": host_pol.as_str(),
                                "git_local_write_policy": git_pol.as_str(),
                                "lockfile": lock,
                            })
                        );
                    } else {
                        println!(
                            "policy.lock.json: schema={} lock_blake3={} external_host_policy={} git_local_write_policy={} tier1_custom={} tier2a_custom={} relaxed_workflows={} ci_block_custom_tier2a={} has_parent_floor={}",
                            lock.schema_version, lock.lock_blake3,
                            host_pol.as_str(),
                            git_pol.as_str(),
                            lock.effective_controls.protected_paths_tier1.len(),
                            lock.effective_controls.protected_paths_tier2a.len(),
                            lock.effective_controls.relaxed_default_tier2a_paths.len(),
                            lock.effective_controls.ci_block_custom_tier2a,
                            lock.parent_controls_floor.is_some()
                        );
                        println!(
                            "  posture: Tier 1 (CORTEX kernel/auth/OS trust) & Tier 2B (secrets) strictly enforced; Tier 3 external_host_policy={}; local Git git_local_write_policy={} (configurable via `/dev/tty` `cortex policy`)",
                            host_pol.as_str(),
                            git_pol.as_str(),
                        );
                    }
                    ExitCode::from(EXIT_OK)
                }
                Ok(None) => {
                    let host_pol = ExternalHostPolicy::HandsOff;
                    let git_pol = GitLocalWritePolicy::WorkspaceAllowed;
                    if json {
                        println!(
                            "{}",
                            json!({
                                "status": "ok",
                                "present": false,
                                "external_host_policy": host_pol.as_str(),
                                "git_local_write_policy": git_pol.as_str(),
                            })
                        );
                    } else {
                        println!(
                            "policy.lock.json: absent (built-in CORTEX defaults active: external_host_policy={}, git_local_write_policy={}; Tier 1 kernel/auth/OS trust & Tier 2B secrets strictly enforced; configurable via `/dev/tty` `cortex policy`)",
                            host_pol.as_str(),
                            git_pol.as_str(),
                        );
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(msg) => tamper_err(json, &msg),
            }
        }
        PolicySubcommand::Verify { parent_policy, workspace, json } => {
            let ws = match resolve_ws(workspace, json) { Ok(w) => w, Err(c) => return c };
            let lock = match verify_policy_lock_nofollow(&ws) {
                Ok(Some(l)) => l,
                Ok(None) => {
                    if json { println!("{}", json!({ "status": "ok", "present": false, "verified": true })); }
                    else { println!("cortex policy verify: OK (no policy.lock.json present)"); }
                    return ExitCode::from(EXIT_OK);
                }
                Err(msg) => return tamper_err(json, &msg),
            };
            if let Err((c, m)) = verify_workspace_axioms_for_controls(&ws, &lock.effective_controls) {
                return emit_policy_err(json, c, &m);
            }
            if let Some(ref floor) = lock.parent_controls_floor
                && let Err(v) = merge_policy_ratchet(floor, &lock.effective_controls)
            {
                return tamper_err(json, &format!("POLICY_RATCHET_VIOLATION: {}", v.join("; ")));
            }
            if let Some(ref pp) = parent_policy {
                let parent = match PolicyControls::load_from_path_nofollow(pp) {
                    Ok(p) => p,
                    Err(e) => return tamper_err(json, &format!("POLICY_TAMPER_DETECTED: failed loading `{}`: {e}", pp.display())),
                };
                if let Err(v) = merge_policy_ratchet(&parent, &lock.effective_controls) {
                    return tamper_err(json, &format!("POLICY_RATCHET_VIOLATION: {}", v.join("; ")));
                }
            }
            if json {
                println!("{}", json!({ "status": "ok", "present": true, "verified": true, "schema_version": lock.schema_version, "lock_blake3": lock.lock_blake3 }));
            } else {
                println!("cortex policy verify: OK (schema={}, lock_blake3={})", lock.schema_version, lock.lock_blake3);
            }
            ExitCode::from(EXIT_OK)
        }
        PolicySubcommand::Reseal { parent_policy, workspace, json } => {
            let ws = match resolve_ws(workspace, json) { Ok(w) => w, Err(c) => return c };
            let existing = match load_canonical_lock_for_reseal(&ws) {
                Ok(Some(l)) => l,
                Ok(None) => return usage_err(json, "no `policy.lock.json` found; create one with `cortex policy protect add ...` or `cortex init --write-policy-lock`"),
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let mut hierarchy = existing.hierarchy.clone();
            let mut effective = existing.effective_controls.clone();
            let mut existing_floor = existing.parent_controls_floor.clone();
            if existing.schema_version.trim() != POLICY_LOCK_SCHEMA_VERSION {
                effective.materialize_v1_3_defaults();
                if let Some(ref mut floor) = existing_floor {
                    floor.materialize_v1_3_defaults();
                }
            }
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                existing_floor,
                &effective,
                &mut hierarchy,
                false,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            if let Err((c, m)) = verify_workspace_axioms_for_controls(&ws, &controls) {
                return emit_policy_err(json, c, &m);
            }
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws, action_desc: "reseal", weakening: false, created_new: false, changed: true,
                sign_key: None, base_ref: None, pre_mutation_lock: Some(&existing),
                controls: &controls, hierarchy: &hierarchy, parent_floor: floor.as_ref(), json,
            })
        }
        PolicySubcommand::Protect {
            action,
            pattern,
            tier,
            parent_policy,
            sign_key,
            base,
            init_baseline,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            let tier_norm = tier.trim().to_ascii_lowercase();
            if tier_norm != "1" && tier_norm != "2a" {
                return emit_policy_err(
                    json,
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                    &format!("invalid `--tier` `{tier}` (expected `1` or `2a`)"),
                );
            }
            if let Err(e) = validate_path_policy_pattern(&pattern) {
                return emit_policy_err(
                    json,
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                    &format!("invalid path policy pattern `{pattern}`: {e}"),
                );
            }
            let baseline = match parse_baseline(init_baseline.as_deref(), json) {
                Ok(b) => b,
                Err(c) => return c,
            };
            let weakening = action == PolicyListOp::Remove;
            if weakening
                && let Err(e) = tty_pin_gate(
                    "cortex policy protect remove",
                    &format!("remove tier-{tier_norm} lock `{pattern}`"),
                )
            {
                return emit_policy_err(
                    json,
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    &format!("POLICY_TAMPER_DETECTED: {e}"),
                );
            }
            let mut st = match load_or_init_controls_for_mutation(&ws, baseline, weakening) {
                Ok(s) => s,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let target_set = if tier_norm == "1" {
                &mut st.controls.protected_paths_tier1
            } else {
                &mut st.controls.protected_paths_tier2a
            };
            let changed = match action {
                PolicyListOp::Add => target_set.insert(pattern),
                PolicyListOp::Remove => target_set.remove(&pattern),
            };
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                st.parent_floor,
                &st.controls,
                &mut st.hierarchy,
                weakening,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws,
                action_desc: if weakening { "protect remove" } else { "protect add" },
                weakening,
                created_new: st.created_new,
                changed,
                sign_key: sign_key.as_deref(),
                base_ref: base.as_deref(),
                pre_mutation_lock: st.pre_mutation_lock.as_ref(),
                controls: &controls,
                hierarchy: &st.hierarchy,
                parent_floor: floor.as_ref(),
                json,
            })
        }
        PolicySubcommand::RelaxDefault {
            action,
            pattern,
            parent_policy,
            sign_key,
            base,
            init_baseline,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            if let Err(e) = validate_relaxed_default_tier2a_pattern(&pattern) {
                return emit_policy_err(
                    json,
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                    &format!("invalid `relax-default` pattern `{pattern}`: {e}"),
                );
            }
            let baseline = match parse_baseline(init_baseline.as_deref(), json) {
                Ok(b) => b,
                Err(c) => return c,
            };
            let weakening = action == PolicyListOp::Add;
            if weakening {
                eprintln!(
                    "WARNING [CI SUPPLY-CHAIN]: Relaxing default `.github/workflows/**` protection for `{pattern}` allows agent edits and skips CI tamper blocking for matching workflows (`.github/workflows/cortex-ci.yml` remains unconditionally Tier-1 locked)."
                );
                if let Err(e) = tty_pin_gate(
                    "cortex policy relax-default add",
                    &format!("relax default workflow protection `{pattern}`"),
                ) {
                    return emit_policy_err(
                        json,
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        &format!("POLICY_TAMPER_DETECTED: {e}"),
                    );
                }
            }
            let mut st = match load_or_init_controls_for_mutation(
                &ws,
                baseline,
                action == PolicyListOp::Remove,
            ) {
                Ok(s) => s,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let changed = match action {
                PolicyListOp::Add => st.controls.relaxed_default_tier2a_paths.insert(pattern),
                PolicyListOp::Remove => st.controls.relaxed_default_tier2a_paths.remove(&pattern),
            };
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                st.parent_floor,
                &st.controls,
                &mut st.hierarchy,
                weakening,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws,
                action_desc: if weakening { "relax-default add" } else { "relax-default remove" },
                weakening,
                created_new: st.created_new,
                changed,
                sign_key: sign_key.as_deref(),
                base_ref: base.as_deref(),
                pre_mutation_lock: st.pre_mutation_lock.as_ref(),
                controls: &controls,
                hierarchy: &st.hierarchy,
                parent_floor: floor.as_ref(),
                json,
            })
        }
        PolicySubcommand::CiBlockTier2a {
            action,
            parent_policy,
            sign_key,
            base,
            init_baseline,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            let baseline = match parse_baseline(init_baseline.as_deref(), json) {
                Ok(b) => b,
                Err(c) => return c,
            };
            let weakening = action == PolicyToggleOp::Off;
            if weakening
                && let Err(e) = tty_pin_gate(
                    "cortex policy ci-block-tier2a off",
                    "disable hard CI blocking on custom Tier-2A paths (audit-only SARIF note)",
                )
            {
                return emit_policy_err(
                    json,
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    &format!("POLICY_TAMPER_DETECTED: {e}"),
                );
            }
            let mut st = match load_or_init_controls_for_mutation(&ws, baseline, weakening) {
                Ok(s) => s,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let next_val = action == PolicyToggleOp::On;
            let changed = st.controls.ci_block_custom_tier2a != next_val;
            st.controls.ci_block_custom_tier2a = next_val;
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                st.parent_floor,
                &st.controls,
                &mut st.hierarchy,
                weakening,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws,
                action_desc: if next_val { "ci-block-tier2a on" } else { "ci-block-tier2a off" },
                weakening,
                created_new: st.created_new,
                changed,
                sign_key: sign_key.as_deref(),
                base_ref: base.as_deref(),
                pre_mutation_lock: st.pre_mutation_lock.as_ref(),
                controls: &controls,
                hierarchy: &st.hierarchy,
                parent_floor: floor.as_ref(),
                json,
            })
        }
        PolicySubcommand::ExternalHost {
            mode,
            parent_policy,
            sign_key,
            base,
            init_baseline,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            let baseline = match parse_baseline(init_baseline.as_deref(), json) {
                Ok(b) => b,
                Err(c) => return c,
            };
            let mut st = match load_or_init_controls_for_mutation(&ws, baseline, false) {
                Ok(s) => s,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let prev_mode = st.controls.effective_external_host_policy();
            let new_mode = ExternalHostPolicy::from(mode);
            let weakening = new_mode.rank() < prev_mode.rank();
            let changed = st.controls.external_host_policy != Some(new_mode);
            st.controls.external_host_policy = Some(new_mode);
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                st.parent_floor,
                &st.controls,
                &mut st.hierarchy,
                false,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            if weakening
                && let Err(e) = tty_pin_gate(
                    "cortex policy external-host",
                    &format!(
                        "relax external_host_policy from `{}` to `{}`",
                        prev_mode.as_str(),
                        new_mode.as_str()
                    ),
                )
            {
                return tamper_err(json, &format!("POLICY_TAMPER_DETECTED: {e}"));
            }
            let action_desc = format!("external-host {}", new_mode.as_str());
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws,
                action_desc: &action_desc,
                weakening,
                created_new: st.created_new,
                changed,
                sign_key: sign_key.as_deref(),
                base_ref: base.as_deref(),
                pre_mutation_lock: st.pre_mutation_lock.as_ref(),
                controls: &controls,
                hierarchy: &st.hierarchy,
                parent_floor: floor.as_ref(),
                json,
            })
        }
        PolicySubcommand::GitLocalWrite {
            mode,
            parent_policy,
            sign_key,
            base,
            init_baseline,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            let baseline = match parse_baseline(init_baseline.as_deref(), json) {
                Ok(b) => b,
                Err(c) => return c,
            };
            let mut st = match load_or_init_controls_for_mutation(&ws, baseline, false) {
                Ok(s) => s,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let prev_mode = st.controls.effective_git_local_write_policy();
            let new_mode = GitLocalWritePolicy::from(mode);
            let weakening = new_mode.rank() < prev_mode.rank();
            let changed = st.controls.git_local_write_policy != Some(new_mode);
            st.controls.git_local_write_policy = Some(new_mode);
            let (controls, floor) = match apply_parent_floor_and_ratchet(
                parent_policy.as_deref(),
                st.parent_floor,
                &st.controls,
                &mut st.hierarchy,
                false,
            ) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            if weakening
                && let Err(e) = tty_pin_gate(
                    "cortex policy git-local-write",
                    &format!(
                        "relax git_local_write_policy from `{}` to `{}`",
                        prev_mode.as_str(),
                        new_mode.as_str()
                    ),
                )
            {
                return tamper_err(json, &format!("POLICY_TAMPER_DETECTED: {e}"));
            }
            let action_desc = format!("git-local-write {}", new_mode.as_str());
            finish_policy_mutation(MutationFinishCtx {
                ws: &ws,
                action_desc: &action_desc,
                weakening,
                created_new: st.created_new,
                changed,
                sign_key: sign_key.as_deref(),
                base_ref: base.as_deref(),
                pre_mutation_lock: st.pre_mutation_lock.as_ref(),
                controls: &controls,
                hierarchy: &st.hierarchy,
                parent_floor: floor.as_ref(),
                json,
            })
        }
        PolicySubcommand::Sign {
            base,
            sign_key,
            workspace,
            json,
        } => {
            let ws = match resolve_ws(workspace, json) {
                Ok(w) => w,
                Err(c) => return c,
            };
            let cand_lock = match verify_policy_lock_nofollow(&ws) {
                Ok(Some(l)) => l,
                Ok(None) => {
                    return emit_policy_err(
                        json,
                        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                        "no `policy.lock.json` found in workspace to sign",
                    );
                }
                Err(msg) => {
                    return emit_policy_err(
                        json,
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        &msg,
                    );
                }
            };
            let (base_lock, base_src) = match resolve_base_lock_for_signing(&ws, Some(&base), None)
            {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(json, c, &m),
            };
            let (sigs_path, count) =
                match append_dedup_ratchet_signature(&ws, &base_lock, &cand_lock, &sign_key) {
                    Ok(pair) => pair,
                    Err((c, m)) => return emit_policy_err(json, c, &m),
                };
            if json {
                println!(
                    "{}",
                    json!({
                        "status": "ok",
                        "action": "sign",
                        "signed_against": base_src,
                        "base_lock_blake3": base_lock.lock_blake3,
                        "candidate_lock_blake3": cand_lock.lock_blake3,
                        "sigs_file": sigs_path.display().to_string(),
                        "sigs_count": count,
                    })
                );
            } else {
                println!(
                    "cortex policy sign: OK (signed {} -> {} in {}; {} signature block(s))",
                    base_src,
                    cand_lock.lock_blake3,
                    sigs_path.display(),
                    count
                );
            }
            ExitCode::from(EXIT_OK)
        }
    }
}
