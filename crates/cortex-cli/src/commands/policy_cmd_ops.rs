//! Helpers for `cortex policy`: `/dev/tty` 4-digit PIN gate on weakening ops (`D3=A`),
//! solo-safe first-lock initialization, canonical reseal reader, parent-floor ratchet checks,
//! and deduplicated `policy.lock.json.sigs` Ed25519 SSHSIG co-signing (`ADR-0011` §4).

#![forbid(unsafe_code)]

use crate::ci_check::policy_lock::{
    POLICY_RATCHET_SSHSIG_NAMESPACE, extract_armored_sshsig_blocks, policy_ratchet_quorum_payload,
};
use crate::ci_check::{GitBatchBlobReader, GitTreeBlobOutcome};
use crate::commands::governance::sig_verify::sign_sshsig_in_namespace;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::tty_challenge::{generate_csprng_4digit_pin, verify_tty_pin_exchange};
use cortex_core::fs_safe::{read_to_string_nofollow, write_atomic_nofollow_mode};
use cortex_core::policy_ratchet::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, POLICY_LOCK_SCHEMA_VERSION, PolicyControls,
    PolicyLockfile, PolicyTemplateKind, check_required_axioms,
    compute_policy_lock_with_parent_floor, merge_policy_ratchet, verify_policy_lock_nofollow,
    verify_policy_lock_str_canonical, verify_workspace_target_no_symlink_chain,
    write_policy_lock_nofollow,
};
use cortex_core::{Constitution, MaintainersRegistry, Reversibility};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(crate) const POLICY_LOCK_SIGS_FILENAME: &str = "policy.lock.json.sigs";
const MAX_POLICY_SIGS_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyInitBaseline {
    Minimal,
    Startup,
    Balanced,
    Strict,
}

impl PolicyInitBaseline {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("minimal") => Ok(Self::Minimal),
            Some("startup") => Ok(Self::Startup),
            Some("balanced") => Ok(Self::Balanced),
            Some("strict") => Ok(Self::Strict),
            Some(other) => Err(format!(
                "invalid `--init-baseline` `{other}` (expected `minimal`, `startup`, `balanced`, or `strict`)"
            )),
        }
    }
}

pub(crate) struct LoadedMutationBase {
    pub(crate) controls: PolicyControls,
    pub(crate) hierarchy: Vec<String>,
    pub(crate) parent_floor: Option<PolicyControls>,
    pub(crate) pre_mutation_lock: Option<PolicyLockfile>,
    pub(crate) created_new: bool,
}

/// Interactive `/dev/tty` 4-digit CSPRNG PIN challenge for policy-weakening operations (`D3=A`,
/// `StatelessZeroDb` — zero SQLite access, zero env bypasses).
pub(crate) fn verify_policy_weakening_tty_pin(
    action_label: &str,
    target_summary: &str,
) -> Result<(), String> {
    ensure_human_non_subagent_process(action_label)?;
    let mut tty_writer = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| {
            format!(
                "controlling terminal `/dev/tty` unavailable ({e}); run `{action_label}` directly from an interactive human terminal"
            )
        })?;
    if !tty_writer
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    let mut reader = BufReader::new(
        tty_writer
            .try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    verify_tty_pin_exchange(&mut reader, &mut tty_writer, action_label, target_summary, &pin)
        .map(|_| ())
}

/// Load a canonically verified existing `policy.lock.json` via `O_NOFOLLOW` WITHOUT failing on
/// workspace rule/constitution tree drift (used strictly by `cortex policy reseal`).
pub(crate) fn load_canonical_lock_for_reseal(
    ws: &Path,
) -> Result<Option<PolicyLockfile>, (ExitCode, String)> {
    let lock_path = ws.join(POLICY_LOCK_FILENAME);
    verify_workspace_target_no_symlink_chain(ws, &lock_path)
        .map_err(|m| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m))?;
    let raw = match read_to_string_nofollow(&lock_path, MAX_POLICY_LOCK_BYTES) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: failed reading `{POLICY_LOCK_FILENAME}`: {e}"),
            ));
        }
    };
    verify_policy_lock_str_canonical(&raw)
        .map(Some)
        .map_err(|m| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m))
}

/// Load verified existing `policy.lock.json` or initialize a solo-safe minimal baseline when absent
/// (`ADR-0011` §4). Fails closed (`EXIT 78`) on symlink/tamper/drifted lockfile.
pub(crate) fn load_or_init_controls_for_mutation(
    ws: &Path,
    baseline: PolicyInitBaseline,
    require_existing: bool,
) -> Result<LoadedMutationBase, (ExitCode, String)> {
    match verify_policy_lock_nofollow(ws) {
        Ok(Some(lock)) => {
            let mut controls = lock.effective_controls.clone();
            let mut parent_floor = lock.parent_controls_floor.clone();
            if lock.schema_version.trim() != POLICY_LOCK_SCHEMA_VERSION {
                controls.materialize_v1_3_defaults();
                if let Some(ref mut floor) = parent_floor {
                    floor.materialize_v1_3_defaults();
                }
            }
            Ok(LoadedMutationBase {
                controls,
                hierarchy: lock.hierarchy.clone(),
                parent_floor,
                pre_mutation_lock: Some(lock),
                created_new: false,
            })
        }
        Err(msg) => Err((ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg)),
        Ok(None) => {
            if require_existing {
                return Err((
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                    "no `policy.lock.json` found in workspace; nothing to remove or weaken"
                        .to_string(),
                ));
            }
            let (constitution, constitution_on_disk) =
                Constitution::load_from_workspace(ws).map_err(|e| {
                    let code = if e.kind() == io::ErrorKind::PermissionDenied {
                        CanonicalExitCode::PolicyTamperDetected
                    } else {
                        CanonicalExitCode::ShallowRepoOrUsage
                    };
                    (ExitCode::from(code), format!("failed loading constitution: {e}"))
                })?;
            let quorum_one_way_door = match MaintainersRegistry::load_from_workspace_nofollow(ws) {
                Ok(Some(reg)) => reg.quorum_one_way_door.unwrap_or(1).max(1) as u32,
                Ok(None) => 1,
                Err(e) => {
                    return Err((
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        format!("POLICY_TAMPER_DETECTED: invalid `_genesis/maintainers.toml`: {e}"),
                    ));
                }
            };
            let disk_preset = constitution_on_disk.then_some(constitution.preset).flatten();
            let (controls, mut hierarchy) = match baseline {
                PolicyInitBaseline::Minimal => {
                    let axioms = constitution
                        .axioms
                        .iter()
                        .filter(|a| a.reversibility == Reversibility::OneWayDoor)
                        .map(|a| a.id.clone())
                        .collect();
                    (
                        PolicyControls::minimal_solo_baseline(
                            constitution_on_disk,
                            axioms,
                            quorum_one_way_door,
                        ),
                        vec!["repo:minimal".to_string()],
                    )
                }
                PolicyInitBaseline::Startup => (
                    PolicyControls::from_template_and_preset(
                        PolicyTemplateKind::Startup,
                        disk_preset,
                    ),
                    vec!["template:startup".to_string()],
                ),
                PolicyInitBaseline::Balanced => (
                    PolicyControls::from_template_and_preset(
                        PolicyTemplateKind::Balanced,
                        disk_preset,
                    ),
                    vec!["template:balanced".to_string()],
                ),
                PolicyInitBaseline::Strict => (
                    PolicyControls::from_template_and_preset(
                        PolicyTemplateKind::Strict,
                        disk_preset,
                    ),
                    vec!["template:strict".to_string()],
                ),
            };
            if let Some(p) = disk_preset {
                hierarchy.push(format!("preset:{}", p.as_str()));
            }
            Ok(LoadedMutationBase {
                controls,
                hierarchy,
                parent_floor: None,
                pre_mutation_lock: None,
                created_new: true,
            })
        }
    }
}

/// Apply optional `--parent-policy` and preserve/verify any recorded `parent_controls_floor`.
pub(crate) fn apply_parent_floor_and_ratchet(
    parent_policy_path: Option<&Path>,
    existing_floor: Option<PolicyControls>,
    candidate: &PolicyControls,
    hierarchy: &mut Vec<String>,
    allow_weakening: bool,
) -> Result<(PolicyControls, Option<PolicyControls>), (ExitCode, String)> {
    if let Some(pp) = parent_policy_path {
        let parent_controls = PolicyControls::load_from_path_nofollow(pp).map_err(|e| {
            let code = if e.kind() == io::ErrorKind::PermissionDenied {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            (
                ExitCode::from(code),
                format!("failed reading `--parent-policy` `{}`: {e}", pp.display()),
            )
        })?;
        let merged = merge_policy_ratchet(&parent_controls, candidate).map_err(|v| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_RATCHET_VIOLATION: candidate controls relax `--parent-policy`: {}",
                    v.join("; ")
                ),
            )
        })?;
        let tag = format!("parent:{}", pp.display());
        if !hierarchy.iter().any(|h| h == &tag) {
            hierarchy.insert(0, tag);
        }
        let next_floor = match existing_floor {
            Some(prev) => match merge_policy_ratchet(&prev, &parent_controls) {
                Ok(tighter) => tighter,
                Err(v) if !allow_weakening => {
                    return Err((
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                        format!(
                            "POLICY_RATCHET_VIOLATION: `--parent-policy` relaxes recorded `parent_controls_floor`: {}",
                            v.join("; ")
                        ),
                    ));
                }
                Err(_) => prev,
            },
            None => parent_controls,
        };
        return Ok((merged, Some(next_floor)));
    }
    if !allow_weakening
        && let Some(ref floor) = existing_floor
        && let Err(v) = merge_policy_ratchet(floor, candidate)
    {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_RATCHET_VIOLATION: controls violate recorded `parent_controls_floor`: {}",
                v.join("; ")
            ),
        ));
    }
    Ok((candidate.clone(), existing_floor))
}

/// Resolve the base `PolicyLockfile` for `(base -> candidate)` ratchet co-signing (`HEAD`, `--base`,
/// or pre-mutation disk lockfile when `HEAD` is unborn/untracked and `--base` was omitted).
pub(crate) fn resolve_base_lock_for_signing(
    ws: &Path,
    base_ref: Option<&str>,
    pre_mutation_lock: Option<&PolicyLockfile>,
) -> Result<(PolicyLockfile, String), (ExitCode, String)> {
    let explicit = base_ref.map(str::trim).filter(|s| !s.is_empty());
    let ref_spec = explicit.unwrap_or("HEAD");
    if ref_spec.starts_with('-') || ref_spec.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("invalid `--base` revision `{ref_spec}`"),
        ));
    }
    let mut batch = GitBatchBlobReader::new(ws);
    match batch.inspect_blob(ref_spec, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            let lock = verify_policy_lock_str_canonical(&raw).map_err(|m| {
                (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m)
            })?;
            Ok((lock, format!("{ref_spec}:{POLICY_LOCK_FILENAME}")))
        }
        GitTreeBlobOutcome::Missing | GitTreeBlobOutcome::GitError { .. } if explicit.is_none() => {
            if let Some(pre) = pre_mutation_lock {
                Ok((pre.clone(), format!("pre-mutation:{POLICY_LOCK_FILENAME}")))
            } else {
                Err((
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                    format!(
                        "no base `{POLICY_LOCK_FILENAME}` found at `HEAD` or pre-mutation workspace; pass `--base <REF>`"
                    ),
                ))
            }
        }
        GitTreeBlobOutcome::Missing => Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("no `{POLICY_LOCK_FILENAME}` found at `--base {ref_spec}`"),
        )),
        other => Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: base `{ref_spec}:{POLICY_LOCK_FILENAME}` invalid ({other:?})"
            ),
        )),
    }
}

/// Sign `policy_ratchet_quorum_payload(base_lock, candidate_lock)` with `sign_key` under
/// `cortex-policy-ratchet-v1` and append a deduplicated armored block to `policy.lock.json.sigs`.
pub(crate) fn append_dedup_ratchet_signature(
    ws: &Path,
    base_lock: &PolicyLockfile,
    candidate_lock: &PolicyLockfile,
    sign_key: &Path,
) -> Result<(PathBuf, usize), (ExitCode, String)> {
    let payload = policy_ratchet_quorum_payload(base_lock, candidate_lock);
    let armor = sign_sshsig_in_namespace(sign_key, POLICY_RATCHET_SSHSIG_NAMESPACE, &payload)?;
    let sigs_path = ws.join(POLICY_LOCK_SIGS_FILENAME);
    verify_workspace_target_no_symlink_chain(ws, &sigs_path)
        .map_err(|m| (ExitCode::from(CanonicalExitCode::PolicyTamperDetected), m))?;
    let mut blocks = match read_to_string_nofollow(&sigs_path, MAX_POLICY_SIGS_BYTES) {
        Ok(raw) => extract_armored_sshsig_blocks(&raw),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: failed reading `{POLICY_LOCK_SIGS_FILENAME}`: {e}"),
            ));
        }
    };
    if !blocks.iter().any(|b| b == &armor) {
        blocks.push(armor);
    }
    let mut rendered = blocks.join("\n\n");
    rendered.push('\n');
    write_atomic_nofollow_mode(&sigs_path, rendered.as_bytes(), 0o644, 0o755).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::PermissionDenied {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (
            ExitCode::from(code),
            format!("failed writing `{POLICY_LOCK_SIGS_FILENAME}`: {e}"),
        )
    })?;
    Ok((sigs_path, blocks.len()))
}

pub(crate) fn has_maintainers_toml_on_disk(ws: &Path) -> bool {
    fs::symlink_metadata(ws.join("_genesis").join("maintainers.toml")).is_ok()
}

pub(crate) fn emit_policy_err(json: bool, code: ExitCode, msg: &str) -> ExitCode {
    if json {
        let canon = if code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            || msg.contains("POLICY_TAMPER_DETECTED")
            || msg.contains("POLICY_RATCHET_VIOLATION")
        {
            CanonicalExitCode::PolicyTamperDetected
        } else if code == ExitCode::from(CanonicalExitCode::CiViolation) {
            CanonicalExitCode::CiViolation
        } else if code == ExitCode::from(CanonicalExitCode::SandboxUnavailable) {
            CanonicalExitCode::SandboxUnavailable
        } else if code == ExitCode::from(CanonicalExitCode::IpcProtocolError) {
            CanonicalExitCode::IpcProtocolError
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        let explicit_code = if msg.contains("POLICY_RATCHET_VIOLATION") {
            Some("POLICY_RATCHET_VIOLATION")
        } else {
            None
        };
        let mut extra = serde_json::Map::new();
        extra.insert("error_message".to_string(), json!(msg));
        crate::fmt::emit_cli_json_error_with_fields(canon, explicit_code, msg, Some(extra));
    }
    eprintln!("{msg}");
    code
}

pub(crate) fn verify_workspace_axioms_for_controls(
    ws: &Path,
    controls: &PolicyControls,
) -> Result<(), (ExitCode, String)> {
    let (constitution, _) = Constitution::load_from_workspace(ws).map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!("POLICY_TAMPER_DETECTED: failed loading constitution: {e}"),
        )
    })?;
    let ax_errs = check_required_axioms(controls, &constitution);
    if !ax_errs.is_empty() {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
        ));
    }
    Ok(())
}

pub(crate) struct MutationFinishCtx<'a> {
    pub(crate) ws: &'a Path,
    pub(crate) action_desc: &'a str,
    pub(crate) weakening: bool,
    pub(crate) created_new: bool,
    pub(crate) changed: bool,
    pub(crate) sign_key: Option<&'a Path>,
    pub(crate) base_ref: Option<&'a str>,
    pub(crate) pre_mutation_lock: Option<&'a PolicyLockfile>,
    pub(crate) controls: &'a PolicyControls,
    pub(crate) hierarchy: &'a [String],
    pub(crate) parent_floor: Option<&'a PolicyControls>,
    pub(crate) json: bool,
}

pub(crate) fn finish_policy_mutation(ctx: MutationFinishCtx<'_>) -> ExitCode {
    if ctx.created_new
        && let Err((code, msg)) = verify_workspace_axioms_for_controls(ctx.ws, ctx.controls)
    {
        return emit_policy_err(ctx.json, code, &msg);
    }
    let lock = match compute_policy_lock_with_parent_floor(
        ctx.ws,
        ctx.controls,
        ctx.hierarchy,
        ctx.parent_floor,
    ) {
        Ok(l) => l,
        Err(msg) => {
            return emit_policy_err(
                ctx.json,
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                &msg,
            );
        }
    };
    if let Err(e) = write_policy_lock_nofollow(ctx.ws, &lock) {
        let code = if e.kind() == io::ErrorKind::PermissionDenied {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        return emit_policy_err(
            ctx.json,
            ExitCode::from(code),
            &format!("failed writing `policy.lock.json`: {e}"),
        );
    }

    let mut sigs_written: Option<(String, usize, String)> = None;
    if let Some(key) = ctx.sign_key {
        let (base_lock, base_src) =
            match resolve_base_lock_for_signing(ctx.ws, ctx.base_ref, ctx.pre_mutation_lock) {
                Ok(pair) => pair,
                Err((c, m)) => return emit_policy_err(ctx.json, c, &m),
            };
        match append_dedup_ratchet_signature(ctx.ws, &base_lock, &lock, key) {
            Ok((sigs_path, count)) => {
                sigs_written = Some((sigs_path.display().to_string(), count, base_src));
            }
            Err((c, m)) => return emit_policy_err(ctx.json, c, &m),
        }
    }

    let team_signing_hint =
        ctx.weakening && ctx.sign_key.is_none() && has_maintainers_toml_on_disk(ctx.ws);
    if ctx.created_new {
        eprintln!(
            "NOTE: Initialized `policy.lock.json` (schema v{}) sealing `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`. After future rule/constitution edits, run `cortex policy reseal`.",
            lock.schema_version
        );
    }
    if team_signing_hint {
        eprintln!(
            "NOTE: `_genesis/maintainers.toml` is active — weakening `policy.lock.json` requires Ed25519 SSHSIG quorum in `policy.lock.json.sigs`. Sign with: `cortex policy sign --base HEAD --sign-key <path/to/id_ed25519>` (each required maintainer)."
        );
    }

    if ctx.json {
        crate::fmt::print_json(&json!({
            "status": "ok",
            "action": ctx.action_desc,
            "created_new": ctx.created_new,
            "changed": ctx.changed,
            "schema_version": lock.schema_version,
            "lock_blake3": lock.lock_blake3,
            "effective_controls": lock.effective_controls,
            "parent_controls_floor": lock.parent_controls_floor,
            "sigs_file": sigs_written.as_ref().map(|(p, _, _)| p.as_str()),
                "sigs_count": sigs_written.as_ref().map(|(_, n, _)| *n),
                "signed_against": sigs_written.as_ref().map(|(_, _, b)| b.as_str()),
                "team_signing_required": team_signing_hint,
            }));
    } else {
        println!(
            "cortex policy {}: OK (schema={}, changed={}, lock_blake3={})",
            ctx.action_desc, lock.schema_version, ctx.changed, lock.lock_blake3
        );
        if let Some((path, count, base_src)) = sigs_written {
            println!("  signed against {base_src} -> {path} ({count} signature block(s))");
        }
    }
    ExitCode::from(EXIT_OK)
}
