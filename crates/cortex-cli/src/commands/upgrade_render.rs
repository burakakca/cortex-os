//! Rendering, CLI flag helpers, and interactive `/dev/tty` conflict resolution for
//! `cortex upgrade` (`ADR-0001`, `ADR-0018` §3).

#![forbid(unsafe_code)]

use crate::commands::upgrade_cmd::UpgradeRestartPlan;
use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::upgrade::{
    CustomizationCategory, HumanApproval, MergeFileWritten, ResolveMode, ResolveReport,
    UpgradeApplyReport, UpgradeOptions, classify_customization_category,
    format_git_commit_guidance, is_policy_lock_sealed_path_norm, read_regular_bytes_nofollow,
    resolve_merge_verified,
};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::PathBuf;

pub(crate) fn print_restart_plan_text(plan: &UpgradeRestartPlan) {
    println!(
        "restart-service plan: platform={} service_installed={} daemon_listening={} standalone_daemon={} unit_bin_mismatch={}",
        plan.platform.as_str(),
        plan.service_installed,
        plan.daemon_listening,
        plan.standalone_daemon_detected,
        plan.unit_bin_mismatch
    );
    if let Some(ref code) = plan.hello_probe.mismatch_code {
        println!("  hello_mismatch: {code}");
    }
    if let Some(ref warn) = plan.unit_bin_warning {
        println!("  warning: {warn}");
    }
    for step in &plan.planned_steps {
        println!("  step: {step}");
    }
}

pub(crate) fn emit_json_with_optional_restart<T: Serialize>(
    payload: &T,
    extra_key: Option<(&str, serde_json::Value)>,
) {
    if let Some((k, v)) = extra_key
        && let Ok(mut root) = serde_json::to_value(payload)
        && let Some(obj) = root.as_object_mut()
    {
        obj.insert(k.to_string(), v);
        if let Ok(s) = serde_json::to_string_pretty(&root) {
            println!("{s}");
        }
        return;
    }
    if let Ok(s) = serde_json::to_string_pretty(payload) {
        println!("{s}");
    }
}

/// Resolve `--pin-bin` / `--no-pin-bin` CLI overrides for `cortex upgrade`.
pub(crate) fn resolve_pin_bin_upgrade_override(
    pin_bin: Option<PathBuf>,
    no_pin_bin: bool,
) -> Result<Option<Option<PathBuf>>, String> {
    if no_pin_bin {
        return Ok(Some(None));
    }
    let Some(raw) = pin_bin else {
        return Ok(None);
    };
    let resolved = if raw.as_os_str() == "auto" {
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed resolving current executable for `--pin-bin`: {e}"))?;
        std::fs::canonicalize(&exe).unwrap_or(exe)
    } else {
        raw
    };
    eprintln!(
        "note: --pin-bin ({}) is workstation-scoped and embeds an absolute host path in generated harness configs; shared team repos should use `--no-pin-bin` (PATH-resolved \"cortex\")",
        resolved.display()
    );
    Ok(Some(Some(resolved)))
}

/// Validate `--resolve` + `--accept-local` / `--accept-merged` / `--accept-template` flag combo.
pub(crate) fn parse_resolve_mode_flags(
    has_resolve: bool,
    accept_local: bool,
    accept_merged: bool,
    accept_template: bool,
) -> Result<Option<ResolveMode>, String> {
    let count = usize::from(accept_local) + usize::from(accept_merged) + usize::from(accept_template);
    if !has_resolve {
        if count > 0 {
            return Err(
                "`--accept-local`, `--accept-merged`, and `--accept-template` require `--resolve <REL_PATH>`"
                    .to_string(),
            );
        }
        return Ok(None);
    }
    if count != 1 {
        return Err(
            "`--resolve <REL_PATH>` requires exactly one of `--accept-local`, `--accept-merged`, or `--accept-template`"
                .to_string(),
        );
    }
    if accept_local {
        Ok(Some(ResolveMode::AcceptLocal))
    } else if accept_merged {
        Ok(Some(ResolveMode::AcceptMerged))
    } else {
        Ok(Some(ResolveMode::AcceptTemplate))
    }
}

fn open_verified_tty_rw() -> Result<fs::File, String> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| format!("failed opening `/dev/tty`: {e}"))?;
    if !tty
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    Ok(tty)
}

fn sanitize_tty_preview_line(line: &str) -> String {
    line.chars()
        .map(|ch| if ch.is_control() && ch != '\t' { ' ' } else { ch })
        .collect()
}

fn print_merge_preview_excerpt(tty: &mut fs::File, workspace: &std::path::Path, merge_path: &str) {
    let _ = writeln!(tty, "--- preview: {merge_path} (first 80 lines) ---");
    let segs: Vec<&str> = merge_path.split('/').collect();
    if segs.len() > 1 && verify_dir_chain_nofollow(workspace, &segs[..segs.len() - 1]).is_err() {
        let _ = writeln!(tty, "  [preview refused: unsafe symlink ancestor in `{merge_path}`]");
        let _ = writeln!(tty, "--- end preview ---");
        let _ = tty.flush();
        return;
    }
    let full = workspace.join(merge_path);
    let is_regular = fs::symlink_metadata(&full)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false);
    if !is_regular {
        let _ = writeln!(tty, "  [preview refused: `{merge_path}` is not a regular non-symlink file]");
    } else if let Ok(bytes) = read_regular_bytes_nofollow(&full, 256 * 1024) {
        let raw = String::from_utf8_lossy(&bytes);
        let mut total = 0usize;
        for (idx, line) in raw.lines().enumerate() {
            total += 1;
            if idx < 80 {
                let safe = sanitize_tty_preview_line(line);
                let _ = writeln!(tty, "{:>4} | {safe}", idx + 1);
            }
        }
        if total > 80 {
            let _ = writeln!(tty, "... ({} more lines)", total - 80);
        }
    } else {
        let _ = writeln!(tty, "  [preview unavailable or > 256 KiB]");
    }
    let _ = writeln!(tty, "--- end preview ---");
    let _ = tty.flush();
}

/// Interactive `/dev/tty` conflict resolution menu run at the end of non-`--json` `cortex upgrade`
/// BEFORE `--restart-service` restarts the daemon (`ADR-0018` §3). Defaults safely to `[s]kip`.
pub(crate) fn prompt_interactive_merge_resolutions_on_tty(
    opts: &UpgradeOptions,
    report: &mut UpgradeApplyReport,
    approval: &HumanApproval,
) {
    if report.merge_files.is_empty() {
        return;
    }
    let Ok(mut tty) = open_verified_tty_rw() else {
        return;
    };
    let Ok(tty_read) = tty.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(tty_read);

    let mut remaining: Vec<MergeFileWritten> = Vec::new();
    for mf in report.merge_files.drain(..) {
        if is_policy_lock_sealed_path_norm(&mf.original_path) {
            let _ = writeln!(
                tty,
                "[MERGE_REVIEW] `{}` is policy.lock.json-sealed; repair YAML manually and re-run `cortex upgrade`.",
                mf.original_path
            );
            remaining.push(mf);
            continue;
        }
        let is_cat_a =
            classify_customization_category(&mf.original_path) == CustomizationCategory::CategoryA;
        loop {
            let prompt = if is_cat_a {
                format!(
                    "[MERGE_REVIEW] `{}` (Category A security kernel, conflict_markers={})\n  Action: [d]iff preview / [t]ake canonical template / [s]kip [default: s]: ",
                    mf.original_path, mf.had_conflict_markers
                )
            } else if !mf.had_conflict_markers {
                format!(
                    "[MERGE_REVIEW] `{}` (clean 3-way merge ready in `{}`)\n  Action: [d]iff preview / [m]erge accept / [t]ake template / [k]eep local / [s]kip [default: s]: ",
                    mf.original_path, mf.merge_path
                )
            } else {
                format!(
                    "[MERGE_REVIEW] `{}` (conflict_markers=true in `{}`)\n  Action: [d]iff preview / [t]ake template / [k]eep local / [s]kip [default: s]: ",
                    mf.original_path, mf.merge_path
                )
            };
            if write!(tty, "{prompt}").and_then(|()| tty.flush()).is_err() {
                remaining.push(mf);
                break;
            }
            let mut line = String::new();
            if (&mut reader).take(32).read_line(&mut line).is_err() {
                remaining.push(mf);
                break;
            }
            let choice = line.trim().to_ascii_lowercase();
            match choice.as_str() {
                "" | "s" | "skip" => {
                    remaining.push(mf);
                    break;
                }
                "d" | "diff" => {
                    print_merge_preview_excerpt(&mut tty, &opts.workspace, &mf.merge_path);
                }
                "t" | "template" => {
                    match resolve_merge_verified(
                        opts,
                        &mf.original_path,
                        ResolveMode::AcceptTemplate,
                        approval.clone(),
                    ) {
                        Ok(res) => {
                            let _ = writeln!(
                                tty,
                                "  resolved `{}` via --accept-template (sidecar_removed={})",
                                res.path, res.sidecar_removed
                            );
                            if !report.updated_files.contains(&res.path) {
                                report.updated_files.push(res.path.clone());
                            }
                            if !report.modified_protected_paths.contains(&res.path) {
                                report.modified_protected_paths.push(res.path);
                            }
                            break;
                        }
                        Err(err) => {
                            let _ = writeln!(tty, "  resolution failed: {err}");
                        }
                    }
                }
                "m" | "merge" if !is_cat_a => {
                    match resolve_merge_verified(
                        opts,
                        &mf.original_path,
                        ResolveMode::AcceptMerged,
                        approval.clone(),
                    ) {
                        Ok(res) => {
                            let _ = writeln!(
                                tty,
                                "  resolved `{}` via --accept-merged (customized={}, sidecar_removed={})",
                                res.path, res.customized, res.sidecar_removed
                            );
                            if !report.updated_files.contains(&res.path) {
                                report.updated_files.push(res.path.clone());
                            }
                            if !report.modified_protected_paths.contains(&res.path) {
                                report.modified_protected_paths.push(res.path);
                            }
                            break;
                        }
                        Err(err) => {
                            let _ = writeln!(tty, "  resolution failed: {err}");
                        }
                    }
                }
                "k" | "keep" if !is_cat_a => {
                    match resolve_merge_verified(
                        opts,
                        &mf.original_path,
                        ResolveMode::AcceptLocal,
                        approval.clone(),
                    ) {
                        Ok(res) => {
                            let _ = writeln!(
                                tty,
                                "  resolved `{}` via --accept-local (customized={}, sidecar_removed={})",
                                res.path, res.customized, res.sidecar_removed
                            );
                            break;
                        }
                        Err(err) => {
                            let _ = writeln!(tty, "  resolution failed: {err}");
                        }
                    }
                }
                _ => {
                    let _ = writeln!(tty, "  unrecognized option `{choice}`; enter d/m/t/k/s");
                }
            }
        }
    }
    report.merge_files = remaining;
    report.modified_protected_paths.sort();
    report.modified_protected_paths.dedup();
    report.git_commit_guidance = format_git_commit_guidance(
        &report.modified_protected_paths,
        &report.from_version,
        &report.to_version,
    );
}

pub(crate) fn print_resolve_report(report: &ResolveReport, json_mode: bool) {
    if json_mode {
        if let Ok(s) = serde_json::to_string_pretty(report) {
            println!("{s}");
        }
        return;
    }
    println!(
        "cortex upgrade --resolve: OK ({} mode={}, version={}, customized={}, sidecar_removed={})",
        report.path,
        report.mode.as_str(),
        report.target_version,
        report.customized,
        report.sidecar_removed
    );
    if let Some(ref bid) = report.backup_id {
        println!("  backup: {bid}");
    }
    if !report.git_commit_guidance.is_empty() {
        println!("next step (commit modified protected paths so agent Stop hook stays clean):");
        println!("  {}", report.git_commit_guidance);
    }
}

pub(crate) fn print_apply_report_text(
    report: &UpgradeApplyReport,
    restart_json: Option<&serde_json::Value>,
) {
    println!(
        "cortex upgrade: OK ({} -> {}, delta={}, backup={}, updated={}, merge_files={}, migrations={})",
        report.from_version,
        report.to_version,
        report.semver_delta.as_str(),
        report.backup_id,
        report.updated_files.len(),
        report.merge_files.len(),
        report.applied_migrations.len()
    );
    if let Some(rj) = restart_json
        && rj.get("started").and_then(|v| v.as_bool()) == Some(true)
    {
        println!(
            "cortex service restart: OK ({})",
            rj.get("detail").and_then(|v| v.as_str()).unwrap_or("started")
        );
        println!(
            "action required: reload any long-lived IDE/agent MCP servers (`cortex mcp-stdio`) so client digests match the restarted v{} daemon (prevents EXIT 76 BUILD_HASH_MISMATCH).",
            report.to_version
        );
    }
    if !report.merge_files.is_empty() {
        for mf in &report.merge_files {
            println!(
                "  [MERGE_REVIEW] {} -> {} (conflict_markers={})",
                mf.original_path, mf.merge_path, mf.had_conflict_markers
            );
        }
        println!(
            "merge reconciliation (uncommitted *.cortex-merge sidecars trigger Stop-hook POLICY_TAMPER_DETECTED):"
        );
        for mf in &report.merge_files {
            let is_cat_a =
                classify_customization_category(&mf.original_path) == CustomizationCategory::CategoryA;
            if is_cat_a {
                println!(
                    "  cortex upgrade --resolve '{}' --accept-template",
                    mf.original_path.replace('\'', "'\\''")
                );
            } else {
                println!(
                    "  cortex upgrade --resolve '{}' --accept-local   # or --accept-merged / --accept-template",
                    mf.original_path.replace('\'', "'\\''")
                );
            }
        }
    }
    if !report.git_commit_guidance.is_empty() {
        println!("next step (commit modified protected paths so agent Stop hook stays clean):");
        println!("  {}", report.git_commit_guidance);
        println!(
            "  note: on GitHub PRs modifying protected templates, a maintainer must apply the `cortex:policy-approved` label."
        );
    }
}
