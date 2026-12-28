//! Human-only vanilla ADR importer (`cortex adr import`, `ADR-20261227-84F0B9`).
//!
//! Strictly `StatelessZeroDb` and `MutatingForbidden` (`ADR-0022`): stages unsealed active
//! Nygard/MADR ADRs into `docs/adr/` as strictly YAML-1.2-valid `PROVISIONAL` drafts with
//! monotonic privacy preservation, pre-write all-or-nothing validation, and `O_NOFOLLOW` writes.

#![forbid(unsafe_code)]

use super::common::{resolve_workspace_or_cwd, validate_safe_cli_output_path};
use crate::adr::write_regular_file_atomic_nofollow;
use crate::cli::AdrImportArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use cortex_core::adr_dir_scan::{
    AdrDirScanError, AdrFileReadFailure, ResolvedAdrDir, ScannedAdrFile,
    canonicalize_workspace_root_nofollow, resolve_adr_dir_nofollow,
    scan_adr_dir_recursive_nofollow,
};
use cortex_core::adr_vanilla::{VanillaParsedAdr, parse_vanilla_adr};
use cortex_core::fs_safe::{
    create_dir_mode_nofollow, verify_no_symlink_chain_full, verify_path_euid_if_exists,
    write_new_nofollow_mode,
};
use cortex_core::schema::{EpistemicStatus, Reversibility, Sensitivity};
use cortex_core::{
    AdrLintSeverity, current_utc_yyyymmdd_and_iso_date, derive_canonical_adr_fallback_uid,
    extract_leading_dated_adr_uid_from_stem, is_valid_adr_uid, lint_adr_markdown,
    parse_markdown_adr,
};
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize)]
struct ImportedAdrEntry {
    source_path: String,
    dest_path: String,
    uid: String,
    sensitivity: String,
    in_place: bool,
}

struct PreparedImportCandidate {
    entry: ImportedAdrEntry,
    dest_abs: PathBuf,
    rendered_md: String,
}

#[derive(Default)]
struct ImportPlan {
    candidates: Vec<PreparedImportCandidate>,
    skipped_already_sealed: Vec<String>,
    skipped_already_staged: Vec<String>,
    skipped_retired: Vec<String>,
}

type ImportErr = (CanonicalExitCode, &'static str, String);

fn emit_import_error(
    emit_json: bool,
    exit_code: CanonicalExitCode,
    code: &str,
    message: &str,
    include_handoff: bool,
) -> ExitCode {
    crate::fmt::emit_cli_error(emit_json, exit_code, Some(code), message, include_handoff)
}

fn map_scan_err(err: AdrDirScanError) -> ImportErr {
    match err {
        AdrDirScanError::Tamper(msg) => (
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            msg,
        ),
        AdrDirScanError::NotFound(msg)
        | AdrDirScanError::UsageOrLimit(msg)
        | AdrDirScanError::SandboxRestricted(msg) => (
            CanonicalExitCode::ShallowRepoOrUsage,
            "CLI_USAGE_ERROR",
            msg,
        ),
    }
}

fn is_forbidden_import_source_dir(rel_dir: &str) -> bool {
    let first = rel_dir.split('/').next().unwrap_or("");
    first.eq_ignore_ascii_case("_cortex")
        || first.eq_ignore_ascii_case(".cortex")
        || first.eq_ignore_ascii_case("_genesis")
}

fn yaml_double_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn push_yaml_list(out: &mut String, key: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    out.push_str(key);
    out.push_str(":\n");
    for item in items {
        out.push_str("  - ");
        out.push_str(&yaml_double_quote(item));
        out.push('\n');
    }
}

fn map_io_import_err(op: &str, path: &str, err: io::Error, allow_exists: bool) -> ImportErr {
    let tamper =
        err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(libc::ELOOP);
    if tamper {
        (
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            format!("{op} `{path}`: {err}"),
        )
    } else if allow_exists && err.kind() == io::ErrorKind::AlreadyExists {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            "ADR_FILE_EXISTS",
            format!("{op} `{path}`: {err}"),
        )
    } else {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            "CLI_USAGE_ERROR",
            format!("{op} `{path}`: {err}"),
        )
    }
}

fn collect_occupied_uids_by_path(
    canon_ws: &Path,
    euid: u32,
) -> Result<HashMap<String, Vec<PathBuf>>, ImportErr> {
    let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for rel in ["docs/adr", "_cortex/decisions"] {
        let resolved = match resolve_adr_dir_nofollow(canon_ws, Some(Path::new(rel)), false, euid) {
            Ok(Some(r)) => r,
            Ok(None) | Err(AdrDirScanError::NotFound(_)) => continue,
            Err(e) => return Err(map_scan_err(e)),
        };
        let scanned = scan_adr_dir_recursive_nofollow(canon_ws, &resolved, euid, false)
            .map_err(map_scan_err)?;
        for f in scanned {
            let canon_p = fs::canonicalize(&f.abs_path).unwrap_or(f.abs_path.clone());
            let fallback_uid = derive_canonical_adr_fallback_uid(&f.abs_path).to_ascii_uppercase();
            map.entry(fallback_uid).or_default().push(canon_p.clone());
            if let Some(stem) = f.abs_path.file_stem().and_then(|s| s.to_str()) {
                let up_stem = stem.trim().to_ascii_uppercase();
                if !up_stem.is_empty() {
                    map.entry(up_stem).or_default().push(canon_p.clone());
                }
                if let Some(dated) = extract_leading_dated_adr_uid_from_stem(stem) {
                    map.entry(dated).or_default().push(canon_p.clone());
                }
            }
            if let Ok(raw) = f.content {
                let vp = parse_vanilla_adr(&raw, &f.rel_path);
                if let Some(u) = vp
                    .uid
                    .as_deref()
                    .or(vp.inspection.raw_uid.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    map.entry(u.to_ascii_uppercase())
                        .or_default()
                        .push(canon_p);
                }
            }
        }
    }
    Ok(map)
}

fn verify_docs_adr_ancestors(canon_ws: &Path, euid: u32) -> Result<PathBuf, ImportErr> {
    let docs_dir = canon_ws.join("docs");
    let adr_dir = docs_dir.join("adr");
    verify_no_symlink_chain_full(&adr_dir).map_err(|msg| {
        (
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            msg,
        )
    })?;
    for (dir, label) in [(&docs_dir, "`docs`"), (&adr_dir, "`docs/adr`")] {
        verify_path_euid_if_exists(dir, euid, true, label)
            .map_err(|e| map_io_import_err("failed inspecting", label, e, false))?;
    }
    Ok(adr_dir)
}

fn precheck_external_dest_path(
    canon_ws: &Path,
    dest_abs: &Path,
    euid: u32,
) -> Result<(), ImportErr> {
    if let Err((_, msg)) = validate_safe_cli_output_path(dest_abs, Some(canon_ws)) {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            msg,
        ));
    }
    if let Some(parent) = dest_abs.parent() {
        let mut cur = canon_ws.join("docs/adr");
        if let Ok(rel_parent) = parent.strip_prefix(&cur) {
            for comp in rel_parent.components() {
                cur.push(comp);
                match fs::symlink_metadata(&cur) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err((
                            CanonicalExitCode::ShallowRepoOrUsage,
                            "CLI_USAGE_ERROR",
                            format!("failed inspecting `{}`: {e}", cur.display()),
                        ));
                    }
                    Ok(m) if m.file_type().is_symlink() || !m.is_dir() || m.uid() != euid => {
                        return Err((
                            CanonicalExitCode::PolicyTamperDetected,
                            "POLICY_TAMPER_DETECTED",
                            format!(
                                "POLICY_TAMPER_DETECTED: unsafe parent directory `{}`",
                                cur.display()
                            ),
                        ));
                    }
                    Ok(_) => {}
                }
            }
        }
    }
    match fs::symlink_metadata(dest_abs) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "CLI_USAGE_ERROR",
            format!("failed inspecting `{}`: {e}", dest_abs.display()),
        )),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink/non-regular destination `{}`",
                dest_abs.display()
            ),
        )),
        Ok(_) => Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "ADR_FILE_EXISTS",
            format!("destination already exists: `{}`", dest_abs.display()),
        )),
    }
}

fn filter_valid_uid_refs(raw_list: &[String], self_uid: &str, exclude: &HashSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw_list {
        let t = item.trim();
        if is_valid_adr_uid(t)
            && !t.eq_ignore_ascii_case(self_uid)
            && !exclude.contains(&t.to_ascii_uppercase())
            && seen.insert(t.to_ascii_uppercase())
        {
            out.push(t.to_string());
        }
    }
    out
}

fn render_provisional_import_markdown(
    parsed: &VanillaParsedAdr,
    uid: &str,
    eff_sens: Sensitivity,
    today_iso: &str,
) -> String {
    let rev = parsed
        .strict_parsed
        .as_ref()
        .and_then(|sp| sp.frontmatter.reversibility)
        .unwrap_or(Reversibility::OneWayDoor);
    let horizon = parsed
        .strict_parsed
        .as_ref()
        .and_then(|sp| sp.frontmatter.review_horizon_days)
        .unwrap_or(180)
        .clamp(1, 3650);
    let valid_from = parsed
        .valid_date_ymd
        .as_deref()
        .unwrap_or(today_iso);

    let empty = HashSet::new();
    let supersedes = filter_valid_uid_refs(&parsed.supersedes, uid, &empty);
    let sup_set: HashSet<String> = supersedes.iter().map(|s| s.to_ascii_uppercase()).collect();
    let amends = filter_valid_uid_refs(&parsed.amends, uid, &sup_set);
    let depends_on = filter_valid_uid_refs(&parsed.depends_on, uid, &sup_set);

    let mut fm = String::new();
    fm.push_str("---\n");
    fm.push_str(&format!("uid: {uid}\n"));
    fm.push_str(&format!("title: {}\n", yaml_double_quote(&parsed.title)));
    fm.push_str("node_type: DECISION\n");
    fm.push_str(&format!("reversibility: {}\n", rev.as_str()));
    fm.push_str("epistemic_status: PROVISIONAL\n");
    fm.push_str(&format!("sensitivity: {}\n", eff_sens.as_str()));
    fm.push_str(&format!("valid_from: {valid_from}\n"));
    fm.push_str(&format!("review_horizon_days: {horizon}\n"));
    push_yaml_list(&mut fm, "path_globs", &parsed.path_globs);
    push_yaml_list(&mut fm, "exclude_path_globs", &parsed.exclude_path_globs);
    push_yaml_list(&mut fm, "risk_tags", &parsed.risk_tags);
    push_yaml_list(&mut fm, "supersedes", &supersedes);
    push_yaml_list(&mut fm, "amends", &amends);
    push_yaml_list(&mut fm, "depends_on", &depends_on);
    push_yaml_list(&mut fm, "assumptions", &parsed.assumptions);
    push_yaml_list(&mut fm, "revisit_if", &parsed.revisit_if);
    push_yaml_list(&mut fm, "verified_by", &parsed.verified_by);
    fm.push_str("---\n\n");

    let body = parsed.body.trim_start_matches(['\r', '\n']);
    fm.push_str(body);
    if !fm.ends_with('\n') {
        fm.push('\n');
    }
    fm
}

fn is_already_staged_provisional(parsed: &VanillaParsedAdr) -> bool {
    parsed.inspection.claimed_provisional
        || parsed
            .strict_parsed
            .as_ref()
            .is_some_and(|sp| sp.frontmatter.epistemic_status == Some(EpistemicStatus::Provisional))
}

struct ImportCandidateCtx<'a> {
    canon_ws: &'a Path,
    resolved: &'a ResolvedAdrDir,
    occupied: &'a HashMap<String, Vec<PathBuf>>,
    requested_sens: Sensitivity,
    today_iso: &'a str,
    euid: u32,
}

fn build_validated_import_candidate(
    ctx: &ImportCandidateCtx<'_>,
    file: ScannedAdrFile,
    parsed: &VanillaParsedAdr,
    batch_uids: &mut HashSet<String>,
) -> Result<PreparedImportCandidate, ImportErr> {
    let eff_sens = if parsed.inspection.explicit_local_only
        || (parsed.inspection.has_cortex_epistemic_or_sealing_keys
            && parsed.inspection.explicit_sensitivity_value.is_none())
    {
        Sensitivity::LocalOnly
    } else {
        ctx.requested_sens
    };
    let uid = parsed
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|u| is_valid_adr_uid(u))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(&file.dir_rel_path)));
    let uid_upper = uid.to_ascii_uppercase();
    let canon_src = fs::canonicalize(&file.abs_path).unwrap_or(file.abs_path.clone());
    if let Some(paths) = ctx.occupied.get(&uid_upper)
        && paths.iter().any(|p| p != &canon_src)
    {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "ADR_UID_COLLISION",
            format!(
                "ADR_UID_COLLISION: `{uid}` derived for `{}` collides with an existing ADR",
                file.rel_path
            ),
        ));
    }
    if !batch_uids.insert(uid_upper) {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            "ADR_UID_COLLISION",
            format!(
                "ADR_UID_COLLISION: duplicate UID `{uid}` within import batch at `{}`",
                file.rel_path
            ),
        ));
    }

    let dest_rel = format!("docs/adr/{}", file.dir_rel_path);
    let dest_abs = ctx.canon_ws.join("docs/adr").join(&file.dir_rel_path);
    if !ctx.resolved.is_canonical_docs_adr {
        precheck_external_dest_path(ctx.canon_ws, &dest_abs, ctx.euid)?;
    } else if let Err((_, msg)) = validate_safe_cli_output_path(&dest_abs, Some(ctx.canon_ws)) {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            msg,
        ));
    }
    let rendered_md = render_provisional_import_markdown(parsed, &uid, eff_sens, ctx.today_iso);
    parse_markdown_adr(&rendered_md).map_err(|e| {
        (
            CanonicalExitCode::CiViolation,
            "ADR_LINT_VIOLATION",
            format!("{dest_rel}: strict YAML 1.2 validation failed: {e}"),
        )
    })?;
    let lint_rep = lint_adr_markdown(&rendered_md, &dest_rel);
    if let Some(err) = lint_rep
        .findings
        .iter()
        .find(|f| f.severity == AdrLintSeverity::Error)
    {
        return Err((
            CanonicalExitCode::CiViolation,
            "ADR_LINT_VIOLATION",
            format!("[{}] {}", err.code, err.message),
        ));
    }
    Ok(PreparedImportCandidate {
        entry: ImportedAdrEntry {
            source_path: file.rel_path,
            dest_path: dest_rel,
            uid,
            sensitivity: eff_sens.as_str().to_string(),
            in_place: ctx.resolved.is_canonical_docs_adr,
        },
        dest_abs,
        rendered_md,
    })
}

fn prepare_import_plan(
    ctx: &ImportCandidateCtx<'_>,
    scanned: Vec<ScannedAdrFile>,
) -> Result<ImportPlan, ImportErr> {
    let mut plan = ImportPlan::default();
    let mut batch_uids: HashSet<String> = HashSet::new();

    for file in scanned {
        let raw = match &file.content {
            Ok(s) => s.clone(),
            Err(AdrFileReadFailure::SizeLimitExceeded(sz)) => {
                return Err((
                    CanonicalExitCode::CiViolation,
                    "ADR_LINT_VIOLATION",
                    format!("{}: file ({sz} B) exceeds 64 KiB limit", file.rel_path),
                ));
            }
            Err(AdrFileReadFailure::InvalidUtf8OrNul(msg)) => {
                return Err((
                    CanonicalExitCode::CiViolation,
                    "ADR_LINT_VIOLATION",
                    format!("{}: {msg}", file.rel_path),
                ));
            }
        };
        let parsed = parse_vanilla_adr(&raw, &file.rel_path);
        if parsed.inspection.unclosed_frontmatter {
            return Err((
                CanonicalExitCode::CiViolation,
                "ADR_LINT_VIOLATION",
                format!("{}: unclosed YAML frontmatter `---` delimiter", file.rel_path),
            ));
        }
        if parsed.inspection.claimed_sealed {
            plan.skipped_already_sealed.push(file.rel_path);
            continue;
        }
        if is_already_staged_provisional(&parsed) {
            plan.skipped_already_staged.push(file.rel_path);
            continue;
        }
        if parsed.status.is_retired() {
            plan.skipped_retired.push(file.rel_path);
            continue;
        }
        let cand = build_validated_import_candidate(ctx, file, &parsed, &mut batch_uids)?;
        plan.candidates.push(cand);
    }
    Ok(plan)
}

fn execute_import_writes(
    canon_ws: &Path,
    adr_dir: &Path,
    candidates: &[PreparedImportCandidate],
) -> Result<(), ImportErr> {
    if candidates.is_empty() {
        return Ok(());
    }
    create_dir_mode_nofollow(adr_dir, 0o755)
        .map_err(|e| map_io_import_err("failed creating", &adr_dir.display().to_string(), e, false))?;
    for cand in candidates {
        if cand.entry.in_place {
            write_regular_file_atomic_nofollow(
                canon_ws,
                Path::new(&cand.entry.dest_path),
                &cand.rendered_md,
            )
            .map_err(|e| map_io_import_err("failed updating", &cand.entry.dest_path, e, false))?;
        } else {
            write_new_nofollow_mode(&cand.dest_abs, cand.rendered_md.as_bytes(), 0o644, 0o755)
                .map_err(|e| map_io_import_err("failed writing", &cand.entry.dest_path, e, true))?;
        }
    }
    Ok(())
}

/// Execute human-only `cortex adr import --sensitivity <TIER> [--dir <PATH>] [--dry-run] [--workspace <DIR>] [--json]`.
pub fn run_adr_import_cli(args: AdrImportArgs) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex adr import") {
        return emit_import_error(
            args.json,
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED",
            &msg,
            true,
        );
    }
    run_adr_import_cli_verified(args)
}

fn run_adr_import_cli_verified(args: AdrImportArgs) -> ExitCode {
    let res = (|| -> Result<(String, ImportPlan), ImportErr> {
        let ws = resolve_workspace_or_cwd(args.workspace).map_err(|e| {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                "CLI_USAGE_ERROR",
                e,
            )
        })?;
        let canon_ws = canonicalize_workspace_root_nofollow(&ws).map_err(map_scan_err)?;
        let euid = current_euid();
        let resolved = resolve_adr_dir_nofollow(&canon_ws, args.dir.as_deref(), true, euid)
            .map_err(map_scan_err)?
            .ok_or_else(|| {
                (
                    CanonicalExitCode::ShallowRepoOrUsage,
                    "CLI_USAGE_ERROR",
                    format!(
                        "no conventional ADR directory found (probed: {}); pass `--dir <PATH>` explicitly",
                        cortex_core::adr_dir_scan::ADR_AUTO_DISCOVERY_DIRS.join(", "),
                    ),
                )
            })?;
        if is_forbidden_import_source_dir(&resolved.rel_dir) {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED",
                format!(
                    "POLICY_TAMPER_DETECTED: refusing governance directory `{}` as `cortex adr import --dir` source",
                    resolved.rel_dir
                ),
            ));
        }
        let adr_dir = verify_docs_adr_ancestors(&canon_ws, euid)?;
        let scanned = scan_adr_dir_recursive_nofollow(&canon_ws, &resolved, euid, true)
            .map_err(map_scan_err)?;
        let occupied = collect_occupied_uids_by_path(&canon_ws, euid)?;
        let (_, today_iso) = current_utc_yyyymmdd_and_iso_date();
        let plan = prepare_import_plan(
            &ImportCandidateCtx {
                canon_ws: &canon_ws,
                resolved: &resolved,
                occupied: &occupied,
                requested_sens: args.sensitivity.into(),
                today_iso: &today_iso,
                euid,
            },
            scanned,
        )?;
        if !args.dry_run {
            execute_import_writes(&canon_ws, &adr_dir, &plan.candidates)?;
        }
        Ok((resolved.rel_dir, plan))
    })();

    match res {
        Ok((source_dir, plan)) => {
            let entries: Vec<ImportedAdrEntry> =
                plan.candidates.into_iter().map(|c| c.entry).collect();
            if args.json {
                crate::fmt::print_json(&json!({
                    "ok": true,
                    "dry_run": args.dry_run,
                    "source_dir": source_dir,
                    "imported_count": entries.len(),
                    "imported": entries,
                    "skipped_already_sealed": plan.skipped_already_sealed,
                    "skipped_already_staged": plan.skipped_already_staged,
                    "skipped_retired": plan.skipped_retired,
                }));
            } else {
                let verb = if args.dry_run { "Would import" } else { "Imported" };
                println!(
                    "cortex adr import: {verb} {} ADR(s) from `{source_dir}` into `docs/adr/` (skipped: {} sealed, {} staged, {} retired)",
                    entries.len(),
                    plan.skipped_already_sealed.len(),
                    plan.skipped_already_staged.len(),
                    plan.skipped_retired.len(),
                );
                if !args.dry_run && !entries.is_empty() {
                    println!(
                        "Next: review `PROVISIONAL` frontmatter, then seal via `/dev/tty`: git add docs/adr && cortex adr stamp --staged"
                    );
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err((exit, code, msg)) => emit_import_error(args.json, exit, code, &msg, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::AdrDraftSensitivityArg;
    use std::os::unix::fs::symlink;

    #[test]
    fn adr_import_verified_handles_external_inplace_privacy_prewrite_and_collisions() {
        let base = std::env::temp_dir().join(format!("cx-adr-import-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();
        fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();

        fs::write(ws.join("docs/decisions/README.md"), "# Index\n").unwrap();
        fs::write(
            ws.join("docs/decisions/0001-record-decisions.md"),
            "# 1. Record architecture decisions\n\nDate: 2024-01-01\n\n## Status\n\nAccepted\n\nSuperseded by [2. Use MADR](0002-use-madr.markdown)\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/0002-use-madr.markdown"),
            "---\nstatus: accepted\ndate: 2026-01-15\ndecision-makers: @alice\ncortex_stamp: deadbeef\n---\n# 2. Use MADR\n\n## Context\nNeed structured ADRs.\n\n## Decision\nUse MADR.\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/0003-private-note.md"),
            "---\nsensitivity: local_only\ndate: 2026-02-01\n---\n# 3. Private Note\n\nKeep local.\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/0004-very-long-architecture-decision-title-that-exceeds-sixty-four-characters-easily.md"),
            "# 4. Long Stem\n\n## Status\n\nAccepted\n",
        )
        .unwrap();

        // 1. Forbidden governance `--dir` fails closed `EXIT 78`.
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: Some(PathBuf::from("_cortex/decisions")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 2. Dry-run writes 0 files.
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: None,
                dry_run: true,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(EXIT_OK)
        );
        assert!(!ws.join("docs/adr").exists());

        // 3. Pre-write all-or-nothing symlink guard aborts whole batch with 0 writes.
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        let outside = base.join("outside.md");
        fs::write(&outside, "outside").unwrap();
        symlink(&outside, ws.join("docs/adr/0003-private-note.md")).unwrap();
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: Some(PathBuf::from("docs/decisions")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
        assert!(!ws.join("docs/adr/0002-use-madr.markdown").exists());
        fs::remove_file(ws.join("docs/adr/0003-private-note.md")).unwrap();

        // 4. Real import preserves filenames, strips stamps, preserves `local_only`, skips retired.
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: Some(PathBuf::from("docs/decisions")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(EXIT_OK)
        );
        let imp_madr = fs::read_to_string(ws.join("docs/adr/0002-use-madr.markdown")).unwrap();
        assert!(imp_madr.contains("epistemic_status: PROVISIONAL"));
        // Stray `cortex_stamp:` is stripped AND omitted sensitivity on a CORTEX-keyed file fails closed to `local_only`.
        assert!(imp_madr.contains("sensitivity: local_only"));
        assert!(!imp_madr.contains("cortex_stamp:"));
        assert!(lint_adr_markdown(&imp_madr, "docs/adr/0002-use-madr.markdown").ok);
        let imp_long = fs::read_to_string(
            ws.join("docs/adr/0004-very-long-architecture-decision-title-that-exceeds-sixty-four-characters-easily.md"),
        )
        .unwrap();
        assert!(imp_long.contains("sensitivity: shareable"));
        let imp_sec = fs::read_to_string(ws.join("docs/adr/0003-private-note.md")).unwrap();
        assert!(imp_sec.contains("sensitivity: local_only"));
        assert!(!ws.join("docs/adr/0001-record-decisions.md").exists());

        // 5. In-place upgrade of unsealed vanilla ADR in `docs/adr/` excludes own path from UID
        //    collision check, while re-importing already-staged files is idempotent.
        fs::write(
            ws.join("docs/adr/0009-inplace.md"),
            "# 9. In-Place Upgrade\n\n## Status\n\nAccepted\n",
        )
        .unwrap();
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Public,
                dir: Some(PathBuf::from("docs/adr")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(EXIT_OK)
        );
        let upgraded = fs::read_to_string(ws.join("docs/adr/0009-inplace.md")).unwrap();
        assert!(upgraded.contains("uid: ADR-0009-INPLACE"));
        assert!(upgraded.contains("epistemic_status: PROVISIONAL"));
        assert!(upgraded.contains("sensitivity: public"));

        // 6. Existing destination file collision on external re-import aborts `EXIT 64`.
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: Some(PathBuf::from("docs/decisions")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr_import_regression_h4_provisional_sensitivity_and_fallback_uid_collision() {
        let base = std::env::temp_dir().join(format!(
            "cx-adr-import-h4-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("docs/decisions")).unwrap();

        // 1. Omitted-sensitivity PROVISIONAL draft in `docs/adr/` must be skipped (never escalated
        //    from implicit `local_only` to `--sensitivity public`).
        let omitted_prov = "---\nuid: ADR-OMITTED-SENS\ntitle: \"Omitted Sens\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nvalid_from: 2026-12-27\n---\n\n## Decision\nStay local.\n";
        fs::write(ws.join("docs/adr/0001-omitted-prov.md"), omitted_prov).unwrap();

        // 2. CORTEX-keyed file carrying a sealing key without `epistemic_status` and without
        //    `sensitivity` must strip the stamp and fail closed to `sensitivity: local_only` even
        //    under `--sensitivity public`.
        fs::write(
            ws.join("docs/adr/0002-partial-cortex.md"),
            "---\nuid: ADR-PARTIAL-CORTEX\nstamped_blake3: deadbeef\n---\n# Partial\n\nKeep private.\n",
        )
        .unwrap();

        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Public,
                dir: Some(PathBuf::from("docs/adr")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(EXIT_OK)
        );
        // Omitted-sensitivity PROVISIONAL draft remained untouched!
        assert_eq!(
            fs::read_to_string(ws.join("docs/adr/0001-omitted-prov.md")).unwrap(),
            omitted_prov
        );
        // Partial CORTEX-keyed draft failed closed to `sensitivity: local_only`!
        let partial_out = fs::read_to_string(ws.join("docs/adr/0002-partial-cortex.md")).unwrap();
        assert!(partial_out.contains("sensitivity: local_only"), "{partial_out}");

        // 3. Fallback-UID collision across `.md` vs `.markdown` aborts external import (`EXIT 64`, 0 writes).
        fs::write(
            ws.join("docs/adr/0005-use-rust.md"),
            "# 5. Use Rust\n\n## Status\n\nAccepted\n",
        )
        .unwrap();
        fs::write(
            ws.join("docs/decisions/0005-use-rust.markdown"),
            "# 5. Use Rust (Duplicate)\n\n## Status\n\nAccepted\n",
        )
        .unwrap();
        assert_eq!(
            run_adr_import_cli_verified(AdrImportArgs {
                sensitivity: AdrDraftSensitivityArg::Shareable,
                dir: Some(PathBuf::from("docs/decisions")),
                dry_run: false,
                workspace: Some(ws.clone()),
                json: true,
            }),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert!(!ws.join("docs/adr/0005-use-rust.markdown").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
