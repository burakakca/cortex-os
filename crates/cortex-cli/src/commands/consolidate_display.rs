//! Grouped human stdout rendering, terminal-safe escaping, and zero-model read-only
//! `--show-shadow` inspection for `cortex consolidate`.

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, resolve_cortex_home_dir, resolve_workspace_or_cwd,
};
use super::consolidate_cmd::{
    ConsolidateCandidate, ConsolidateReport, DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
    execute_consolidate_for_workspace,
};
use super::consolidate_shadow::{
    DismissShadowReport, ShadowCandidateView, execute_dismiss_shadow_for_workspace,
    fetch_shadow_candidate_for_show, validate_dismiss_shadow_ids, validate_stage_shadow_ids,
};
use crate::cli::ConsolidateArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tui::escape_for_terminal_review;
use cortex_core::db::SqlitePool;
use cortex_core::db::shadow_ops::canonicalize_shadow_utc_iso;
use serde_json::json;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

/// Maximum uncorroborated single-hit (`hits == 1`) shadow rows printed inline in default human
/// stdout before collapsing the remainder into a concise summary line (`--all-shadow` lists all).
pub const DEFAULT_SHADOW_PREVIEW_LIMIT: usize = 5;

pub(super) fn check_db_path_safe(db_path: &Path) -> Result<(), (ExitCode, String)> {
    let raw_os = db_path.as_os_str();
    if raw_os.is_empty() || raw_os.to_string_lossy().contains('\0') {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "POLICY_TAMPER_DETECTED: refusing empty or NUL-containing sqlite path".to_string(),
        ));
    }
    if db_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: refusing parent traversal (`..`) in sqlite path `{}`",
                db_path.display()
            ),
        ));
    }
    let abs_db_path = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: failed resolving current working directory for sqlite path `{}`: {e}",
                    db_path.display()
                ),
            )
        })?;
        cwd.join(db_path)
    };
    if let Err(msg) = cortex_core::fs_safe::verify_no_symlink_chain_full(&abs_db_path) {
        return Err((ExitCode::from(CanonicalExitCode::PolicyTamperDetected), msg));
    }
    #[cfg(unix)]
    let expected_uid = crate::ipc::current_euid();
    match fs::symlink_metadata(&abs_db_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("cortex.sqlite not found at `{}`", db_path.display()),
        )),
        Err(e) => Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("failed stating `{}`: {e}", db_path.display()),
        )),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular sqlite `{}`",
                db_path.display()
            ),
        )),
        Ok(meta) => {
            #[cfg(unix)]
            if meta.uid() != expected_uid {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "POLICY_TAMPER_DETECTED: sqlite `{}` owned by foreign UID {} (expected {expected_uid})",
                        db_path.display(),
                        meta.uid()
                    ),
                ));
            }
            #[cfg(not(unix))]
            let _ = meta;
            let base = abs_db_path.as_os_str().to_os_string();
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut s = base.clone();
                s.push(suffix);
                let sidecar = PathBuf::from(s);
                match fs::symlink_metadata(&sidecar) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                        return Err((
                            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                            format!(
                                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular sqlite sidecar `{}`",
                                sidecar.display()
                            ),
                        ));
                    }
                    Ok(meta) => {
                        #[cfg(unix)]
                        if meta.uid() != expected_uid {
                            return Err((
                                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                                format!(
                                    "POLICY_TAMPER_DETECTED: sqlite sidecar `{}` owned by foreign UID {} (expected {expected_uid})",
                                    sidecar.display(),
                                    meta.uid()
                                ),
                            ));
                        }
                        #[cfg(not(unix))]
                        let _ = meta;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err((
                            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                            format!(
                                "POLICY_TAMPER_DETECTED: failed stating sqlite sidecar `{}`: {e}",
                                sidecar.display()
                            ),
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

fn emit_consolidate_runtime_error(emit_json: bool, err: &str) -> ExitCode {
    if err.contains("POLICY_TAMPER_DETECTED") {
        emit_consolidate_error(
            emit_json,
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            err,
        );
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    } else {
        emit_consolidate_error(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            &format!("cortex consolidate failed: {err}"),
        );
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    }
}

pub(super) fn emit_consolidate_error(
    emit_json: bool,
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    msg: &str,
) {
    if emit_json {
        let extra = error_code.map(|code| {
            let mut m = serde_json::Map::new();
            m.insert("error".to_string(), json!(code));
            m
        });
        crate::fmt::emit_cli_json_error_with_fields(exit_code, error_code, msg, extra);
    } else {
        eprintln!("{msg}");
    }
}

/// Format a grouped human-readable `cortex consolidate` summary separating Tier-1 consolidation
/// findings from the Tier-2 shadow buffer, highlighting multi-hit (`hits >= 2`) shadow candidates
/// first, collapsing single-hit (`hits == 1`) entries beyond [`DEFAULT_SHADOW_PREVIEW_LIMIT`]
/// unless `all_shadow` is `true`, and passing every untrusted string through
/// [`escape_for_terminal_review`].
pub(crate) fn format_consolidate_human_report(rep: &ConsolidateReport, all_shadow: bool) -> String {
    let mut out = String::new();
    let mode = if rep.dry_run { "dry-run" } else { "staged" };
    let (tier1, shadow): (Vec<&ConsolidateCandidate>, Vec<&ConsolidateCandidate>) = rep
        .candidates
        .iter()
        .partition(|c| c.kind != "shadow_candidate");

    let _ = writeln!(
        out,
        "cortex consolidate ({mode}): scanned {} active node(s), shadow_pruned={}, shadow_active={}, {} consolidation finding(s), {} unpromoted shadow candidate(s), {} staged HITL item(s)",
        rep.scanned_nodes,
        rep.shadow_pruned,
        rep.shadow_active,
        tier1.len(),
        shadow.len(),
        rep.staged_mutation_ids.len()
    );

    if !tier1.is_empty() {
        let _ = writeln!(out, "Consolidation findings ({}):", tier1.len());
        for c in &tier1 {
            let (kind_esc, _) = escape_for_terminal_review(&c.kind);
            let (uid_esc, _) = escape_for_terminal_review(&c.primary_uid);
            let (reason_esc, _) = escape_for_terminal_review(&c.reason);
            let _ = writeln!(out, "  - [{kind_esc}] {uid_esc} — {reason_esc}");
        }
    }

    if !shadow.is_empty() {
        let (corroborated, single_hit): (Vec<&ConsolidateCandidate>, Vec<&ConsolidateCandidate>) =
            shadow
                .into_iter()
                .partition(|c| c.shadow_hits.unwrap_or(1) >= 2);
        let _ = writeln!(
            out,
            "Tier-2 shadow buffer ({} unpromoted; {} multi-hit, {} single-hit):",
            corroborated.len() + single_hit.len(),
            corroborated.len(),
            single_hit.len()
        );
        for c in &corroborated {
            let (uid_esc, _) = escape_for_terminal_review(&c.primary_uid);
            let (reason_esc, _) = escape_for_terminal_review(&c.reason);
            let _ = writeln!(out, "  - [shadow_candidate] {uid_esc} — {reason_esc}");
        }
        let show_count = if all_shadow || single_hit.len() <= DEFAULT_SHADOW_PREVIEW_LIMIT {
            single_hit.len()
        } else {
            DEFAULT_SHADOW_PREVIEW_LIMIT
        };
        for c in single_hit.iter().take(show_count) {
            let (uid_esc, _) = escape_for_terminal_review(&c.primary_uid);
            let (reason_esc, _) = escape_for_terminal_review(&c.reason);
            let _ = writeln!(out, "  - [shadow_candidate] {uid_esc} — {reason_esc}");
        }
        let omitted = single_hit.len().saturating_sub(show_count);
        if omitted > 0 {
            let remaining = &single_hit[show_count..];
            let verified_rem = remaining
                .iter()
                .filter(|c| c.shadow_verified == Some(true))
                .count();
            let unverified_rem = omitted.saturating_sub(verified_rem);
            let _ = writeln!(
                out,
                "  ... and {omitted} more uncorroborated (hits=1) shadow candidate(s) ({verified_rem} verified, {unverified_rem} unverified; pass --all-shadow to list all, --show-shadow <ID> to inspect full text, or --dismiss-shadow <ID> to clear)"
            );
        }
    }

    if let Some(ref rec) = rep.shadow_review_outcomes.recommendation {
        let (rec_esc, _) = escape_for_terminal_review(rec);
        let _ = writeln!(out, "  recommendation: {rec_esc}");
    }
    out
}

/// Format one full untruncated shadow candidate view for human terminal inspection, passing every
/// untrusted field through [`escape_for_terminal_review`].
pub(crate) fn format_shadow_candidate_detail(view: &ShadowCandidateView) -> String {
    let (id_esc, c0) = escape_for_terminal_review(&view.candidate_id);
    let (prov_esc, c1) = escape_for_terminal_review(&view.provenance);
    let (created_esc, c2) = escape_for_terminal_review(&view.created_at);
    let (updated_esc, c3) = escape_for_terminal_review(&view.updated_at);
    let (expires_esc, c4) = escape_for_terminal_review(&view.expires_at);
    let (text_esc, c5) = escape_for_terminal_review(&view.text);
    let (prom_esc, c6) = match view.promoted_mutation_id.as_deref() {
        Some(mid) => escape_for_terminal_review(mid),
        None => ("none".to_string(), 0),
    };
    let hidden_total = c0 + c1 + c2 + c3 + c4 + c5 + c6;

    let mut out = String::new();
    let _ = writeln!(out, "Shadow candidate: {id_esc}");
    let _ = writeln!(
        out,
        "  status:     {} (promoted={prom_esc})",
        if view.expired { "expired" } else { "active" }
    );
    let _ = writeln!(
        out,
        "  hits:       {} | score: {:.4} | provenance: {prov_esc}",
        view.hits, view.decision_score
    );
    let _ = writeln!(
        out,
        "  timestamps: created={created_esc} updated={updated_esc} expires={expires_esc}"
    );
    if hidden_total > 0 {
        let _ = writeln!(
            out,
            "  warning:    escaped {hidden_total} hidden/control terminal character(s)"
        );
    }
    let _ = writeln!(out, "  text:       {text_esc}");
    out
}

/// Format the compact zero-model `--dismiss-shadow` summary for human terminal output, escaping
/// every candidate ID through [`escape_for_terminal_review`].
pub(crate) fn format_dismiss_shadow_report(rep: &DismissShadowReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "cortex consolidate (--dismiss-shadow): dismissed {} shadow candidate(s) (shadow_pruned={}, shadow_active={}, shadow_unpromoted={}):",
        rep.dismissed_shadow_ids.len(),
        rep.shadow_pruned,
        rep.shadow_active,
        rep.shadow_unpromoted
    );
    for cid in &rep.dismissed_shadow_ids {
        let (cid_esc, _) = escape_for_terminal_review(cid);
        let _ = writeln!(out, "  - {cid_esc}");
    }
    out
}

/// Strictly SQLite-only, zero-model (`SqliteOnlyZeroModel`) handler for
/// `cortex consolidate --dismiss-shadow`. Private so callers must enter via
/// `run_consolidate_cli_args_with_context` (enforcing unconditional subagent `EXIT 78`).
fn run_dismiss_shadow_cli(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    cortex_home_override: Option<&Path>,
    raw_dismiss_ids: &[String],
    now_iso: &str,
    emit_json: bool,
) -> ExitCode {
    let validated_dismiss_ids = match validate_dismiss_shadow_ids(raw_dismiss_ids) {
        Ok(ids) if !ids.is_empty() => ids,
        Ok(_) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                "cortex consolidate error: invalid empty --dismiss-shadow candidate ID list",
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let db_path = db_opt.unwrap_or_else(|| {
        cortex_home_override
            .map(Path::to_path_buf)
            .unwrap_or_else(resolve_cortex_home_dir)
            .join("cortex.sqlite")
    });
    if let Err((code, msg)) = check_db_path_safe(&db_path) {
        let is_tamper = code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        let canon = if is_tamper {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        let err_code = is_tamper.then_some("POLICY_TAMPER_DETECTED");
        emit_consolidate_error(emit_json, canon, err_code, &msg);
        return code;
    }

    match execute_dismiss_shadow_for_workspace(&ws, &db_path, &validated_dismiss_ids, now_iso) {
        Ok(rep) => {
            if emit_json {
                crate::fmt::print_json(&rep);
            } else {
                print!("{}", format_dismiss_shadow_report(&rep));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => emit_consolidate_runtime_error(emit_json, &e),
    }
}

/// Strictly read-only, zero-model (`SqliteOnlyZeroModel`) handler for
/// `cortex consolidate --show-shadow`. Private so callers must enter via
/// `run_consolidate_cli_args_with_context` (enforcing unconditional subagent `EXIT 78`).
fn run_show_shadow_cli(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    cortex_home_override: Option<&Path>,
    raw_candidate_id: &str,
    now_iso: &str,
    emit_json: bool,
) -> ExitCode {
    let trimmed_id = raw_candidate_id.trim();
    if trimmed_id.is_empty() {
        emit_consolidate_error(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            "cortex consolidate error: invalid empty --show-shadow candidate ID",
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let canon_now = match canonicalize_shadow_utc_iso(now_iso) {
        Ok(ts) => ts,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let db_path = db_opt.unwrap_or_else(|| {
        cortex_home_override
            .map(Path::to_path_buf)
            .unwrap_or_else(resolve_cortex_home_dir)
            .join("cortex.sqlite")
    });
    if let Err((code, msg)) = check_db_path_safe(&db_path) {
        let is_tamper = code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        let canon = if is_tamper {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        let err_code = is_tamper.then_some("POLICY_TAMPER_DETECTED");
        emit_consolidate_error(emit_json, canon, err_code, &msg);
        return code;
    }

    let namespace = compute_workspace_namespace_readonly(&ws);
    let pool = match SqlitePool::open_cortex_readonly(&db_path, 1) {
        Ok(p) => p,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate failed: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let conn = match pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate failed: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    match fetch_shadow_candidate_for_show(&conn, &namespace, trimmed_id, &canon_now) {
        Ok(view) => {
            if emit_json {
                let payload = json!({ "ok": true, "candidate": view });
                crate::fmt::print_json(&payload);
            } else {
                print!("{}", format_shadow_candidate_detail(&view));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => emit_consolidate_runtime_error(emit_json, &e),
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ConsolidateCliContext<'a> {
    pub(super) cortex_home_override: Option<&'a Path>,
    pub(super) origin_trace_opt: Option<&'a str>,
    pub(super) now_iso: &'a str,
    pub(super) emit_json: bool,
}

pub fn run_consolidate_cli_args(args: ConsolidateArgs) -> ExitCode {
    let origin_env = crate::ipc::peer_process::inspect_current_process_origin_trace();
    let now_iso = monotonic_iso8601_utc();
    let emit_json = args.json;
    run_consolidate_cli_args_with_context(
        args,
        ConsolidateCliContext {
            cortex_home_override: None,
            origin_trace_opt: origin_env.as_deref(),
            now_iso: &now_iso,
            emit_json,
        },
    )
}

pub fn run_consolidate_cli_impl(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    similarity_threshold: Option<f64>,
    stage_hitl: bool,
    stage_shadow_ids: Vec<String>,
    emit_json: bool,
) -> ExitCode {
    let origin_env = crate::ipc::peer_process::inspect_current_process_origin_trace();
    run_consolidate_cli_with_origin(
        workspace_opt,
        db_opt,
        similarity_threshold,
        stage_hitl,
        &stage_shadow_ids,
        origin_env.as_deref(),
        emit_json,
    )
}

pub(super) fn run_consolidate_cli_args_with_context(
    args: ConsolidateArgs,
    ctx: ConsolidateCliContext<'_>,
) -> ExitCode {
    let emit_json = args.json || ctx.emit_json;
    // Unconditional binary defense-in-depth (`ADR-0022` `MutatingForbidden` + `AC-06.1`):
    // every `cortex consolidate` mode (bare, `--all-shadow`, `--show-shadow`, `--dismiss-shadow`,
    // `--stage`, `--stage-shadow`) is strictly local-terminal-only and fails closed with `EXIT 78`
    // in subagent sessions ahead of usage checks, DB opens, or model loading.
    if ctx.origin_trace_opt.is_some_and(|v| !v.trim().is_empty()) {
        let msg = "SelfCorroborationForbidden: subagent sessions cannot execute cortex consolidate.";
        emit_consolidate_error(
            emit_json,
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            msg,
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if let Some(ref show_id) = args.show_shadow {
        if args.stage
            || !args.stage_shadow.is_empty()
            || !args.dismiss_shadow.is_empty()
            || args.all_shadow
            || args.threshold.is_some()
        {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                "cortex consolidate error: --show-shadow cannot be combined with --stage, --stage-shadow, --dismiss-shadow, --all-shadow, or --threshold",
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        return run_show_shadow_cli(
            args.workspace,
            args.db,
            ctx.cortex_home_override,
            show_id,
            ctx.now_iso,
            emit_json,
        );
    }

    if !args.dismiss_shadow.is_empty() {
        if args.stage
            || !args.stage_shadow.is_empty()
            || args.all_shadow
            || args.threshold.is_some()
        {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                "cortex consolidate error: --dismiss-shadow cannot be combined with --stage, --stage-shadow, --all-shadow, or --threshold",
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        return run_dismiss_shadow_cli(
            args.workspace,
            args.db,
            ctx.cortex_home_override,
            &args.dismiss_shadow,
            ctx.now_iso,
            emit_json,
        );
    }

    let threshold = args.threshold.unwrap_or(DEFAULT_CONSOLIDATE_SIM_THRESHOLD);
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        let msg = format!("invalid similarity_threshold `{threshold}` (expected 0.0..=1.0)");
        emit_consolidate_error(emit_json, CanonicalExitCode::ShallowRepoOrUsage, None, &msg);
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let validated_shadow_ids = match validate_stage_shadow_ids(&args.stage_shadow) {
        Ok(ids) => ids,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(e) = crate::neural_embed::resolve_embedder_selection_mode(None) {
        emit_consolidate_error(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            &format!("cortex consolidate error: {e}"),
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            emit_consolidate_error(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                None,
                &format!("cortex consolidate error: {e}"),
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let db_path = args.db.unwrap_or_else(|| {
        ctx.cortex_home_override
            .map(Path::to_path_buf)
            .unwrap_or_else(resolve_cortex_home_dir)
            .join("cortex.sqlite")
    });
    if let Err((code, msg)) = check_db_path_safe(&db_path) {
        let is_tamper = code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        let canon = if is_tamper {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        let err_code = is_tamper.then_some("POLICY_TAMPER_DETECTED");
        emit_consolidate_error(emit_json, canon, err_code, &msg);
        return code;
    }

    match execute_consolidate_for_workspace(
        &ws,
        &db_path,
        ctx.cortex_home_override,
        threshold,
        args.stage,
        &validated_shadow_ids,
        ctx.now_iso,
    ) {
        Ok(rep) => {
            if emit_json {
                crate::fmt::print_json(&rep);
            } else {
                print!("{}", format_consolidate_human_report(&rep, args.all_shadow));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => emit_consolidate_runtime_error(emit_json, &e),
    }
}

pub(super) fn run_consolidate_cli_with_context(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    similarity_threshold: Option<f64>,
    stage_hitl: bool,
    stage_shadow_ids: &[String],
    ctx: ConsolidateCliContext<'_>,
) -> ExitCode {
    run_consolidate_cli_args_with_context(
        ConsolidateArgs {
            workspace: workspace_opt,
            db: db_opt,
            threshold: similarity_threshold,
            stage: stage_hitl,
            stage_shadow: stage_shadow_ids.to_vec(),
            all_shadow: false,
            show_shadow: None,
            dismiss_shadow: Vec::new(),
            json: ctx.emit_json,
        },
        ctx,
    )
}

pub fn run_consolidate_cli_with_origin(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    similarity_threshold: Option<f64>,
    stage_hitl: bool,
    stage_shadow_ids: &[String],
    origin_trace_opt: Option<&str>,
    emit_json: bool,
) -> ExitCode {
    let now_iso = monotonic_iso8601_utc();
    run_consolidate_cli_with_context(
        workspace_opt,
        db_opt,
        similarity_threshold,
        stage_hitl,
        stage_shadow_ids,
        ConsolidateCliContext {
            cortex_home_override: None,
            origin_trace_opt,
            now_iso: &now_iso,
            emit_json,
        },
    )
}
