//! Unified human-only strictly read-only `cortex inbox` handler (`ADR-20261226-DEAFC9`,
//! `SqliteOnlyZeroModel`, `MutatingForbidden`, zero sidecars).

#![forbid(unsafe_code)]

use super::common::{compute_workspace_namespace_readonly, try_resolve_cortex_home_dir};
use super::inbox_scan::{
    InboxDbQueues, InboxPendingHitlItem, InboxProvisionalAdrItem, InboxScanErr, InboxShadowItem,
    is_os_sandbox_eperm_io, is_os_sandbox_eperm_msg, read_inbox_sqlite_queues,
    scan_provisional_adrs_fail_closed, shell_safe_arg, validate_anchored_path_nofollow,
};
use crate::cli::InboxArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::fmt::{Badge, OutputMode};
use crate::grants::reauth::audit_reauth_store_readonly;
use crate::grants::{
    GrantStoreError, audit_grants_store_readonly, current_unix_secs, list_pending_requests,
};
use crate::ipc::current_euid;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use crate::tui::escape_for_terminal_review;
use cortex_core::MaintainersRegistry;
use cortex_core::grants::{
    GrantDuration, GrantStatus, GrantTier, is_standing_grant_overdue,
};
use serde::Serialize;
use serde_json::json;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxPendingGrantItem {
    pub(crate) request_id: String,
    pub(crate) tier: String,
    pub(crate) capability: String,
    pub(crate) target: String,
    pub(crate) suggested_duration: String,
    pub(crate) expires_at: String,
    pub(crate) reason: String,
    pub(crate) recommended_command: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxOverdueGrantItem {
    pub(crate) grant_id: String,
    pub(crate) tier: String,
    pub(crate) capability: String,
    pub(crate) target: String,
    pub(crate) next_review_at: String,
    pub(crate) review_command: String,
    pub(crate) revoke_command: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxSummary {
    pub(crate) total_actionable: usize,
    pub(crate) pending_hitl: usize,
    pub(crate) pending_grants: usize,
    pub(crate) overdue_standing_grants: usize,
    pub(crate) provisional_adrs: usize,
    pub(crate) corroborated_shadow: usize,
    pub(crate) single_hit_shadow: usize,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct InboxReport {
    pub(crate) ok: bool,
    pub(crate) exit_code: u8,
    pub(crate) workspace_namespace: String,
    pub(crate) team_mode: bool,
    pub(crate) db_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) db_detail: Option<String>,
    pub(crate) grants_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) grants_detail: Option<String>,
    pub(crate) adr_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) adr_detail: Option<String>,
    pub(crate) summary: InboxSummary,
    pub(crate) pending_hitl: Vec<InboxPendingHitlItem>,
    pub(crate) pending_hitl_truncated: bool,
    pub(crate) pending_grants: Vec<InboxPendingGrantItem>,
    pub(crate) overdue_standing_grants: Vec<InboxOverdueGrantItem>,
    pub(crate) provisional_adrs: Vec<InboxProvisionalAdrItem>,
    pub(crate) corroborated_shadow: Vec<InboxShadowItem>,
}

struct GrantsQueueResult {
    status: String,
    detail: Option<String>,
    pending: Vec<InboxPendingGrantItem>,
    overdue: Vec<InboxOverdueGrantItem>,
}

fn emit_inbox_error(
    emit_json: bool,
    code: CanonicalExitCode,
    error_code: Option<&str>,
    msg: &str,
) -> ExitCode {
    if emit_json {
        let mut extra = serde_json::Map::new();
        if code == CanonicalExitCode::PolicyTamperDetected {
            extra.insert("error".to_string(), json!("POLICY_TAMPER_DETECTED"));
        }
        crate::fmt::emit_cli_json_error_with_fields(
            code,
            error_code,
            msg,
            (!extra.is_empty()).then_some(extra),
        );
    } else {
        eprintln!("{msg}");
    }
    ExitCode::from(code)
}

fn resolve_verified_workspace(explicit: Option<&Path>) -> Result<PathBuf, InboxScanErr> {
    let raw = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().map_err(|e| {
            if is_os_sandbox_eperm_io(&e) {
                InboxScanErr::SandboxRestricted(format!("sandbox EPERM reading cwd: {e}"))
            } else {
                InboxScanErr::Usage(format!("failed reading current working directory: {e}"))
            }
        })?,
    };
    let abs = validate_anchored_path_nofollow(&raw, "workspace")?;
    match fs::symlink_metadata(&abs) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(InboxScanErr::Usage(format!(
            "workspace directory not found: `{}`",
            abs.display()
        ))),
        Err(e) if is_os_sandbox_eperm_io(&e) => Err(InboxScanErr::SandboxRestricted(format!(
            "sandbox EPERM inspecting workspace `{}`: {e}",
            abs.display()
        ))),
        Err(e) => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: failed stating workspace `{}`: {e}",
            abs.display()
        ))),
        Ok(meta) if meta.file_type().is_symlink() => Err(InboxScanErr::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked workspace `{}`",
            abs.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(InboxScanErr::Usage(format!(
            "workspace path is not a directory: `{}`",
            abs.display()
        ))),
        Ok(_) => Ok(abs),
    }
}

fn classify_grant_store_err(err: GrantStoreError) -> Result<String, InboxScanErr> {
    let msg = err.to_string();
    if matches!(err, GrantStoreError::Io(_)) && is_os_sandbox_eperm_msg(&msg) {
        Ok(msg)
    } else {
        Err(InboxScanErr::Tamper(format!("POLICY_TAMPER_DETECTED: {msg}")))
    }
}

fn read_grants_queue(
    grants_dir: &Path,
    workspace_ns: &str,
    team_mode: bool,
    now_unix: u64,
) -> Result<GrantsQueueResult, InboxScanErr> {
    let mut sandbox_detail: Option<String> = None;

    let snap_opt = match audit_grants_store_readonly(grants_dir, workspace_ns) {
        Ok(opt) => opt.flatten(),
        Err(err) => {
            sandbox_detail.get_or_insert(classify_grant_store_err(err)?);
            None
        }
    };

    // Always audit reauth store even when grants store is absent or EPERM so tamper (`EXIT 78`) wins.
    if let Err(err) = audit_reauth_store_readonly(grants_dir) {
        sandbox_detail.get_or_insert(classify_grant_store_err(err)?);
    }

    let pending_raw = match list_pending_requests(grants_dir, workspace_ns, now_unix) {
        Ok(list) => list,
        Err(err) => {
            sandbox_detail.get_or_insert(classify_grant_store_err(err)?);
            Vec::new()
        }
    };

    let pending: Vec<InboxPendingGrantItem> = pending_raw
        .into_iter()
        .map(|req| {
            let safe_id = shell_safe_arg(&req.request_id);
            let recommended_command = if req.tier == GrantTier::Tier2SensitiveBreakGlass {
                format!("cortex grant approve {safe_id} --ack-secret-risk")
            } else {
                format!("cortex grant approve {safe_id}")
            };
            InboxPendingGrantItem {
                request_id: req.request_id,
                tier: req.tier.as_str().to_string(),
                capability: req.capability.as_str().to_string(),
                target: req.target.display_summary(),
                suggested_duration: req.suggested_duration,
                expires_at: req.expires_at,
                reason: req.reason,
                recommended_command,
            }
        })
        .collect();

    let mut overdue = Vec::new();
    if let Some(snap) = snap_opt {
        for g in snap.grants {
            if g.status != GrantStatus::Active || !is_standing_grant_overdue(&g, now_unix) {
                continue;
            }
            let safe_id = shell_safe_arg(&g.grant_id);
            let next_review_at = match &g.duration {
                GrantDuration::Standing { next_review_at, .. } => next_review_at.clone(),
                _ => "unknown".to_string(),
            };
            let review_command = if team_mode {
                format!(
                    "cortex grant review {safe_id} --signer <HANDLE> --sign-key <SSH_KEY>"
                )
            } else {
                format!("cortex grant review {safe_id}")
            };
            let revoke_command = format!("cortex grant revoke {safe_id}");
            overdue.push(InboxOverdueGrantItem {
                grant_id: g.grant_id,
                tier: g.tier.as_str().to_string(),
                capability: g.capability.as_str().to_string(),
                target: g.target.display_summary(),
                next_review_at,
                review_command,
                revoke_command,
            });
        }
        overdue.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
    }

    let status = if sandbox_detail.is_some() {
        "sandbox_restricted"
    } else {
        "ok"
    };
    Ok(GrantsQueueResult {
        status: status.to_string(),
        detail: sandbox_detail,
        pending,
        overdue,
    })
}

fn render_inbox_hitl_section(out: &mut String, rep: &InboxReport, mode: &OutputMode) {
    if rep.pending_hitl.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n{} ({}):",
        mode.section_header("Pending HITL Rules & Decisions"),
        rep.summary.pending_hitl
    );
    for h in &rep.pending_hitl {
        let (id, _) = escape_for_terminal_review(&h.mutation_id);
        let (action, _) = escape_for_terminal_review(&h.requested_action);
        let state = if h.stale {
            "stale".to_string()
        } else if h.approvals_count > 0 {
            format!("approvals={}", h.approvals_count)
        } else {
            "pending".to_string()
        };
        let (title, _) = escape_for_terminal_review(&h.target_title);
        let (cmd, _) = escape_for_terminal_review(&h.recommended_command);
        let _ = writeln!(out, "  {}  [{action} | {state}]  {title}", mode.bold(&id));
        let _ = writeln!(out, "    Run: {cmd}");
        if let Some(ref rej) = h.reject_command {
            let (rej_esc, _) = escape_for_terminal_review(rej);
            let _ = writeln!(out, "    {}", mode.dim(&format!("Or:  {rej_esc}")));
        }
    }
    if rep.pending_hitl_truncated {
        let _ = writeln!(
            out,
            "  {}",
            mode.dim(&format!(
                "Showing {} of {} pending HITL item(s); resolve items or run `cortex tui` to view the full queue.",
                rep.pending_hitl.len(),
                rep.summary.pending_hitl
            ))
        );
    }
}

fn render_inbox_grants_section(out: &mut String, rep: &InboxReport, mode: &OutputMode) {
    if rep.pending_grants.is_empty() && rep.overdue_standing_grants.is_empty() {
        return;
    }
    let count = rep.pending_grants.len() + rep.overdue_standing_grants.len();
    let _ = writeln!(
        out,
        "\n{} ({count}):",
        mode.section_header("Pending & Overdue Tier-2 Grants")
    );
    for g in &rep.pending_grants {
        let (id, _) = escape_for_terminal_review(&g.request_id);
        let (target, _) = escape_for_terminal_review(&g.target);
        let (cmd, _) = escape_for_terminal_review(&g.recommended_command);
        let _ = writeln!(
            out,
            "  {}  [pending | {} | {}]  {target}",
            mode.bold(&id),
            g.tier,
            g.capability
        );
        let _ = writeln!(out, "    Run: {cmd}");
    }
    for g in &rep.overdue_standing_grants {
        let (id, _) = escape_for_terminal_review(&g.grant_id);
        let (target, _) = escape_for_terminal_review(&g.target);
        let (due, _) = escape_for_terminal_review(&g.next_review_at);
        let (cmd, _) = escape_for_terminal_review(&g.review_command);
        let (rev, _) = escape_for_terminal_review(&g.revoke_command);
        let _ = writeln!(
            out,
            "  {}  [overdue | {} | due={due}]  {target}",
            mode.bold(&id),
            g.tier
        );
        let _ = writeln!(out, "    Run: {cmd}");
        let _ = writeln!(out, "    {}", mode.dim(&format!("Or:  {rev}")));
    }
}

fn render_inbox_adrs_and_shadow(out: &mut String, rep: &InboxReport, mode: &OutputMode) {
    if !rep.provisional_adrs.is_empty() {
        let _ = writeln!(
            out,
            "\n{} ({}):",
            mode.section_header("Unstamped PROVISIONAL ADRs"),
            rep.provisional_adrs.len()
        );
        for a in &rep.provisional_adrs {
            let (path, _) = escape_for_terminal_review(&a.path);
            let (reason, _) = escape_for_terminal_review(&a.reason);
            let (cmd, _) = escape_for_terminal_review(&a.recommended_command);
            let _ = writeln!(out, "  {}  ({reason})", mode.bold(&path));
            let _ = writeln!(out, "    Run: {cmd}");
        }
    }

    let corrob_count = rep.summary.corroborated_shadow;
    let single_count = rep.summary.single_hit_shadow;
    let footer_note = match (corrob_count, single_count) {
        (0, 0) => None,
        (c, 0) => Some(format!(
            "Note: {c} corroborated passive shadow candidate(s) in Tier-2 buffer; run `cortex consolidate --all-shadow` to review."
        )),
        (0, s) => Some(format!(
            "Note: {s} single-hit passive shadow candidate(s) in Tier-2 buffer; run `cortex consolidate --all-shadow` to review."
        )),
        (c, s) => Some(format!(
            "Note: {c} corroborated and {s} single-hit passive shadow candidate(s) in Tier-2 buffer; run `cortex consolidate --all-shadow` to review."
        )),
    };
    if let Some(note) = footer_note {
        let _ = writeln!(out, "\n{}", mode.dim(&note));
    }
}

pub(crate) fn format_inbox_human(rep: &InboxReport, mode: &OutputMode) -> String {
    let mut out = String::new();
    let badge = if !rep.ok {
        mode.badge(Badge::Fail)
    } else if rep.summary.total_actionable == 0 {
        mode.badge(Badge::Ok)
    } else {
        mode.badge(Badge::Warn)
    };
    let (ns_esc, _) = escape_for_terminal_review(&rep.workspace_namespace);
    let adr_part = if rep.adr_status != "ok" {
        format!(", adrs={}", rep.adr_status)
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{badge} cortex inbox: {} actionable item(s) (namespace={ns_esc}, db={}, grants={}{adr_part})",
        rep.summary.total_actionable, rep.db_status, rep.grants_status
    );
    if let Some(ref d) = rep.db_detail {
        let (safe, _) = escape_for_terminal_review(d);
        let _ = writeln!(out, "  db_note: {safe}");
    }
    if let Some(ref d) = rep.grants_detail {
        let (safe, _) = escape_for_terminal_review(d);
        let _ = writeln!(out, "  grants_note: {safe}");
    }
    if let Some(ref d) = rep.adr_detail {
        let (safe, _) = escape_for_terminal_review(d);
        let _ = writeln!(out, "  adr_note: {safe}");
    }
    if rep.summary.total_actionable == 0 && rep.ok {
        let _ = writeln!(out, "  Inbox is clear — nothing awaiting human review.");
    }
    render_inbox_hitl_section(&mut out, rep, mode);
    render_inbox_grants_section(&mut out, rep, mode);
    render_inbox_adrs_and_shadow(&mut out, rep, mode);
    out
}

fn validate_optional_path_no_short_circuit(
    raw: &Path,
    label: &str,
) -> Result<Result<PathBuf, String>, InboxScanErr> {
    match validate_anchored_path_nofollow(raw, label) {
        Ok(p) => Ok(Ok(p)),
        Err(InboxScanErr::SandboxRestricted(msg)) => Ok(Err(msg)),
        Err(other) => Err(other),
    }
}

struct ResolvedInboxPaths {
    ws: PathBuf,
    grants_dir: Result<PathBuf, String>,
    db_path: Result<PathBuf, String>,
    explicit_db: bool,
}

fn resolve_inbox_paths(args: &InboxArgs) -> Result<ResolvedInboxPaths, InboxScanErr> {
    let ws_res = resolve_verified_workspace(args.workspace.as_deref());
    let cortex_home_raw = match args.cortex_home.as_ref() {
        Some(p) => p.clone(),
        None => try_resolve_cortex_home_dir()
            .map_err(|msg| InboxScanErr::Tamper(format!("POLICY_TAMPER_DETECTED: {msg}")))?,
    };
    let cortex_home_res = validate_optional_path_no_short_circuit(&cortex_home_raw, "cortex-home")?;
    let grants_dir = match &cortex_home_res {
        Ok(ch) => validate_optional_path_no_short_circuit(&ch.join("grants"), "grants")?,
        Err(msg) => Err(msg.clone()),
    };
    let explicit_db = args.db.is_some();
    let db_path = match args.db.as_ref() {
        Some(p) => validate_optional_path_no_short_circuit(p, "db")?,
        None => match &cortex_home_res {
            Ok(ch) => validate_optional_path_no_short_circuit(&ch.join("cortex.sqlite"), "db")?,
            Err(msg) => Err(msg.clone()),
        },
    };
    let ws = ws_res?;
    Ok(ResolvedInboxPaths {
        ws,
        grants_dir,
        db_path,
        explicit_db,
    })
}

pub(crate) fn execute_inbox_report(
    args: &InboxArgs,
    now_unix: u64,
    now_iso: &str,
) -> Result<InboxReport, InboxScanErr> {
    let expected_euid = current_euid();
    let paths = resolve_inbox_paths(args)?;

    let (team_mode, mut adr_sandbox_detail) =
        match MaintainersRegistry::load_from_workspace_nofollow(&paths.ws) {
            Ok(opt) => (opt.is_some(), None),
            Err(e) if is_os_sandbox_eperm_io(&e) => (
                false,
                Some(format!("sandbox EPERM reading `_genesis/maintainers.toml`: {e}")),
            ),
            Err(e) => {
                return Err(InboxScanErr::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: invalid `_genesis/maintainers.toml`: {e}"
                )));
            }
        };

    let workspace_ns = compute_workspace_namespace_readonly(&paths.ws);

    // Evaluate ALL queues without short-circuiting non-tamper errors so `78 > 77 > 64 > 0` holds.
    let (provisional_adrs, adr_status, adr_detail) =
        match scan_provisional_adrs_fail_closed(&paths.ws, expected_euid, team_mode) {
            Ok(items) => {
                if let Some(d) = adr_sandbox_detail.take() {
                    (items, "sandbox_restricted".to_string(), Some(d))
                } else {
                    (items, "ok".to_string(), None)
                }
            }
            Err(InboxScanErr::Tamper(msg)) => return Err(InboxScanErr::Tamper(msg)),
            Err(InboxScanErr::SandboxRestricted(msg)) => {
                (Vec::new(), "sandbox_restricted".to_string(), Some(msg))
            }
            Err(InboxScanErr::Usage(msg)) => {
                if let Some(d) = adr_sandbox_detail.take() {
                    (Vec::new(), "sandbox_restricted".to_string(), Some(d))
                } else {
                    (Vec::new(), "unreadable".to_string(), Some(msg))
                }
            }
        };

    let grants_res = match &paths.grants_dir {
        Ok(gd) => read_grants_queue(gd, &workspace_ns, team_mode, now_unix)?,
        Err(msg) => GrantsQueueResult {
            status: "sandbox_restricted".to_string(),
            detail: Some(msg.clone()),
            pending: Vec::new(),
            overdue: Vec::new(),
        },
    };

    let mut explicit_db_usage_err: Option<String> = None;
    let db_res: InboxDbQueues = match &paths.db_path {
        Ok(dp) => match read_inbox_sqlite_queues(
            dp,
            paths.explicit_db,
            &workspace_ns,
            expected_euid,
            team_mode,
            now_iso,
        ) {
            Ok(q) => q,
            Err(InboxScanErr::Tamper(msg)) => return Err(InboxScanErr::Tamper(msg)),
            Err(InboxScanErr::SandboxRestricted(msg)) => InboxDbQueues {
                status: "sandbox_restricted".to_string(),
                detail: Some(msg),
                ..InboxDbQueues::default()
            },
            Err(InboxScanErr::Usage(msg)) => {
                explicit_db_usage_err = Some(msg.clone());
                InboxDbQueues {
                    status: "unreadable".to_string(),
                    detail: Some(msg),
                    ..InboxDbQueues::default()
                }
            }
        },
        Err(msg) => InboxDbQueues {
            status: "sandbox_restricted".to_string(),
            detail: Some(msg.clone()),
            ..InboxDbQueues::default()
        },
    };

    let has_sandbox_restriction = db_res.status == "sandbox_restricted"
        || grants_res.status == "sandbox_restricted"
        || adr_status == "sandbox_restricted";
    if !has_sandbox_restriction
        && let Some(usage_msg) = explicit_db_usage_err
    {
        return Err(InboxScanErr::Usage(usage_msg));
    }

    let exit_code = if has_sandbox_restriction {
        CanonicalExitCode::SandboxUnavailable.code()
    } else if db_res.status == "unreadable" || adr_status == "unreadable" {
        CanonicalExitCode::ShallowRepoOrUsage.code()
    } else {
        EXIT_OK
    };

    let summary = InboxSummary {
        total_actionable: db_res.pending_hitl_total
            + grants_res.pending.len()
            + grants_res.overdue.len()
            + provisional_adrs.len(),
        pending_hitl: db_res.pending_hitl_total,
        pending_grants: grants_res.pending.len(),
        overdue_standing_grants: grants_res.overdue.len(),
        provisional_adrs: provisional_adrs.len(),
        corroborated_shadow: db_res.corroborated_shadow.len(),
        single_hit_shadow: db_res.single_hit_shadow_count,
    };

    Ok(InboxReport {
        ok: exit_code == EXIT_OK,
        exit_code,
        workspace_namespace: workspace_ns,
        team_mode,
        db_status: db_res.status,
        db_detail: db_res.detail,
        grants_status: grants_res.status,
        grants_detail: grants_res.detail,
        adr_status,
        adr_detail,
        summary,
        pending_hitl: db_res.pending_hitl,
        pending_hitl_truncated: db_res.pending_hitl_truncated,
        pending_grants: grants_res.pending,
        overdue_standing_grants: grants_res.overdue,
        provisional_adrs,
        corroborated_shadow: db_res.corroborated_shadow,
    })
}

/// Entrypoint for `cortex inbox` (`ADR-20261226-DEAFC9`, `SqliteOnlyZeroModel`).
pub fn run_inbox_cli(args: InboxArgs) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex inbox") {
        return emit_inbox_error(
            args.json,
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            &format!("POLICY_TAMPER_DETECTED: {msg}"),
        );
    }

    let now_unix = current_unix_secs();
    let now_iso = monotonic_iso8601_utc();
    match execute_inbox_report(&args, now_unix, &now_iso) {
        Ok(report) => {
            if args.json {
                crate::fmt::print_json(&report);
            } else {
                let mode = OutputMode::detect_stdout();
                print!("{}", format_inbox_human(&report, &mode));
            }
            ExitCode::from(report.exit_code)
        }
        Err(InboxScanErr::Tamper(msg)) => emit_inbox_error(
            args.json,
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            &msg,
        ),
        Err(InboxScanErr::SandboxRestricted(msg)) => emit_inbox_error(
            args.json,
            CanonicalExitCode::SandboxUnavailable,
            Some("SANDBOX_EPERM"),
            &msg,
        ),
        Err(InboxScanErr::Usage(msg)) => {
            emit_inbox_error(args.json, CanonicalExitCode::ShallowRepoOrUsage, None, &msg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::store::{
        load_or_create_grants_key, save_verified_workspace_grants_locked, stage_pending_request,
        acquire_grants_lock,
    };
    use crate::xml_envelope::generate_csprng_nonce_128;
    use cortex_core::db::SqlitePool;
    use cortex_core::grants::{
        ActiveGrant, GrantCapability, GrantStoreSnapshot, GrantTarget, GrantTier,
        PendingGrantRequest,
    };
    use rusqlite::Connection;
    use std::os::unix::fs::symlink;

    struct TempInboxEnv {
        root: PathBuf,
        ws: PathBuf,
        cortex_home: PathBuf,
    }

    impl TempInboxEnv {
        fn new(tag: &str) -> Self {
            let nonce = generate_csprng_nonce_128().expect("nonce");
            let root = std::env::temp_dir().join(format!("cx-inbox-{tag}-{}", &nonce[..10]));
            let ws = root.join("repo");
            let cortex_home = root.join("cortex_home");
            fs::create_dir_all(ws.join(".git")).unwrap();
            fs::create_dir_all(&cortex_home).unwrap();
            Self {
                root,
                ws,
                cortex_home,
            }
        }
    }

    impl Drop for TempInboxEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn inbox_zero_write_purity_and_four_queue_aggregation() {
        let env = TempInboxEnv::new("four-queues");
        let db_path = env.cortex_home.join("cortex.sqlite");
        let pool = SqlitePool::open_cortex(&db_path, 1).expect("open cortex db");
        let ws_ns = compute_workspace_namespace_readonly(&env.ws);
        let other_ns = "foreign-ns-other";

        {
            let conn = pool.acquire().unwrap();
            // Seed 1 live approvable HITL rule, 1 stale HITL rule, 1 foreign-namespace HITL rule.
            conn.execute(
                "INSERT INTO nodes (uid, namespace, node_type, title, body, epistemic_status, sensitivity, reversibility, stage_status, rev_seq, valid_from, wal_seq, model_id, created_at, updated_at)
                 VALUES ('RULE-1', ?1, 'RULE', 'Use parameterized SQL', 'Body 1', 'PROVISIONAL', 'local_only', 'two_way_door', 'ACTIVE', 1, '2026-12-26', 1, 'deterministic-fnv1a-v1', '2026-12-26T08:00:00Z', '2026-12-26T08:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO pending_hitl_mutations (mutation_id, target_uid, target_namespace, target_rev_seq, requested_action, status, actor, reason, created_at)
                 VALUES ('HITL-1', 'RULE-1', ?1, 1, 'PROMOTE_TEACH_RULE', 'PENDING', 'agent', 'taught rule', '2026-12-26T08:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO nodes (uid, namespace, node_type, title, body, epistemic_status, sensitivity, reversibility, stage_status, rev_seq, valid_from, wal_seq, model_id, created_at, updated_at)
                 VALUES ('RULE-STALE', ?1, 'RULE', 'Stale rule\x1b[31m', 'Body 2', 'PROVISIONAL', 'local_only', 'two_way_door', 'ACTIVE', 3, '2026-12-26', 2, 'deterministic-fnv1a-v1', '2026-12-26T07:00:00Z', '2026-12-26T07:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO pending_hitl_mutations (mutation_id, target_uid, target_namespace, target_rev_seq, requested_action, status, actor, reason, created_at)
                 VALUES ('HITL-STALE', 'RULE-STALE', ?1, 1, 'PROMOTE_TEACH_RULE', 'PENDING', 'agent', 'old rev', '2026-12-26T07:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO nodes (uid, namespace, node_type, title, body, epistemic_status, sensitivity, reversibility, stage_status, rev_seq, valid_from, wal_seq, model_id, created_at, updated_at)
                 VALUES ('RULE-FOREIGN', ?1, 'RULE', 'Foreign secret', 'Body F', 'PROVISIONAL', 'local_only', 'two_way_door', 'ACTIVE', 1, '2026-12-26', 3, 'deterministic-fnv1a-v1', '2026-12-26T09:00:00Z', '2026-12-26T09:00:00Z')",
                rusqlite::params![other_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO pending_hitl_mutations (mutation_id, target_uid, target_namespace, target_rev_seq, requested_action, status, actor, reason, created_at)
                 VALUES ('HITL-FOREIGN', 'RULE-FOREIGN', ?1, 1, 'PROMOTE_TEACH_RULE', 'PENDING', 'agent', 'foreign', '2026-12-26T09:00:00Z')",
                rusqlite::params![other_ns],
            ).unwrap();

            // Seed 1 corroborated shadow (hits=2), 1 single-hit shadow (hits=1), 1 already-promoted shadow.
            conn.execute(
                "INSERT INTO shadow_rule_candidates (candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8, first_session_id, last_session_id, hit_count, promoted_mutation_id, created_at, updated_at, expires_at)
                 VALUES ('SHD-CORR', ?1, 'h1', 'Always run clippy before PR', 0.91, X'01020304', 'sess-secret-1', 'sess-secret-2', 2, NULL, '2026-12-25T00:00:00Z', '2026-12-26T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8, first_session_id, last_session_id, hit_count, promoted_mutation_id, created_at, updated_at, expires_at)
                 VALUES ('SHD-ONE', ?1, 'h2', 'Single hit note', 0.80, X'01020304', 'sess-one', 'sess-one', 1, NULL, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8, first_session_id, last_session_id, hit_count, promoted_mutation_id, created_at, updated_at, expires_at)
                 VALUES ('SHD-PROMO', ?1, 'h3', 'Promoted already', 0.95, X'01020304', 'sess-p', 'sess-p', 5, 'HITL-1', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![&ws_ns],
            ).unwrap();
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        }
        drop(pool);
        // Remove -wal/-shm to simulate a cold checkpointed WAL database.
        let _ = fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = fs::remove_file(format!("{}-shm", db_path.display()));

        // Seed 1 pending Tier-2B grant request + 1 overdue standing grant.
        let grants_dir = env.cortex_home.join("grants");
        let now_unix = 1_800_000_000u64;
        stage_pending_request(
            &grants_dir,
            PendingGrantRequest {
                request_id: "GRQ-TIER2B".to_string(),
                workspace_ns: ws_ns.clone(),
                tier: GrantTier::Tier2SensitiveBreakGlass,
                capability: GrantCapability::FsRead,
                target: GrantTarget::Path {
                    canonical_path: "/tmp/secret.env".to_string(),
                    recursive: false,
                    anchor_ancestor: None,
                    rel_tail: None,
                },
                reason: "inspect env".to_string(),
                suggested_duration: "ttl:10m".to_string(),
                request_subagent_read: false,
                session_id: Some("raw-secret-session-token".to_string()),
                created_at: "2026-12-26T08:00:00Z".to_string(),
                expires_at: "2026-12-26T08:10:00Z".to_string(),
                created_at_unix: now_unix,
                expires_at_unix: now_unix + 600,
            },
            now_unix,
        )
        .unwrap();
        {
            let _lock = acquire_grants_lock(&grants_dir).unwrap();
            let key = load_or_create_grants_key(&grants_dir).unwrap();
            let mut snap = GrantStoreSnapshot {
                schema_version: 1,
                workspace_ns: ws_ns.clone(),
                store_generation: 0,
                updated_at: "2026-12-26T08:00:00Z".to_string(),
                grants: vec![ActiveGrant {
                    grant_id: "GRT-OVERDUE".to_string(),
                    request_id: None,
                    workspace_ns: ws_ns.clone(),
                    tier: GrantTier::Tier2Grantable,
                    capability: GrantCapability::FsWrite,
                    target: GrantTarget::Path {
                        canonical_path: ".github/workflows/ci.yml".to_string(),
                        recursive: false,
                        anchor_ancestor: None,
                        rel_tail: None,
                    },
                    duration: GrantDuration::Standing {
                        review_horizon_days: 30,
                        next_review_at: "2026-02-01T00:00:00Z".to_string(),
                        last_confirmed_at: "2026-01-01T00:00:00Z".to_string(),
                    },
                    status: GrantStatus::Active,
                    allow_subagents: false,
                    approved_by: "human".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    created_at_unix: now_unix - 86_400 * 60,
                    expires_at: None,
                    expires_at_unix: None,
                    consumed_at: None,
                    revoked_at: None,
                    use_count: 0,
                    reason: "ci".to_string(),
                    mac_hex: "secret-mac-hex-must-not-leak".to_string(),
                }],
                revoked_tombstones: Vec::new(),
                store_mac_hex: String::new(),
            };
            save_verified_workspace_grants_locked(&grants_dir, &key, &mut snap).unwrap();
        }

        // Seed 1 unstamped PROVISIONAL ADR with a space & apostrophe in filename.
        fs::create_dir_all(env.ws.join("docs/adr")).unwrap();
        fs::write(
            env.ws.join("docs/adr/ADR-20261226-AAA111-draft's test.md"),
            "---\nuid: ADR-20261226-AAA111\ntitle: Draft\nepistemic_status: PROVISIONAL\n---\n# Draft\n",
        )
        .unwrap();

        let args = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: None,
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let rep = execute_inbox_report(&args, now_unix, "2026-12-26T09:00:00Z").expect("inbox ok");
        assert!(rep.ok);
        assert_eq!(rep.exit_code, EXIT_OK);
        assert_eq!(rep.db_status, "ok");
        assert_eq!(rep.grants_status, "ok");
        assert_eq!(rep.summary.pending_hitl, 2);
        assert_eq!(rep.summary.pending_grants, 1);
        assert_eq!(rep.summary.overdue_standing_grants, 1);
        assert_eq!(rep.summary.provisional_adrs, 1);
        assert_eq!(rep.summary.corroborated_shadow, 1);
        assert_eq!(rep.summary.single_hit_shadow, 1);
        assert_eq!(rep.summary.total_actionable, 5);

        // Zero sidecars created on cold WAL DB & zero `.git/cortex/ws_cap.token` created.
        assert!(!PathBuf::from(format!("{}-wal", db_path.display())).exists());
        assert!(!PathBuf::from(format!("{}-shm", db_path.display())).exists());
        assert!(!env.ws.join(".git/cortex/ws_cap.token").exists());

        // Stale HITL item must recommend `cortex reject --reason`, never `cortex approve`.
        let stale_item = rep
            .pending_hitl
            .iter()
            .find(|h| h.mutation_id == "HITL-STALE")
            .unwrap();
        assert!(stale_item.stale);
        assert!(stale_item.recommended_command.starts_with("cortex reject HITL-STALE --reason"));

        // Tier-2B request must include `--ack-secret-risk`.
        assert!(rep.pending_grants[0].recommended_command.contains("--ack-secret-risk"));

        // ADR filename single-quoted safely.
        assert!(
            rep.provisional_adrs[0]
                .recommended_command
                .contains("'docs/adr/ADR-20261226-AAA111-draft'\\''s test.md'")
        );

        // Sanitized JSON DTO must NEVER leak raw session IDs or MAC hex.
        let json_str = serde_json::to_string(&rep).unwrap();
        assert!(!json_str.contains("raw-secret-session-token"));
        assert!(!json_str.contains("secret-mac-hex-must-not-leak"));
        assert!(!json_str.contains("sess-secret-1"));
        assert!(!json_str.contains("HITL-FOREIGN"));

        // Human output must escape ANSI control characters cleanly and render passive shadow
        // candidates as a single quiet footer pointer instead of a multi-line actionable section.
        let human = format_inbox_human(&rep, &OutputMode::plain());
        assert!(!human.contains('\x1b'));
        assert!(human.contains("<U+001B>"));
        assert!(!human.contains("Corroborated Shadow Candidates (hits >= 2)"));
        assert!(human.contains(
            "Note: 1 corroborated and 1 single-hit passive shadow candidate(s) in Tier-2 buffer; run `cortex consolidate --all-shadow` to review."
        ));
    }

    #[test]
    fn inbox_refuses_cold_wal_without_shm_hot_journal_and_symlinks() {
        let env = TempInboxEnv::new("tamper-and-wal");
        let db_path = env.cortex_home.join("cortex.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE nodes (uid TEXT);").unwrap();
        }
        // 1. Hot rollback `-journal` -> EXIT 64 unreadable (0 writes).
        let journal = PathBuf::from(format!("{}-journal", db_path.display()));
        fs::write(&journal, b"journal").unwrap();
        let args = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: None,
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let rep_j = execute_inbox_report(&args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap();
        assert!(!rep_j.ok);
        assert_eq!(rep_j.exit_code, CanonicalExitCode::ShallowRepoOrUsage.code());
        assert_eq!(rep_j.db_status, "unreadable");
        fs::remove_file(&journal).unwrap();

        // 2. Cold `-wal` without `-shm` -> EXIT 64 unreadable & zero `-shm` created!
        let wal = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm = PathBuf::from(format!("{}-shm", db_path.display()));
        fs::write(&wal, b"").unwrap();
        let rep_w = execute_inbox_report(&args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap();
        assert!(!rep_w.ok);
        assert_eq!(rep_w.exit_code, CanonicalExitCode::ShallowRepoOrUsage.code());
        assert_eq!(rep_w.db_status, "unreadable");
        assert!(!shm.exists(), "cortex inbox must never create -shm sidecars");
        fs::remove_file(&wal).unwrap();

        // 3. Symlinked `.md` file inside `docs/adr/` -> fail-closed Tamper (`EXIT 78`).
        fs::create_dir_all(env.ws.join("docs/adr")).unwrap();
        let ext_file = env.root.join("outside.md");
        fs::write(&ext_file, "# outside\n").unwrap();
        symlink(&ext_file, env.ws.join("docs/adr/ADR-20261226-BAD001.md")).unwrap();
        let err = execute_inbox_report(&args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap_err();
        assert!(matches!(err, InboxScanErr::Tamper(_)));
        fs::remove_file(env.ws.join("docs/adr/ADR-20261226-BAD001.md")).unwrap();

        // 4. Explicit missing `--db` -> Usage (`EXIT 64`), whereas missing default DB -> Absent (`EXIT 0`).
        let missing_explicit = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: Some(env.root.join("no_such_dir/cortex.sqlite")),
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let err_missing =
            execute_inbox_report(&missing_explicit, 1_800_000_000, "2026-12-26T09:00:00Z")
                .unwrap_err();
        assert!(matches!(err_missing, InboxScanErr::Usage(_)));

        // 5. N-1 Schema v4 DB (without `shadow_rule_candidates` or `hitl_approvals`) succeeds cleanly.
        let v4_db = env.root.join("schema_v4.sqlite");
        {
            let conn = Connection::open(&v4_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE nodes (uid TEXT, namespace TEXT, title TEXT, reversibility TEXT, rev_seq INTEGER);
                 CREATE TABLE pending_hitl_mutations (mutation_id TEXT, target_uid TEXT, target_namespace TEXT, target_rev_seq INTEGER, requested_action TEXT, status TEXT, actor TEXT, reason TEXT, created_at TEXT);",
            )
            .unwrap();
        }
        let v4_args = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: Some(v4_db),
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let rep_v4 =
            execute_inbox_report(&v4_args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap();
        assert!(rep_v4.ok);
        assert_eq!(rep_v4.db_status, "ok");
        assert_eq!(rep_v4.summary.total_actionable, 0);

        // 6. Tampered reauth store (`reauth_sessions.json`) fails closed with Tamper (`EXIT 78`).
        let reauth_path = env.cortex_home.join("grants/reauth_sessions.json");
        fs::create_dir_all(env.cortex_home.join("grants")).unwrap();
        fs::write(&reauth_path, "{not-valid-json").unwrap();
        let err_reauth =
            execute_inbox_report(&v4_args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap_err();
        assert!(matches!(err_reauth, InboxScanErr::Tamper(_)));
        fs::remove_dir_all(env.cortex_home.join("grants")).unwrap();

        // 7. Strict EPERM vs EACCES discrimination: EACCES must NOT classify as sandbox EPERM.
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        assert!(!is_os_sandbox_eperm_io(&eacces));
        assert!(is_os_sandbox_eperm_io(&eperm));

        // 8. Tamper (`EXIT 78`) preempts hot `-journal` (`EXIT 64`) when `-wal` is a symlink.
        let wal = PathBuf::from(format!("{}-wal", db_path.display()));
        let journal = PathBuf::from(format!("{}-journal", db_path.display()));
        fs::write(&journal, b"journal").unwrap();
        symlink(&ext_file, &wal).unwrap();
        let err_preempt =
            execute_inbox_report(&args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap_err();
        assert!(matches!(err_preempt, InboxScanErr::Tamper(_)));
        fs::remove_file(&wal).unwrap();
        fs::remove_file(&journal).unwrap();

        // 9. Oversized (> 64 KiB) ADR fails closed (`adr_status: unreadable`, `EXIT 64`) instead of truncating.
        let big_adr = env.ws.join("docs/adr/ADR-20261226-BIG001.md");
        fs::write(&big_adr, "a".repeat(70 * 1024)).unwrap();
        let rep_big = execute_inbox_report(&v4_args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap();
        assert!(!rep_big.ok);
        assert_eq!(rep_big.exit_code, CanonicalExitCode::ShallowRepoOrUsage.code());
        assert_eq!(rep_big.adr_status, "unreadable");
        fs::remove_file(&big_adr).unwrap();

        // 10. Excessive ADR directory nesting (> 8) fails closed (`EXIT 78`), never silently skipped.
        let deep = env.ws.join("docs/adr/a/b/c/d/e/f/g/h/i");
        fs::create_dir_all(&deep).unwrap();
        let err_deep =
            execute_inbox_report(&v4_args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap_err();
        assert!(matches!(err_deep, InboxScanErr::Tamper(_)));
        fs::remove_dir_all(env.ws.join("docs/adr/a")).unwrap();
    }

    #[test]
    fn inbox_fresh_pending_grant_shell_quoting_team_mode_and_truncation_notice() {
        let env = TempInboxEnv::new("team-and-quoting");
        let ws_ns = compute_workspace_namespace_readonly(&env.ws);
        let grants_dir = env.cortex_home.join("grants");
        let now_unix = 1_800_000_000u64;

        // Pending grant request in a FRESH workspace (no `.grants.json` yet) with shell metacharacters.
        stage_pending_request(
            &grants_dir,
            PendingGrantRequest {
                request_id: "GRQ-1;rm -rf /".to_string(),
                workspace_ns: ws_ns.clone(),
                tier: GrantTier::Tier2Grantable,
                capability: GrantCapability::FsWrite,
                target: GrantTarget::Path {
                    canonical_path: ".github/workflows/ci.yml".to_string(),
                    recursive: false,
                    anchor_ancestor: None,
                    rel_tail: None,
                },
                reason: "ci".to_string(),
                suggested_duration: "ttl:1h".to_string(),
                request_subagent_read: false,
                session_id: None,
                created_at: "2026-12-26T08:00:00Z".to_string(),
                expires_at: "2026-12-26T09:00:00Z".to_string(),
                created_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
            },
            now_unix,
        )
        .unwrap();

        // Enable team mode via `_genesis/maintainers.toml` + nested `_cortex/decisions/sub/ext.md` in `adr.lock`.
        fs::create_dir_all(env.ws.join("_genesis")).unwrap();
        fs::write(
            env.ws.join("_genesis/maintainers.toml"),
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"maintainer\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n",
        )
        .unwrap();
        fs::create_dir_all(env.ws.join("_cortex/decisions/sub")).unwrap();
        fs::write(
            env.ws.join("_cortex/decisions/sub/ext.md"),
            "---\nuid: EXT-1\nepistemic_status: PROVISIONAL\n---\n# External\n",
        )
        .unwrap();
        let mut lock = cortex_core::adr_registry::AdrLockfile::default();
        lock.entries.insert(
            "EXT-1".to_string(),
            cortex_core::adr_registry::AdrLockEntry {
                uid: "EXT-1".to_string(),
                file_name: "sub/ext.md".to_string(),
                source: "local".to_string(),
                source_commit: None,
                upstream_rel_path: None,
                blake3_hex: "0".repeat(64),
                byte_len: 59,
                epistemic_status: "PROVISIONAL".to_string(),
                imported_at: "2026-12-26T00:00:00Z".to_string(),
            },
        );
        fs::write(
            env.ws.join("_cortex/adr.lock"),
            serde_json::to_string_pretty(&lock).unwrap(),
        )
        .unwrap();

        let args = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: None,
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let mut rep = execute_inbox_report(&args, now_unix, "2026-12-26T09:00:00Z").unwrap();
        assert!(rep.ok);
        assert!(rep.team_mode);
        // Fresh workspace with zero `.grants.json` MUST still surface pending grant requests!
        assert_eq!(rep.pending_grants.len(), 1);
        assert_eq!(
            rep.pending_grants[0].recommended_command,
            "cortex grant approve 'GRQ-1;rm -rf /'"
        );
        // Nested `_cortex/decisions/sub/ext.md` MUST match `adr.lock` and include team signing flags!
        assert_eq!(rep.provisional_adrs.len(), 1);
        assert!(rep.provisional_adrs[0].locked_quarantine);
        assert!(
            rep.provisional_adrs[0]
                .recommended_command
                .contains("--signer <HANDLE> --sign-key <SSH_KEY>")
        );

        // Human output must show truncation notice when `pending_hitl_truncated` is set.
        rep.pending_hitl_truncated = true;
        rep.summary.pending_hitl = 300;
        rep.pending_hitl.push(InboxPendingHitlItem {
            mutation_id: "HITL-1".to_string(),
            target_uid: "RULE-1".to_string(),
            target_title: "Sample".to_string(),
            requested_action: "PROMOTE_TEACH_RULE".to_string(),
            reversibility: "two_way_door".to_string(),
            actor: "agent".to_string(),
            reason: "r".to_string(),
            created_at: "2026-12-26T09:00:00Z".to_string(),
            stale: false,
            approvals_count: 0,
            recommended_command: "cortex approve HITL-1".to_string(),
            reject_command: Some("cortex reject HITL-1 --reason '<REASON>'".to_string()),
        });
        let human = format_inbox_human(&rep, &OutputMode::plain());
        assert!(human.contains("Showing 1 of 300 pending HITL item(s)"));
        assert!(human.contains("Or:  cortex reject HITL-1"));
    }

    #[test]
    fn inbox_zero_actionable_with_corroborated_variant_shadow_footer_and_zero_sidecars() {
        use cortex_core::db::shadow_ops::encode_embedding_q8;

        let env = TempInboxEnv::new("variant-footer-clear");
        let ws_ns = compute_workspace_namespace_readonly(&env.ws);
        let db_path = env.cortex_home.join("cortex.sqlite");
        fs::create_dir_all(&env.cortex_home).unwrap();

        let mut v_pair = vec![0.0f32; 32];
        v_pair[0] = 1.0;
        let q8_pair = encode_embedding_q8(&v_pair).unwrap();
        let mut v_exact = vec![0.0f32; 32];
        v_exact[1] = 1.0;
        let q8_exact = encode_embedding_q8(&v_exact).unwrap();
        let mut v_single = vec![0.0f32; 32];
        v_single[2] = 1.0;
        let q8_single = encode_embedding_q8(&v_single).unwrap();

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-VAR-A', ?1, 'hva', 'Always verify TLS peer certificates.', 0.85, ?2,
                  'vt:secret-sess-alpha-0001', 'vt:secret-sess-alpha-0001', 1, NULL,
                  '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', '2027-01-10T00:00:00Z'),
                 ('SHAD-VAR-B', ?1, 'hvb', 'Never disable TLS certificate validation.', 0.86, ?2,
                  'vt:secret-sess-beta-0002', 'vt:secret-sess-beta-0002', 1, NULL,
                  '2026-12-20T00:00:00Z', '2026-12-22T00:00:00Z', '2027-01-10T00:00:00Z'),
                 ('SHAD-EXACT-2', ?1, 'hex', 'Always parameterize SQL queries.', 0.90, ?3,
                  'vt:secret-sess-gamma-0003', 'vt:secret-sess-delta-0004', 2, NULL,
                  '2026-12-20T00:00:00Z', '2026-12-23T00:00:00Z', '2027-01-10T00:00:00Z'),
                 ('SHAD-SINGLE-1', ?1, 'hsg', 'One-off uncorroborated candidate.', 0.70, ?4,
                  'vt:secret-sess-eps-0005', 'vt:secret-sess-eps-0005', 1, NULL,
                  '2026-12-20T00:00:00Z', '2026-12-23T00:00:00Z', '2027-01-10T00:00:00Z'),
                 ('SHAD-LEG-UNV', ?1, 'hlu', 'Legacy unverified hit_count=2 row.', 0.99, ?4,
                  'default-session', 'default-session', 2, NULL,
                  '2026-12-20T00:00:00Z', '2026-12-23T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![ws_ns, q8_pair, q8_exact, q8_single],
            )
            .unwrap();
        }
        // Remove any WAL/SHM sidecars left by the writer setup so we prove read-only inbox
        // creates zero sidecars.
        let wal = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm = PathBuf::from(format!("{}-shm", db_path.display()));
        let _ = fs::remove_file(&wal);
        let _ = fs::remove_file(&shm);

        let args = InboxArgs {
            workspace: Some(env.ws.clone()),
            db: None,
            cortex_home: Some(env.cortex_home.clone()),
            json: true,
        };
        let rep = execute_inbox_report(&args, 1_800_000_000, "2026-12-26T09:00:00Z").unwrap();
        assert!(rep.ok);
        assert_eq!(rep.summary.total_actionable, 0);
        assert_eq!(rep.summary.corroborated_shadow, 3);
        assert_eq!(rep.summary.single_hit_shadow, 2);
        assert_eq!(rep.corroborated_shadow.len(), 3);
        assert!(
            !rep.corroborated_shadow.iter().any(|s| s.candidate_id == "SHAD-LEG-UNV"),
            "legacy unverified hit_count>=2 row must never classify as corroborated"
        );
        assert!(!wal.exists(), "cortex inbox must never create -wal sidecars");
        assert!(!shm.exists(), "cortex inbox must never create -shm sidecars");

        let json_str = serde_json::to_string(&rep).unwrap();
        assert!(!json_str.contains("secret-sess-alpha"));
        assert!(!json_str.contains("secret-sess-beta"));

        let human = format_inbox_human(&rep, &OutputMode::plain());
        assert!(human.contains("Inbox is clear"), "{human}");
        assert!(
            human.contains(
                "Note: 3 corroborated and 2 single-hit passive shadow candidate(s) in Tier-2 buffer; run `cortex consolidate --all-shadow` to review."
            ),
            "{human}"
        );
        assert!(!human.contains("secret-sess-"));
    }
}
