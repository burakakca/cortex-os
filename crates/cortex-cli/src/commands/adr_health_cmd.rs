//! Read-only ADR reality-drift CLI command (`cortex adr health [--strict] [--json]`).
//!
//! Strictly `StatelessZeroDb`: opens `0` `SqlitePool`s, loads `0` ML models, and performs `0`
//! workspace or governance writes.

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::ipc::{current_euid, resolve_client_egress_mode, verify_local_endpoint_from_config};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::adr_dir_scan::is_cortex_initialized_workspace;
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, AdrHealthReport, AdrHealthSeverity,
    DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS,
    evaluate_adr_health,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn emit_health_error(
    code: &str,
    message: &str,
    emit_json: bool,
    exit_code: CanonicalExitCode,
) -> ExitCode {
    if emit_json {
        let mut extra = serde_json::Map::new();
        extra.insert("error".to_string(), json!(code));
        crate::fmt::emit_cli_json_error_with_fields(exit_code, Some(code), message, Some(extra));
    } else {
        eprintln!("cortex adr health: {code}: {message}");
    }
    ExitCode::from(exit_code)
}

fn resolve_db_and_code_db_paths(explicit_db: Option<PathBuf>) -> (Option<PathBuf>, Option<PathBuf>) {
    if let Some(db) = explicit_db {
        let sibling_code_db = match db.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join("cortex_code.sqlite"),
            _ => Path::new(".").join("cortex_code.sqlite"),
        };
        return (Some(db), Some(sibling_code_db));
    }
    match try_resolve_cortex_home_dir() {
        Ok(ch) => (
            Some(ch.join("cortex.sqlite")),
            Some(ch.join("cortex_code.sqlite")),
        ),
        Err(_) => (None, None),
    }
}

fn print_health_text(report: &AdrHealthReport) {
    let s = &report.summary;
    let status_label = if !report.ok {
        "FAILED"
    } else if s.warning_count > 0 {
        "WARN"
    } else {
        "OK"
    };
    if s.vanilla_mode {
        let dir_label = s.resolved_adr_dir.as_deref().unwrap_or("<none>");
        println!(
            "cortex adr health (vanilla): {status_label} (dir={dir_label}, files={}, vanilla={}, active_sealed={}, provisional={}, retired={}, errors={}, warnings={})",
            s.total_files,
            s.vanilla_adrs,
            s.active_sealed_adrs,
            s.provisional_adrs,
            s.superseded_or_deprecated_adrs,
            s.error_count,
            s.warning_count,
        );
        if s.resolved_adr_dir.is_none() {
            println!(
                "  hint: no conventional ADR directory found (probed: {}); pass `--dir <PATH>` to scan a custom directory",
                cortex_core::adr_dir_scan::ADR_AUTO_DISCOVERY_DIRS.join(", "),
            );
        }
    } else {
        println!(
            "cortex adr health: {status_label} (files={}, active_sealed={}, provisional={}, retired={}, enforced_in_ci={}, advisory_enforced={}, errors={}, warnings={}, db={}, scip={})",
            s.total_files,
            s.active_sealed_adrs,
            s.provisional_adrs,
            s.superseded_or_deprecated_adrs,
            s.enforced_in_ci_adrs,
            s.advisory_enforced_adrs,
            s.error_count,
            s.warning_count,
            s.db_sync_status.as_str(),
            s.scip_status.as_str(),
        );
    }
    if let Some(ref detail) = s.scip_detail {
        println!("  scip: {detail}");
    }
    if let Some(ref detail) = s.db_detail {
        println!("  db: {detail}");
    }
    if s.git_log_truncated {
        println!("  git: churn scan reached commit cap (results may undercount high-volume history)");
    }
    if s.shallow_repo {
        println!("  git: shallow clone detected (churn history may be incomplete)");
    }
    for f in &report.findings {
        let sev = match f.severity {
            AdrHealthSeverity::Error => "ERROR",
            AdrHealthSeverity::Warning => "WARN",
            AdrHealthSeverity::Info => "INFO",
        };
        let loc = match (&f.uid, &f.path) {
            (Some(u), Some(p)) => format!("{u} ({p}): "),
            (Some(u), None) => format!("{u}: "),
            (None, Some(p)) => format!("{p}: "),
            (None, None) => String::new(),
        };
        println!("  - [{sev}] [{}] {loc}{}", f.code, f.message);
    }
}

/// Options for `cortex adr health`.
pub struct AdrHealthCliOptions {
    pub strict: bool,
    pub vanilla: bool,
    pub dir: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub explicit_db: Option<PathBuf>,
    pub emit_json: bool,
}

/// Execute `cortex adr health [--strict] [--workspace <DIR>] [--db <PATH>] [--json]`.
pub fn run_adr_health_cli(
    strict: bool,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    run_adr_health_cli_with_options(AdrHealthCliOptions {
        strict,
        vanilla: false,
        dir: None,
        workspace,
        explicit_db,
        emit_json,
    })
}

/// Execute `cortex adr health [--strict] [--vanilla] [--dir <PATH>] [--workspace <DIR>] [--db <PATH>] [--json]`.
pub fn run_adr_health_cli_with_options(opts: AdrHealthCliOptions) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(opts.workspace) {
        Ok(w) => w,
        Err(e) => {
            return emit_health_error(
                "CLI_USAGE_ERROR",
                &e,
                opts.emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
            );
        }
    };

    let namespace = compute_workspace_namespace_readonly(&ws);
    let zero_host_touch =
        opts.vanilla || (opts.explicit_db.is_none() && !is_cortex_initialized_workspace(&ws));
    let (db_path, code_db_path, cortex_home, allow_shm_create) = if zero_host_touch {
        (None, None, None, false)
    } else {
        let (db, code_db) = resolve_db_and_code_db_paths(opts.explicit_db);
        (db, code_db, try_resolve_cortex_home_dir().ok(), true)
    };
    let local_verified = verify_local_endpoint_from_config(&ws);
    let effective_egress = resolve_client_egress_mode(
        std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(),
        local_verified,
    )
    .to_string();

    let cfg = AdrHealthConfig {
        workspace: ws,
        namespace,
        db_path,
        code_db_path,
        cortex_home,
        effective_egress,
        now_iso: monotonic_iso8601_utc(),
        expected_euid: current_euid(),
        strict: opts.strict,
        allow_shm_create,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: opts.vanilla,
        adr_dir_override: opts.dir,
    };

    match evaluate_adr_health(&cfg) {
        Ok(report) => {
            if opts.emit_json {
                crate::fmt::print_json(&report);
            } else {
                print_health_text(&report);
            }
            if report.ok {
                ExitCode::from(EXIT_OK)
            } else {
                ExitCode::from(EXIT_CI_VIOLATION)
            }
        }
        Err(AdrHealthError::Tamper(msg)) => emit_health_error(
            "POLICY_TAMPER_DETECTED",
            &msg,
            opts.emit_json,
            CanonicalExitCode::PolicyTamperDetected,
        ),
        Err(AdrHealthError::UsageOrLimit(msg)) => emit_health_error(
            "CLI_USAGE_ERROR",
            &msg,
            opts.emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
        ),
    }
}
