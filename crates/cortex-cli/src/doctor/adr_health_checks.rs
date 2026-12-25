//! Advisory `DOC-14` ADR Reality Drift & Health Check for `cortex doctor`.
//!
//! Strictly `StatelessZeroDb` (`heavy_inits == 0`), creates strictly `0` files or SQLite sidecars
//! (`allow_shm_create = false`), defaults fail-closed to `"cloud_llm"`, and never alters
//! `cortex doctor`'s exit code (`status: "ok" | "warn"`).

#![forbid(unsafe_code)]

use crate::commands::common::compute_workspace_namespace_readonly;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::ipc::{current_euid, resolve_client_egress_mode, verify_local_endpoint_from_config};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use std::collections::BTreeSet;

const DOC14_TITLE: &str = "ADR Reality Drift & Health Audit";
const DOC14_REMEDIATION: &str =
    "Run `cortex adr health --json` to inspect drifted, stale, or invalid ADRs.";

pub struct Doc14Result {
    pub summary_label: String,
    pub check: DoctorCheckResult,
}

/// Run strictly read-only, zero-sidecar advisory `DOC-14` check (`status: "ok" | "warn"`).
pub fn run_doc14_adr_health_check(opts: &DoctorOptions) -> Doc14Result {
    let namespace = compute_workspace_namespace_readonly(&opts.workspace);
    let local_verified = verify_local_endpoint_from_config(&opts.workspace);
    let effective_egress = resolve_client_egress_mode(
        std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(),
        local_verified,
    )
    .to_string();

    let cfg = AdrHealthConfig {
        workspace: opts.workspace.clone(),
        namespace,
        db_path: Some(opts.cortex_home.join("cortex.sqlite")),
        code_db_path: Some(opts.cortex_home.join("cortex_code.sqlite")),
        cortex_home: Some(opts.cortex_home.clone()),
        effective_egress,
        now_iso: monotonic_iso8601_utc(),
        expected_euid: current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
    };

    match evaluate_adr_health(&cfg) {
        Ok(report) => {
            let s = &report.summary;
            if !s.docs_adr_present && s.error_count == 0 && s.warning_count == 0 {
                return Doc14Result {
                    summary_label: "ok".to_string(),
                    check: DoctorCheckResult {
                        id: "DOC-14".to_string(),
                        title: DOC14_TITLE.to_string(),
                        status: "ok".to_string(),
                        detail: "docs/adr absent (0 ADRs checked)".to_string(),
                        remediation: None,
                    },
                };
            }
            if s.error_count == 0 && s.warning_count == 0 && !s.scip_timed_out {
                return Doc14Result {
                    summary_label: "ok".to_string(),
                    check: DoctorCheckResult {
                        id: "DOC-14".to_string(),
                        title: DOC14_TITLE.to_string(),
                        status: "ok".to_string(),
                        detail: format!(
                            "adrs={} (active={}, provisional={}, retired={}, errors=0, warnings=0, db={}, scip={})",
                            s.total_files,
                            s.active_sealed_adrs,
                            s.provisional_adrs,
                            s.superseded_or_deprecated_adrs,
                            s.db_sync_status.as_str(),
                            s.scip_status.as_str(),
                        ),
                        remediation: None,
                    },
                };
            }

            let top_codes: Vec<String> = report
                .findings
                .iter()
                .map(|f| f.code.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(6)
                .collect();
            Doc14Result {
                summary_label: "warn".to_string(),
                check: DoctorCheckResult {
                    id: "DOC-14".to_string(),
                    title: DOC14_TITLE.to_string(),
                    status: "warn".to_string(),
                    detail: format!(
                        "adrs={} (active={}, errors={}, warnings={}, codes={}, db={}, scip={})",
                        s.total_files,
                        s.active_sealed_adrs,
                        s.error_count,
                        s.warning_count,
                        top_codes.join(","),
                        s.db_sync_status.as_str(),
                        s.scip_status.as_str(),
                    ),
                    remediation: Some(DOC14_REMEDIATION.to_string()),
                },
            }
        }
        Err(AdrHealthError::Tamper(msg)) | Err(AdrHealthError::UsageOrLimit(msg)) => Doc14Result {
            summary_label: "warn".to_string(),
            check: DoctorCheckResult {
                id: "DOC-14".to_string(),
                title: DOC14_TITLE.to_string(),
                status: "warn".to_string(),
                detail: format!("adr_health check advisory error: {msg}"),
                remediation: Some(DOC14_REMEDIATION.to_string()),
            },
        },
    }
}
