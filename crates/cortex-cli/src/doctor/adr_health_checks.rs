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
    AdrHealthConfig, AdrHealthError, AdrHealthReport, DEFAULT_CHURN_COMMIT_THRESHOLD,
    DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use std::collections::BTreeSet;

const DOC14_TITLE: &str = "ADR Reality Drift & Health Audit";
const DOC14_REMEDIATION: &str =
    "Run `cortex adr health --json` to inspect drifted, stale, or invalid ADRs.";

pub struct Doc14Result {
    pub summary_label: String,
    pub check: DoctorCheckResult,
}

fn format_doc14_result(report: &AdrHealthReport) -> Doc14Result {
    let s = &report.summary;
    if !s.docs_adr_present
        && s.error_count == 0
        && s.warning_count == 0
        && s.enforced_in_ci_adrs == 0
        && s.advisory_enforced_adrs == 0
    {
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
                    "adrs={} (active={}, provisional={}, retired={}, enforced_in_ci={}, advisory_enforced={}, errors=0, warnings=0, db={}, scip={})",
                    s.total_files,
                    s.active_sealed_adrs,
                    s.provisional_adrs,
                    s.superseded_or_deprecated_adrs,
                    s.enforced_in_ci_adrs,
                    s.advisory_enforced_adrs,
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
                "adrs={} (active={}, enforced_in_ci={}, advisory_enforced={}, errors={}, warnings={}, codes={}, db={}, scip={})",
                s.total_files,
                s.active_sealed_adrs,
                s.enforced_in_ci_adrs,
                s.advisory_enforced_adrs,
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
        vanilla: false,
        adr_dir_override: None,
    };

    match evaluate_adr_health(&cfg) {
        Ok(report) => format_doc14_result(&report),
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

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::adr_health::{
        AdrHealthFinding, AdrHealthSeverity, AdrHealthSummary, DbSyncStatus, ScipHealthStatus,
    };
    use cortex_core::{
        adr_frontmatter_signing_digest, compute_adr_body_blake3, parse_markdown_adr,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DOC14_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn base_summary(docs_adr_present: bool) -> AdrHealthSummary {
        AdrHealthSummary {
            docs_adr_present,
            total_files: if docs_adr_present { 2 } else { 0 },
            active_sealed_adrs: if docs_adr_present { 2 } else { 0 },
            provisional_adrs: 0,
            superseded_or_deprecated_adrs: 0,
            local_only_skipped_adrs: 0,
            enforced_in_ci_adrs: 0,
            advisory_enforced_adrs: 0,
            error_count: 0,
            warning_count: 0,
            info_count: 0,
            db_sync_status: DbSyncStatus::Absent,
            scip_status: ScipHealthStatus::Absent,
            git_log_truncated: false,
            shallow_repo: false,
            scip_detail: None,
            scip_timed_out: false,
            scip_timeout_cause: None,
            db_detail: None,
            vanilla_mode: false,
            vanilla_adrs: 0,
            resolved_adr_dir: None,
        }
    }

    fn sealed_solo_adr(uid: &str, title: &str, valid_from: &str) -> String {
        let body = "## Context\nCtx.\n\n## Decision\nContract.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.";
        let raw = format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: {valid_from}\nreview_horizon_days: 3650\n---\n\n{body}\n"
        );
        let stamp = compute_adr_body_blake3(&raw);
        let parsed = parse_markdown_adr(&raw).expect("parse temp ADR");
        let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
        format!(
            "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: {valid_from}\nreview_horizon_days: 3650\ncortex_stamp: {stamp}\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{body}\n"
        )
    }

    #[test]
    fn doc14_surfaces_enforced_in_ci_and_advisory_enforced_counts_on_ok_and_warn() {
        // 1. Absent `docs/adr` with zero findings and zero enforced items keeps compact absent detail.
        let absent_empty = format_doc14_result(&AdrHealthReport {
            ok: true,
            strict: false,
            summary: base_summary(false),
            findings: Vec::new(),
            enforcement_badges: Vec::new(),
        });
        assert_eq!(absent_empty.summary_label, "ok");
        assert_eq!(absent_empty.check.detail, "docs/adr absent (0 ADRs checked)");

        // 2. Absent `docs/adr` with non-zero enforced count (e.g., enforced axiom) emits full detail.
        let mut s_absent_enforced = base_summary(false);
        s_absent_enforced.enforced_in_ci_adrs = 1;
        let absent_enforced = format_doc14_result(&AdrHealthReport {
            ok: true,
            strict: false,
            summary: s_absent_enforced,
            findings: Vec::new(),
            enforcement_badges: Vec::new(),
        });
        assert_eq!(absent_enforced.summary_label, "ok");
        assert!(
            absent_enforced
                .check
                .detail
                .contains("enforced_in_ci=1, advisory_enforced=0"),
            "unexpected detail: {}",
            absent_enforced.check.detail
        );

        // 3. Synthetic `ok` and `warn` reports preserve both enforcement counts.
        let mut s_ok = base_summary(true);
        s_ok.enforced_in_ci_adrs = 2;
        s_ok.advisory_enforced_adrs = 1;
        let ok_res = format_doc14_result(&AdrHealthReport {
            ok: true,
            strict: false,
            summary: s_ok,
            findings: Vec::new(),
            enforcement_badges: Vec::new(),
        });
        assert_eq!(ok_res.check.status, "ok");
        assert!(ok_res.check.detail.contains("enforced_in_ci=2, advisory_enforced=1"));

        let mut s_warn = base_summary(true);
        s_warn.enforced_in_ci_adrs = 2;
        s_warn.advisory_enforced_adrs = 1;
        s_warn.warning_count = 1;
        let warn_res = format_doc14_result(&AdrHealthReport {
            ok: true,
            strict: false,
            summary: s_warn,
            findings: vec![AdrHealthFinding {
                code: "RULE_DANGLING_ADR_LINK".to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some("RULE-BAD".to_string()),
                related_uid: Some("ADR-9999".to_string()),
                path: Some(".cortex/rules/bad.yml".to_string()),
                message: "dangling target".to_string(),
            }],
            enforcement_badges: Vec::new(),
        });
        assert_eq!(warn_res.check.status, "warn");
        assert!(warn_res.check.detail.contains("enforced_in_ci=2, advisory_enforced=1"));
        assert!(warn_res.check.detail.contains("RULE_DANGLING_ADR_LINK"));

        // 4. End-to-end `run_doc14_adr_health_check` on a clean and drifted temp workspace.
        let root: PathBuf = std::env::temp_dir().join(format!(
            "cx-doc14-enf-{}-{}",
            std::process::id(),
            DOC14_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let home = root.join("home");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let today = &monotonic_iso8601_utc()[..10];
        fs::write(
            ws.join("docs/adr/ADR-20261226-AA1111.md"),
            sealed_solo_adr("ADR-20261226-AA1111", "Enforced Contract", today),
        )
        .unwrap();
        fs::write(
            ws.join("docs/adr/ADR-20261226-BB2222.md"),
            sealed_solo_adr("ADR-20261226-BB2222", "Advisory Contract", today),
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/enforced.yml"),
            "id: RULE-DOC14-BLOCK\nlanguage: Rust\nseverity: error\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-20261226-AA1111\nmessage: block\nrule:\n  pattern: forbidden_call()\n",
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/advisory.yml"),
            "id: RULE-DOC14-WARN\nlanguage: Rust\nseverity: warning\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-20261226-BB2222\nmessage: warn\nrule:\n  pattern: soft_call()\n",
        )
        .unwrap();

        let opts = DoctorOptions {
            workspace: ws.clone(),
            cortex_home: home,
            socket_override: None,
            heavy_inits: 0,
        };
        let live_ok = run_doc14_adr_health_check(&opts);
        assert_eq!(live_ok.check.status, "ok", "unexpected detail: {}", live_ok.check.detail);
        assert!(
            live_ok
                .check
                .detail
                .contains("enforced_in_ci=1, advisory_enforced=1"),
            "ok detail missing enforcement counts: {}",
            live_ok.check.detail
        );

        fs::write(
            ws.join(".cortex/rules/dangling.yml"),
            "id: RULE-DOC14-DANGLE\nlanguage: Rust\nseverity: error\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-9999\nmessage: dangle\nrule:\n  pattern: bad_call()\n",
        )
        .unwrap();
        let live_warn = run_doc14_adr_health_check(&opts);
        assert_eq!(
            live_warn.check.status, "warn",
            "unexpected detail: {}",
            live_warn.check.detail
        );
        assert!(
            live_warn
                .check
                .detail
                .contains("enforced_in_ci=1, advisory_enforced=1"),
            "warn detail missing enforcement counts: {}",
            live_warn.check.detail
        );
        assert!(
            live_warn.check.detail.contains("RULE_DANGLING_ADR_LINK"),
            "warn detail missing RULE_DANGLING_ADR_LINK: {}",
            live_warn.check.detail
        );
        let _ = fs::remove_dir_all(&root);
    }
}
