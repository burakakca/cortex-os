//! Unified read-only workspace linter (`cortex lint`, `ADR-20261226-DFBCAB`, `StatelessZeroDb`).
//!
//! Verifies `policy.lock.json` once via `verify_policy_lock_nofollow` (failing closed `EXIT 78`
//! on tamper even when `--only` omits `policy`) and runs selected domains (`adr`, `rules`,
//! `policy`, `health` under fail-closed `"cloud_llm"`, and local working-tree `diff`).

#![forbid(unsafe_code)]

use super::adr_registry_cmd::collect_md_recursive_nofollow;
use super::common::{
    compute_workspace_namespace_readonly, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
};
use super::lint_diff::run_workspace_diff_lint;
use super::rules_cmd::lint_workspace_rules_dir_with_lock;
use crate::cli::{LintArgs, LintDomainArg};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::fmt::{Badge, OutputMode};
use crate::ipc::current_euid;
use crate::runtime_init::{CommandInitPolicy, SubcommandLazyResource};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, AdrHealthSeverity, DEFAULT_CHURN_COMMIT_THRESHOLD,
    DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::adr_registry::{
    AdrLintSeverity, AdrRegistryError, MAX_ADR_FILE_BYTES, decode_adr_utf8_bounded,
    read_adr_bytes_nofollow,
};
use cortex_core::{
    Constitution, LocalAdrLintContext, MaintainersRegistry, PolicyLockfile, check_required_axioms,
    lint_local_adr_markdown, verify_policy_lock_nofollow,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

pub(crate) const MAX_LINT_ONLY_ITEMS: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LintDiagnostic {
    pub(crate) domain: String,
    pub(crate) severity: String,
    pub(crate) code: String,
    pub(crate) file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<usize>,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fix_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct LintSummary {
    domains_run: Vec<String>,
    files_checked: usize,
    error_count: usize,
    warning_count: usize,
    info_count: usize,
}

#[derive(Debug, Clone, Serialize)]
struct LintReport {
    ok: bool,
    strict: bool,
    elapsed_ms: u64,
    summary: LintSummary,
    checks: BTreeMap<String, Value>,
    diagnostics: Vec<LintDiagnostic>,
}

fn emit_lint_error(emit_json: bool, code: CanonicalExitCode, msg: &str) -> ExitCode {
    if emit_json {
        crate::fmt::emit_cli_json_error(code, None, msg);
    }
    eprintln!("cortex lint: {msg}");
    ExitCode::from(code)
}

fn resolve_lint_domains(args: &LintArgs) -> Result<Vec<LintDomainArg>, String> {
    if args.only.len() > MAX_LINT_ONLY_ITEMS {
        return Err(format!(
            "`--only` accepts at most {MAX_LINT_ONLY_ITEMS} comma-separated domain values (got {})",
            args.only.len()
        ));
    }
    let mut set = BTreeSet::new();
    if !args.only.is_empty() {
        for &d in &args.only {
            set.insert(d);
        }
    } else if args.all {
        set.extend([
            LintDomainArg::Adr,
            LintDomainArg::Rules,
            LintDomainArg::Policy,
            LintDomainArg::Health,
            LintDomainArg::Diff,
        ]);
    } else {
        set.extend([LintDomainArg::Adr, LintDomainArg::Rules, LintDomainArg::Policy]);
        if args.health {
            set.insert(LintDomainArg::Health);
        }
        if args.diff {
            set.insert(LintDomainArg::Diff);
        }
    }
    Ok(set.into_iter().collect())
}

fn verify_policy_floor(
    ws: &Path,
) -> Result<(Option<PolicyLockfile>, Option<MaintainersRegistry>), (CanonicalExitCode, String)> {
    let tamper = |m: String| (CanonicalExitCode::PolicyTamperDetected, m);
    let policy_lock = verify_policy_lock_nofollow(ws).map_err(tamper)?;
    if let Some(ref lock) = policy_lock {
        let (constitution, _) = Constitution::load_from_workspace(ws).map_err(|e| {
            tamper(format!(
                "POLICY_TAMPER_DETECTED: failed loading `_genesis/constitution.yaml`: {e}"
            ))
        })?;
        let axiom_errs = check_required_axioms(&lock.effective_controls, &constitution);
        if !axiom_errs.is_empty() {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: {}",
                axiom_errs.join("; ")
            )));
        }
        if let Some(ref floor) = lock.parent_controls_floor
            && let Err(violations) =
                cortex_core::merge_policy_ratchet(floor, &lock.effective_controls)
        {
            return Err(tamper(format!(
                "POLICY_TAMPER_DETECTED: POLICY_RATCHET_VIOLATION: {}",
                violations.join("; ")
            )));
        }
    }
    let maintainers = MaintainersRegistry::load_from_workspace_nofollow(ws).map_err(|e| {
        tamper(format!(
            "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
        ))
    })?;
    Ok((policy_lock, maintainers))
}

fn run_adr_domain(
    ws: &Path,
    policy_lock: Option<&PolicyLockfile>,
    maintainers: Option<&MaintainersRegistry>,
    now_iso: &str,
    strict: bool,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> Result<(Value, usize), (CanonicalExitCode, String)> {
    let docs_dir = ws.join("docs");
    if let Ok(dm) = fs::symlink_metadata(&docs_dir)
        && dm.file_type().is_symlink()
    {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: refusing symlinked `docs` directory".to_string(),
        ));
    }
    let adr_dir = docs_dir.join("adr");
    match fs::symlink_metadata(&adr_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok((
                json!({ "present": false, "ok": true, "files_checked": 0, "error_count": 0, "warning_count": 0 }),
                0,
            ));
        }
        Err(e) => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("failed inspecting `docs/adr`: {e}"),
            ));
        }
        Ok(m) if m.file_type().is_symlink() => {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED: refusing symlinked `docs/adr` directory".to_string(),
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                "POLICY_TAMPER_DETECTED: `docs/adr` is not a directory".to_string(),
            ));
        }
        Ok(_) => {}
    }
    cortex_core::fs_safe::verify_no_symlink_chain_full(&adr_dir)
        .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;

    let mut files = Vec::new();
    collect_md_recursive_nofollow(&adr_dir, &adr_dir, false, &mut files).map_err(|e| {
        let code = match e {
            AdrRegistryError::Tamper(_) => CanonicalExitCode::PolicyTamperDetected,
            _ => CanonicalExitCode::ShallowRepoOrUsage,
        };
        (code, e.to_string())
    })?;

    let ctx = LocalAdrLintContext {
        maintainers,
        policy_lock,
        now_iso,
    };
    let mut err_cnt = 0usize;
    let mut warn_cnt = 0usize;
    let mut cycle_graph: Vec<(String, String, Vec<String>)> = Vec::new();
    for (hint, path) in &files {
        let rel_file = format!("docs/adr/{hint}");
        let bytes = read_adr_bytes_nofollow(path, MAX_ADR_FILE_BYTES).map_err(|e| {
            let code = match e {
                AdrRegistryError::Tamper(_) => CanonicalExitCode::PolicyTamperDetected,
                _ => CanonicalExitCode::ShallowRepoOrUsage,
            };
            (code, e.to_string())
        })?;
        let raw = decode_adr_utf8_bounded(bytes, &rel_file)
            .map_err(|e| (CanonicalExitCode::ShallowRepoOrUsage, e.to_string()))?;
        if let Ok(parsed) = cortex_core::parse_markdown_adr(&raw)
            && !parsed.frontmatter.depends_on.is_empty()
        {
            let uid = parsed
                .frontmatter
                .uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| cortex_core::derive_canonical_adr_fallback_uid(path));
            cycle_graph.push((uid, rel_file.clone(), parsed.frontmatter.depends_on));
        }
        let rep = lint_local_adr_markdown(&raw, &rel_file, &ctx);
        for f in rep.findings {
            let sev = match f.severity {
                AdrLintSeverity::Error => {
                    err_cnt += 1;
                    "error"
                }
                AdrLintSeverity::Warning => {
                    warn_cnt += 1;
                    "warning"
                }
            };
            diagnostics.push(LintDiagnostic {
                domain: "adr".to_string(),
                severity: sev.to_string(),
                code: f.code,
                file: rel_file.clone(),
                line: f.line,
                message: f.message,
                fix_hint: None,
            });
        }
    }
    for (_uid, file_hint, chain) in cortex_core::detect_depends_on_cycles(&cycle_graph) {
        err_cnt += 1;
        diagnostics.push(LintDiagnostic {
            domain: "adr".to_string(),
            severity: "error".to_string(),
            code: cortex_core::ADR_ERR_DEPENDS_ON_CYCLE.to_string(),
            file: file_hint.clone(),
            line: Some(1),
            message: format!(
                "{file_hint}: cyclic `depends_on:` chain detected ({})",
                chain.join(" -> ")
            ),
            fix_hint: None,
        });
    }

    Ok((
        json!({
            "present": true,
            "ok": err_cnt == 0 && (!strict || warn_cnt == 0),
            "files_checked": files.len(),
            "error_count": err_cnt,
            "warning_count": warn_cnt,
        }),
        files.len(),
    ))
}

fn run_health_domain(
    ws: &Path,
    explicit_db: Option<&Path>,
    now_iso: &str,
    strict: bool,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> Result<(Value, usize), (CanonicalExitCode, String)> {
    let namespace = compute_workspace_namespace_readonly(ws);
    let (db_path, code_db_path) = if let Some(db) = explicit_db {
        let parent = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        (Some(db.to_path_buf()), Some(parent.join("cortex_code.sqlite")))
    } else {
        match try_resolve_cortex_home_dir() {
            Ok(ch) => (
                Some(ch.join("cortex.sqlite")),
                Some(ch.join("cortex_code.sqlite")),
            ),
            Err(_) => (None, None),
        }
    };

    // Fail-closed `cloud_llm` isolation and `allow_shm_create: false` (`ADR-20261226-DFBCAB` §1).
    let cfg = AdrHealthConfig {
        workspace: ws.to_path_buf(),
        namespace,
        db_path,
        code_db_path,
        cortex_home: try_resolve_cortex_home_dir().ok(),
        effective_egress: "cloud_llm".to_string(),
        now_iso: now_iso.to_string(),
        expected_euid: current_euid(),
        strict,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };

    let rep = evaluate_adr_health(&cfg).map_err(|err| match err {
        AdrHealthError::Tamper(msg) => (CanonicalExitCode::PolicyTamperDetected, msg),
        AdrHealthError::UsageOrLimit(msg) => (CanonicalExitCode::ShallowRepoOrUsage, msg),
    })?;

    for f in &rep.findings {
        let sev = match f.severity {
            AdrHealthSeverity::Error => "error",
            AdrHealthSeverity::Warning => "warning",
            AdrHealthSeverity::Info => "info",
        };
        diagnostics.push(LintDiagnostic {
            domain: "health".to_string(),
            severity: sev.to_string(),
            code: f.code.clone(),
            file: f
                .path
                .clone()
                .or_else(|| f.uid.clone())
                .unwrap_or_else(|| "docs/adr".to_string()),
            line: None,
            message: f.message.clone(),
            fix_hint: None,
        });
    }

    let files_checked = rep.summary.total_files;
    let check_val = json!({
        "present": rep.summary.docs_adr_present,
        "ok": rep.ok,
        "files_checked": files_checked,
        "enforced_in_ci_adrs": rep.summary.enforced_in_ci_adrs,
        "advisory_enforced_adrs": rep.summary.advisory_enforced_adrs,
        "error_count": rep.summary.error_count,
        "warning_count": rep.summary.warning_count,
        "db_sync_status": rep.summary.db_sync_status.as_str(),
        "scip_status": rep.summary.scip_status.as_str(),
    });
    Ok((check_val, files_checked))
}

fn render_lint_human(report: &LintReport, mode: OutputMode) {
    let status_badge = if !report.ok {
        mode.badge(Badge::Fail)
    } else if report.summary.warning_count > 0 {
        mode.badge(Badge::Warn)
    } else {
        mode.badge(Badge::Ok)
    };
    let status_word = if !report.ok {
        "FAILED"
    } else if report.summary.warning_count > 0 {
        "OK (with warnings)"
    } else {
        "OK"
    };
    let info_part = if report.summary.info_count > 0 {
        format!(", info={}", report.summary.info_count)
    } else {
        String::new()
    };
    println!(
        "{status_badge} cortex lint: {status_word} (domains={}, files={}, errors={}, warnings={}{info_part}, {}ms)",
        report.summary.domains_run.join(","),
        report.summary.files_checked,
        report.summary.error_count,
        report.summary.warning_count,
        report.elapsed_ms,
    );
    if report.diagnostics.is_empty() {
        return;
    }
    render_lint_grouped_files(report, &mode);
}

fn strip_redundant_diag_prefix<'a>(file: &str, line: Option<usize>, message: &'a str) -> &'a str {
    let trimmed = message.trim_start();
    let basename = Path::new(file)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(file);
    let mut candidates: Vec<String> = Vec::with_capacity(6);
    if let Some(l) = line {
        candidates.push(format!("{file}:{l}: "));
        candidates.push(format!("{file}:{l}:"));
        if basename != file {
            candidates.push(format!("{basename}:{l}: "));
            candidates.push(format!("{basename}:{l}:"));
        }
    }
    candidates.push(format!("{file}: "));
    if basename != file {
        candidates.push(format!("{basename}: "));
    }
    for prefix in &candidates {
        if let Some(rest) = trimmed.strip_prefix(prefix.as_str()) {
            let cleaned = rest.trim_start();
            return if cleaned.is_empty() { trimmed } else { cleaned };
        }
    }
    trimmed
}

fn format_lint_diagnostic_line(d: &LintDiagnostic, mode: &OutputMode) -> String {
    let sev_tag = match d.severity.as_str() {
        "error" => mode.red("ERROR"),
        "warning" => mode.yellow("WARN"),
        _ => mode.dim("INFO"),
    };
    let loc = d.line.map(|l| format!("L{l} ")).unwrap_or_default();
    let concise = strip_redundant_diag_prefix(&d.file, d.line, &d.message);
    let (safe_msg, _) = crate::tui::escape_for_terminal_review(concise);
    format!("  {loc}[{sev_tag}] [{}] ({}) {safe_msg}", d.code, d.domain)
}

fn render_lint_grouped_files(report: &LintReport, mode: &OutputMode) {
    let mut by_file: BTreeMap<&str, Vec<&LintDiagnostic>> = BTreeMap::new();
    for d in &report.diagnostics {
        by_file.entry(d.file.as_str()).or_default().push(d);
    }
    let sev_rank = |s: &str| match s {
        "error" => 0u8,
        "warning" => 1u8,
        _ => 2u8,
    };
    for (file, mut items) in by_file {
        items.sort_by(|a, b| {
            a.line
                .unwrap_or(usize::MAX)
                .cmp(&b.line.unwrap_or(usize::MAX))
                .then_with(|| sev_rank(&a.severity).cmp(&sev_rank(&b.severity)))
                .then_with(|| a.code.cmp(&b.code))
        });
        let (safe_file, _) = crate::tui::escape_for_terminal_review(file);
        println!("\n{}", mode.bold(&safe_file));
        for d in items {
            println!("{}", format_lint_diagnostic_line(d, mode));
            if let Some(ref hint) = d.fix_hint {
                let (safe_hint, _) = crate::tui::escape_for_terminal_review(hint);
                println!("    {}", mode.dim(&format!("hint: {safe_hint}")));
            }
        }
    }
}

fn run_rules_domain(
    ws: &Path,
    policy_lock_opt: Option<&PolicyLockfile>,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> Result<(Value, usize), (CanonicalExitCode, String)> {
    let res = lint_workspace_rules_dir_with_lock(ws, policy_lock_opt)?;
    if res.policy_tamper {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: {}", res.errors.join("; ")),
        ));
    }
    for finding in &res.findings {
        diagnostics.push(LintDiagnostic {
            domain: "rules".to_string(),
            severity: "error".to_string(),
            code: "RULE_LINT_ERROR".to_string(),
            file: finding.rel_file.clone(),
            line: None,
            message: finding.message.clone(),
            fix_hint: None,
        });
    }
    Ok((
        json!({
            "present": res.present,
            "ok": res.errors.is_empty(),
            "files_scanned": res.files_scanned,
            "rules_checked": res.rules_checked,
            "error_count": res.errors.len(),
        }),
        res.files_scanned,
    ))
}

fn run_diff_domain(
    ws: &Path,
    strict: bool,
    diagnostics: &mut Vec<LintDiagnostic>,
) -> Result<(Value, usize), (CanonicalExitCode, String)> {
    let out = run_workspace_diff_lint(ws)?;
    let diff_err_cnt = out.findings.iter().filter(|f| f.severity == "error").count();
    let diff_warn_cnt = out
        .findings
        .iter()
        .filter(|f| f.severity == "warning")
        .count();
    for f in out.findings {
        diagnostics.push(LintDiagnostic {
            domain: "diff".to_string(),
            severity: f.severity,
            code: f.code,
            file: f.file,
            line: f.line,
            message: f.message,
            fix_hint: f.fix_hint,
        });
    }
    Ok((
        json!({
            "ok": diff_err_cnt == 0 && (!strict || diff_warn_cnt == 0),
            "files_scanned": out.files_scanned,
            "rules_loaded": out.rules_loaded,
            "error_count": diff_err_cnt,
            "warning_count": diff_warn_cnt,
        }),
        out.files_scanned,
    ))
}

/// Execute unified read-only `cortex lint` (`ADR-20261226-DFBCAB`, `StatelessZeroDb`).
pub fn run_lint_cli(args: LintArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroDb);
    let started = Instant::now();
    let emit_json = args.json;

    let domains = match resolve_lint_domains(&args) {
        Ok(d) => d,
        Err(msg) => return emit_lint_error(emit_json, CanonicalExitCode::ShallowRepoOrUsage, &msg),
    };
    let ws = match resolve_workspace_or_cwd(args.workspace.clone()) {
        Ok(w) => w,
        Err(msg) => return emit_lint_error(emit_json, CanonicalExitCode::ShallowRepoOrUsage, &msg),
    };

    // Always verify workspace `policy.lock.json` fail-closed (`EXIT 78`), even when `--only`
    // omits `policy`, so domain filtering can never mask workspace policy tampering (`AX-001`).
    let (policy_lock_opt, maintainers_opt) = match verify_policy_floor(&ws) {
        Ok(pair) => pair,
        Err((code, msg)) => return emit_lint_error(emit_json, code, &msg),
    };

    let now_iso = monotonic_iso8601_utc();
    let mut checks = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut files_checked = 0usize;
    let mut counted_adr_files = false;
    let mut first_tamper: Option<String> = None;
    let mut first_usage_err: Option<(CanonicalExitCode, String)> = None;

    for domain in &domains {
        let domain_res = match domain {
            LintDomainArg::Policy => Ok((
                match policy_lock_opt.as_ref() {
                    Some(lock) => json!({
                        "present": true,
                        "ok": true,
                        "schema_version": lock.schema_version,
                        "rules_pinned": lock.rules_blake3.len(),
                        "packs_pinned": lock.packs_blake3.len(),
                    }),
                    None => json!({ "present": false, "ok": true }),
                },
                0usize,
            )),
            LintDomainArg::Adr => run_adr_domain(
                &ws,
                policy_lock_opt.as_ref(),
                maintainers_opt.as_ref(),
                &now_iso,
                args.strict,
                &mut diagnostics,
            ),
            LintDomainArg::Rules => {
                run_rules_domain(&ws, policy_lock_opt.as_ref(), &mut diagnostics)
            }
            LintDomainArg::Health => run_health_domain(
                &ws,
                args.db.as_deref(),
                &now_iso,
                args.strict,
                &mut diagnostics,
            ),
            LintDomainArg::Diff => run_diff_domain(&ws, args.strict, &mut diagnostics),
        };
        match domain_res {
            Ok((val, count)) => {
                if matches!(domain, LintDomainArg::Adr) {
                    files_checked += count;
                    counted_adr_files = true;
                } else if matches!(domain, LintDomainArg::Health) {
                    if !counted_adr_files {
                        files_checked += count;
                    }
                } else {
                    files_checked += count;
                }
                checks.insert(domain.as_str().to_string(), val);
            }
            Err((CanonicalExitCode::PolicyTamperDetected, msg)) => {
                if first_tamper.is_none() {
                    first_tamper = Some(msg);
                }
            }
            Err((code, msg)) => {
                checks.insert(
                    domain.as_str().to_string(),
                    json!({ "ok": false, "error": msg }),
                );
                if first_usage_err.is_none() {
                    first_usage_err = Some((code, msg));
                }
            }
        }
    }

    // Strict exit-code precedence (`ADR-20261226-DFBCAB` §1): 78 > 1 > 64 > 0.
    if let Some(tamper_msg) = first_tamper {
        return emit_lint_error(emit_json, CanonicalExitCode::PolicyTamperDetected, &tamper_msg);
    }

    let error_count = diagnostics.iter().filter(|d| d.severity == "error").count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == "warning")
        .count();
    let info_count = diagnostics.iter().filter(|d| d.severity == "info").count();
    let has_lint_failure = error_count > 0 || (args.strict && warning_count > 0);
    if !has_lint_failure
        && let Some((code, msg)) = first_usage_err
    {
        return emit_lint_error(emit_json, code, &msg);
    }
    let ok = !has_lint_failure;

    let report = LintReport {
        ok,
        strict: args.strict,
        elapsed_ms: started.elapsed().as_millis() as u64,
        summary: LintSummary {
            domains_run: domains.iter().map(|d| d.as_str().to_string()).collect(),
            files_checked,
            error_count,
            warning_count,
            info_count,
        },
        checks,
        diagnostics,
    };

    if emit_json {
        crate::fmt::print_json(&report);
    } else {
        render_lint_human(&report, OutputMode::detect_stdout());
    }

    debug_assert_eq!(heavy_gate.init_call_count(), 0);
    if ok {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_CI_VIOLATION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempWs(PathBuf);
    impl TempWs {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cx-lint-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn init_git(&self) {
            let out = Command::new("git")
                .current_dir(&self.0)
                .args(["init", "-q", "-b", "main"])
                .output()
                .unwrap();
            assert!(out.status.success());
            let _ = Command::new("git")
                .current_dir(&self.0)
                .args(["config", "commit.gpgsign", "false"])
                .output();
            let _ = Command::new("git")
                .current_dir(&self.0)
                .args(["config", "user.name", "Test"])
                .output();
            let _ = Command::new("git")
                .current_dir(&self.0)
                .args(["config", "user.email", "test@local"])
                .output();
        }
    }
    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_lint(args: LintArgs) -> ExitCode {
        let gate = SubcommandLazyResource::new(CommandInitPolicy::StatelessZeroDb);
        let code = run_lint_cli(args, &gate);
        assert_eq!(gate.init_call_count(), 0, "cortex lint must stay StatelessZeroDb");
        code
    }

    #[test]
    fn lint_cli_clap_parses_strict_lowercase_only_and_rejects_bad_variants() {
        let ok = Cli::try_parse_from(["cortex", "lint", "--only", "adr,rules", "--strict", "--json"])
            .expect("valid lint --only");
        assert_eq!(
            ok.command.as_ref().unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroDb
        );
        assert!(Cli::try_parse_from(["cortex", "lint", "--only", "ADR"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "lint", "--only", "adr,"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "lint", "--only", "adr", "--all"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "lint", "--only", "adr", "--health"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "lint", "--only", "adr", "--diff"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "lint", "src/lib.rs"]).is_err());
    }

    #[test]
    fn lint_empty_workspace_passes_and_tampered_policy_lock_fails_closed_even_under_only() {
        let ws = TempWs::new("empty-and-tamper");
        // Empty workspace without docs/adr, .cortex/rules, or policy.lock.json -> EXIT 0.
        let rc = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws.0.clone()),
            db: None,
        });
        assert_eq!(rc, ExitCode::from(EXIT_OK));

        // > 8 `--only` items -> EXIT 64.
        let rc_cap = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Adr; 9],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws.0.clone()),
            db: None,
        });
        assert_eq!(rc_cap, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        // Tampered `policy.lock.json` MUST fail closed (`EXIT 78`) even under `--only rules`!
        fs::write(ws.0.join("policy.lock.json"), "{ invalid json").unwrap();
        let rc_tamper = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Rules],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws.0.clone()),
            db: None,
        });
        assert_eq!(rc_tamper, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }

    #[test]
    fn lint_diff_handles_non_git_unborn_head_secret_exclusion_symlinks_and_suppressions() {
        let non_git = TempWs::new("non-git");
        let rc_ng = run_lint(LintArgs {
            health: false,
            diff: true,
            only: vec![],
            strict: false,
            all: false,
            json: true,
            workspace: Some(non_git.0.clone()),
            db: None,
        });
        assert_eq!(rc_ng, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        let repo = TempWs::new("diff-unborn");
        repo.init_git();
        fs::create_dir_all(repo.0.join("src")).unwrap();
        fs::write(repo.0.join(".gitignore"), "ignored.rs\n").unwrap();
        // `.env` secret path + `.gitignore` path + symlink MUST NOT trigger findings!
        fs::write(
            repo.0.join(".env"),
            format!("KEY=1 // {}-ignore\n", "cortex"),
        )
        .unwrap();
        fs::write(
            repo.0.join("ignored.rs"),
            format!("// {}-ignore\nfn x() {{}}\n", "cortex"),
        )
        .unwrap();
        let outside = TempWs::new("outside-sym");
        fs::write(
            outside.0.join("secret.rs"),
            format!("// {}-ignore\nfn s() {{}}\n", "cortex"),
        )
        .unwrap();
        symlink(outside.0.join("secret.rs"), repo.0.join("src/linked.rs")).unwrap();
        fs::write(repo.0.join("src/clean.rs"), "pub fn clean() {}\n").unwrap();

        let rc_ok = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Diff],
            strict: false,
            all: false,
            json: true,
            workspace: Some(repo.0.clone()),
            db: None,
        });
        assert_eq!(rc_ok, ExitCode::from(EXIT_OK));

        // Adding an inline suppression in a tracked/untracked workspace code file -> EXIT 1.
        fs::write(
            repo.0.join("src/bad.rs"),
            format!("// {}-ignore\npub fn bad() {{}}\n", "cortex"),
        )
        .unwrap();
        let rc_bad = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Diff],
            strict: false,
            all: false,
            json: true,
            workspace: Some(repo.0.clone()),
            db: None,
        });
        assert_eq!(rc_bad, ExitCode::from(EXIT_CI_VIOLATION));
    }

    #[test]
    fn lint_enforces_parent_controls_floor_docs_symlink_and_exit_code_precedence() {
        // 1. Floor-downgraded `policy.lock.json` MUST fail closed (`EXIT 78`) even under `--only rules`!
        let ws = TempWs::new("floor-downgrade");
        fs::create_dir_all(ws.0.join("_genesis")).unwrap();
        let constitution = Constitution::default_profile();
        fs::write(
            ws.0.join("_genesis/constitution.yaml"),
            serde_yaml::to_string(&constitution).unwrap(),
        )
        .unwrap();
        let mut floor = cortex_core::PolicyControls::from_template(
            cortex_core::PolicyTemplateKind::Strict,
        );
        floor.egress_mode = "strictly_local".to_string();
        let downgraded = cortex_core::PolicyControls::from_template(
            cortex_core::PolicyTemplateKind::Startup,
        );
        let lock = cortex_core::compute_policy_lock_with_parent_floor(
            &ws.0,
            &downgraded,
            &[],
            Some(&floor),
        )
        .expect("seal floor-downgraded lockfile");
        cortex_core::write_policy_lock_nofollow(&ws.0, &lock).expect("write lockfile");

        let rc_default = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws.0.clone()),
            db: None,
        });
        assert_eq!(rc_default, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        let rc_only_rules = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Rules],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws.0.clone()),
            db: None,
        });
        assert_eq!(rc_only_rules, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // 2. Exit-code precedence `78 > 1 > 64`:
        //    (a) `adr` invalid UTF-8 (64) + symlinked `.cortex/rules` (78) -> `EXIT 78`!
        let ws_prec1 = TempWs::new("prec-78-over-64");
        fs::create_dir_all(ws_prec1.0.join("docs/adr")).unwrap();
        fs::write(ws_prec1.0.join("docs/adr/ADR-0001-bad.md"), [0xffu8, 0xfe]).unwrap();
        fs::create_dir_all(ws_prec1.0.join(".cortex")).unwrap();
        let ext = TempWs::new("ext-rules-target");
        symlink(&ext.0, ws_prec1.0.join(".cortex/rules")).unwrap();
        let rc_78 = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Adr, LintDomainArg::Rules],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws_prec1.0.clone()),
            db: None,
        });
        assert_eq!(rc_78, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        //    (b) `adr` lint error (1) + `--diff` in non-Git dir (64) -> `EXIT 1`!
        let ws_prec2 = TempWs::new("prec-1-over-64");
        fs::create_dir_all(ws_prec2.0.join("docs/adr")).unwrap();
        fs::write(
            ws_prec2.0.join("docs/adr/ADR-0001-bad.md"),
            "---\nuid: ADR-0001\ntitle: Forged\nepistemic_status: HUMAN_VERIFIED\n---\nForged.\n",
        )
        .unwrap();
        let rc_1 = run_lint(LintArgs {
            health: false,
            diff: true,
            only: vec![],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws_prec2.0.clone()),
            db: None,
        });
        assert_eq!(rc_1, ExitCode::from(EXIT_CI_VIOLATION));

        // 3. Symlinked `docs/` ancestor directory -> `EXIT 78`!
        let ws_sym = TempWs::new("docs-symlink");
        let ext_docs = TempWs::new("ext-docs");
        fs::create_dir_all(ext_docs.0.join("adr")).unwrap();
        symlink(&ext_docs.0, ws_sym.0.join("docs")).unwrap();
        let rc_sym = run_lint(LintArgs {
            health: false,
            diff: false,
            only: vec![LintDomainArg::Adr],
            strict: false,
            all: false,
            json: true,
            workspace: Some(ws_sym.0.clone()),
            db: None,
        });
        assert_eq!(rc_sym, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }

    #[test]
    fn lint_human_line_strips_redundant_file_and_line_prefix() {
        let diag = LintDiagnostic {
            domain: "adr".to_string(),
            severity: "warning".to_string(),
            code: "ADR_STALE_PROVISIONAL_STATUS_PROSE".to_string(),
            file: "docs/adr/ADR-0002-scoped-access-grants.md".to_string(),
            line: Some(14),
            message: "docs/adr/ADR-0002-scoped-access-grants.md:14: stale `Status: Provisional` prose"
                .to_string(),
            fix_hint: None,
        };
        let rendered = format_lint_diagnostic_line(&diag, &OutputMode::plain());
        assert_eq!(
            rendered,
            "  L14 [WARN] [ADR_STALE_PROVISIONAL_STATUS_PROSE] (adr) stale `Status: Provisional` prose"
        );
        let base_prefixed = LintDiagnostic {
            message: "ADR-0002-scoped-access-grants.md:14: stale prose".to_string(),
            ..diag
        };
        assert_eq!(
            format_lint_diagnostic_line(&base_prefixed, &OutputMode::plain()),
            "  L14 [WARN] [ADR_STALE_PROVISIONAL_STATUS_PROSE] (adr) stale prose"
        );
    }
}
