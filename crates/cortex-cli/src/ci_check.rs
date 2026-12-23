//! Two-Tier Stateless `cortex ci-check` Engine (`EP-05`, `AC-05.1`, `AC-05.2`, `MP-V33-02`,
//! `MP-V33-07`, `MF-V33-9b`, `PATCH-V33-07`, `PATCH-V33-08`, `RISK-S05`, `RISK-S11`).
//!
//! Guarantees:
//! 1. **Zero Model / Zero SQLite Initialization (`StatelessZeroModel`):** Executes strictly against
//!    Git object blobs (`GitBatchBlobReader`: `git ls-tree -r -z -l` + persistent `git cat-file --batch`),
//!    `--policy-dir` (`O_NOFOLLOW`), and optional `--base-scip` / `--head-scip` artifacts
//!    (`< 120 MB` RSS, `P95 <= 8 s` warm local).
//! 2. **Shallow Clone & Offline `blob:none` Safety:** Rejects `.git/shallow` or missing merge-base
//!    with `CORTEX_ERR_SHALLOW_REPO` (`EXIT 64`) and uses two-endpoint `git diff -M70%` (never
//!    `git log -M70% --all`).
//! 3. **`--base` Policy Tamper Lock (5-Harness Protected Pathspecs -> `EXIT 78`):** Loads policy rules
//!    exclusively from `--policy-dir` (`O_NOFOLLOW`) or `<effective_base>:.cortex/rules/*` (`git cat-file --batch`),
//!    never from the untrusted `HEAD` working tree. Any unapproved modification across governance,
//!    5-harness plugin/config (`.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`, `opencode.jsonc`,
//!    `.pi`, `.gemini`), workflow, sandbox, toolchain, or `.env*` paths exits `78` (`POLICY_TAMPER_DETECTED`).
//!    Unapproved PR `.md` (`_cortex/decisions/**`, `docs/adr/**`) asserting `HUMAN_VERIFIED` emits a
//!    `PROVISIONAL` quarantine downgrade warning.
//! 4. **Suppression Diff Gate (`EXIT 79`):** Scans newly added `+` lines (`!starts_with("+++ ")`) in
//!    `git diff -U0` for unapproved inline suppression directives (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).
//! 5. **`Tier 1` & `Tier 2` Evaluation + OASIS SARIF `2.1.0` Output:** Runs in-process `--no-ignore`
//!    `ast-grep-core` rules, 4-Rule AST Symbol Rename Reconciliation, Route-Guard AST diff, and
//!    `RISK-019-SCIP` multi-hop `scip_path_assertion` reachability, writing SARIF `2.1.0` via `O_NOFOLLOW`.

#![forbid(unsafe_code)]

pub mod adr_lifecycle;
mod adr_lifecycle_git;
pub(crate) mod git_batch;
pub(crate) mod git_diff;
pub mod policy_lock;
pub mod protected;
pub mod tier1;
pub(crate) mod tier1_clean;
pub mod tier2;

#[cfg(test)]
mod tests;

pub use git_batch::{GitBatchBlobReader, GitTreeBlobOutcome, GitTreeEntryMeta};
pub use policy_lock::POLICY_RATCHET_SSHSIG_NAMESPACE;
pub use protected::{
    is_ci_protected_tamper_path, is_ci_protected_tamper_path_with_policy, is_markdown_prose_path,
    is_pr_frontmatter_quarantine_md_path, markdown_asserts_human_verified,
};
pub use tier1::evaluate_tier1_snapshot_ast_diff;
pub use tier2::load_scip_graph_checked_with_limit;

#[cfg(test)]
pub(crate) use policy_lock::policy_ratchet_quorum_payload;

use crate::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK,
    POLICY_TAMPER_DETECTED, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_core::{
    AstRuleViolation, CiPathClassification, DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES,
    DEFAULT_MIN_NORMALIZED_TOKENS, MIN_RENAME_JACCARD, MovedSymbolCandidate, POLICY_LOCK_FILENAME,
    PolicyLockfile, RepoPathPolicy, ScipAssertionViolation, Tier1AstDiffConfig,
    build_combined_sarif_log_with_metadata, collect_tier1_sarif_rule_metadata,
    collect_tier2_sarif_rule_metadata, evaluate_scip_assertions_diff_with_changed_files,
    parse_git_rename_map_tsv,
};
use git_batch::{
    DiffFileKind, collect_diff_entries_and_renames, ensure_non_shallow_git_repo,
    resolve_git_endpoints,
};
use policy_lock::{
    ResolveDiffPolicyLockInput, ResolvedPolicyLocks, load_diff_policy_locks,
    load_unborn_policy_lock, verify_and_resolve_effective_policy_lock,
    verify_required_axioms_on_workspace,
};
use protected::{
    collect_gitignored_protected_paths_in_worktree_with_policy, read_nofollow_utf8_file,
    scan_added_suppression_lines, verify_policy_dir_no_intermediate_symlink, write_sarif_checked,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use tier1::{
    build_tier1_changed_files_strict, load_tier1_ast_policies, make_unscannable_ast_violation,
    reconcile_tier1_ast_diff_parallel,
};
use tier2::{
    collect_entrypoint_git_sources, load_scip_graphs_merged_checked, load_tier2_scip_policies,
};

pub(crate) fn severity_rank_fail_closed(raw: &str) -> u8 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" | "block" | "critical" | "high" | "deny" => 3,
        "warn" | "warning" => 2,
        "info" | "note" | "hint" => 1,
        "off" | "none" | "disabled" => 0,
        _ => 0,
    }
}

pub(crate) fn record_rule_severity_fail_closed(
    map: &mut BTreeMap<String, String>,
    rule_id: &str,
    sev: &str,
) {
    let new_rank = severity_rank_fail_closed(sev);
    map.entry(rule_id.to_string())
        .and_modify(|cur| {
            if new_rank < severity_rank_fail_closed(cur) {
                *cur = sev.to_string();
            }
        })
        .or_insert_with(|| sev.to_string());
}

fn collect_combined_rule_severities(
    batch: &mut GitBatchBlobReader,
    effective_base_opt: Option<&str>,
    policy_dir_opt: Option<&Path>,
    ast_rules_opt: Option<&[cortex_core::CompiledAstPolicyRule]>,
    scip_rules_opt: Option<&[cortex_core::ScipPathAssertionRule]>,
) -> Result<BTreeMap<String, String>, (u8, String)> {
    let mut loaded_sevs = BTreeMap::new();
    if let Some(ast_rules) = ast_rules_opt {
        for r in ast_rules {
            record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
    } else {
        let (ast_rules, _) = load_tier1_ast_policies(batch, effective_base_opt, policy_dir_opt)?;
        for r in &ast_rules {
            record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
    }
    if let Some(scip_rules) = scip_rules_opt {
        for r in scip_rules {
            record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
    } else {
        let (scip_rules, _) = load_tier2_scip_policies(batch, effective_base_opt, policy_dir_opt)?;
        for r in &scip_rules {
            record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
    }
    Ok(loaded_sevs)
}

enum PreloadedDiffRules<'a> {
    Tier1(&'a [cortex_core::CompiledAstPolicyRule]),
    Tier2(&'a [cortex_core::ScipPathAssertionRule]),
}

fn validate_diff_rule_severities(
    batch: &mut GitBatchBlobReader,
    opts: &CiCheckOptions,
    effective_base: &str,
    is_local_worktree_head_check: bool,
    locks: &ResolvedPolicyLocks,
    preloaded: PreloadedDiffRules<'_>,
) -> Result<(), (u8, String)> {
    let (ast_rules_opt, scip_rules_opt) = match preloaded {
        PreloadedDiffRules::Tier1(rules) => (Some(rules), None),
        PreloadedDiffRules::Tier2(rules) => (None, Some(rules)),
    };

    if !is_local_worktree_head_check {
        let Some(lock) = locks.effective_policy_lock.as_ref() else {
            return Ok(());
        };
        if lock.effective_controls.rule_severities.is_empty() {
            return Ok(());
        }
        let loaded_sevs = collect_combined_rule_severities(
            batch,
            Some(effective_base),
            opts.policy_dir.as_deref(),
            ast_rules_opt,
            scip_rules_opt,
        )?;
        let sev_errs = cortex_core::check_rule_severities(&lock.effective_controls, &loaded_sevs);
        if !sev_errs.is_empty() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
            ));
        }
        return Ok(());
    }

    // Local `HEAD..HEAD` worktree check (`pre-commit`): validate each verified lockfile against
    // its matching rules tree (`HEAD:policy.lock.json` vs `HEAD:.cortex/rules/**`, and verified
    // worktree `policy.lock.json` vs worktree `.cortex/rules/**`) so newly added rules sealed in
    // the same commit pass while committed `HEAD` floors and worktree integrity stay fail-closed.
    if let Some(base_lock) = locks.base_policy_lock.as_ref()
        && !base_lock.effective_controls.rule_severities.is_empty()
    {
        let base_sevs = collect_combined_rule_severities(
            batch,
            Some(effective_base),
            None,
            ast_rules_opt,
            scip_rules_opt,
        )?;
        let sev_errs =
            cortex_core::check_rule_severities(&base_lock.effective_controls, &base_sevs);
        if !sev_errs.is_empty() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
            ));
        }
    }

    if let Some(wt_lock) = locks.active_policy_lock.as_ref()
        && !wt_lock.effective_controls.rule_severities.is_empty()
    {
        let wt_rules_dir = resolve_unborn_policy_dir(&opts.workspace, None)?;
        let wt_sevs = collect_combined_rule_severities(
            batch,
            None,
            wt_rules_dir.as_deref(),
            None,
            None,
        )?;
        let sev_errs = cortex_core::check_rule_severities(&wt_lock.effective_controls, &wt_sevs);
        if !sev_errs.is_empty() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
            ));
        }
    }

    Ok(())
}

pub(crate) fn apply_locked_ast_rule_severities(
    ast_rules: &mut [cortex_core::CompiledAstPolicyRule],
    lock_opt: Option<&PolicyLockfile>,
) {
    let Some(lock) = lock_opt else {
        return;
    };
    for rule in ast_rules {
        if let Some(locked_sev) = lock.effective_controls.rule_severities.get(&rule.id)
            && severity_rank_fail_closed(locked_sev) > severity_rank_fail_closed(&rule.severity)
        {
            rule.severity = locked_sev.clone();
        }
    }
}

fn partition_tier1_violations(
    violations: Vec<AstRuleViolation>,
) -> (Vec<AstRuleViolation>, Vec<AstRuleViolation>) {
    let mut blocking = Vec::new();
    let mut advisory = Vec::new();
    for v in violations {
        match severity_rank_fail_closed(&v.severity) {
            r if r >= 3 => blocking.push(v),
            1 | 2 => advisory.push(v),
            _ => {}
        }
    }
    (blocking, advisory)
}

fn combine_tier1_sarif_violations(
    blocking: &[AstRuleViolation],
    advisory: &[AstRuleViolation],
) -> Vec<AstRuleViolation> {
    let mut all = Vec::with_capacity(blocking.len() + advisory.len());
    all.extend(blocking.iter().cloned());
    all.extend(advisory.iter().cloned());
    all
}

fn apply_locked_scip_rule_severities(
    scip_rules: &mut [cortex_core::ScipPathAssertionRule],
    lock_opt: Option<&PolicyLockfile>,
) {
    let Some(lock) = lock_opt else {
        return;
    };
    for rule in scip_rules {
        if let Some(locked_sev) = lock.effective_controls.rule_severities.get(&rule.id)
            && severity_rank_fail_closed(locked_sev) > severity_rank_fail_closed(&rule.severity)
        {
            rule.severity = locked_sev.clone();
        }
    }
}

fn collect_unborn_worktree_files(workspace: &Path) -> Result<Vec<String>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git ls-files on unborn HEAD failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git ls-files on unborn HEAD failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let mut files = BTreeSet::new();
    for raw in git_batch::split_nul_terminated_records(&out.stdout) {
        if raw.is_empty() {
            continue;
        }
        let rel = git_batch::decode_strict_git_rel_path(raw, "git ls-files (unborn HEAD)")?;
        if protected::is_ephemeral_ci_scratch_path(&rel) {
            continue;
        }
        files.insert(rel);
    }
    Ok(files.into_iter().collect())
}

fn resolve_unborn_policy_dir(
    workspace: &Path,
    explicit_policy_dir: Option<&Path>,
) -> Result<Option<PathBuf>, (u8, String)> {
    if let Some(dir) = explicit_policy_dir {
        verify_policy_dir_no_intermediate_symlink(dir).map_err(|msg| {
            let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            (code, msg)
        })?;
        return Ok(Some(dir.to_path_buf()));
    }
    let dot_cortex = workspace.join(".cortex");
    if let Ok(meta) = std::fs::symlink_metadata(&dot_cortex)
        && meta.file_type().is_symlink()
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` on unborn HEAD",
                dot_cortex.display()
            ),
        ));
    }
    let default_rules = dot_cortex.join("rules");
    match std::fs::symlink_metadata(&default_rules) {
        Ok(meta) if meta.file_type().is_symlink() => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` on unborn HEAD",
                default_rules.display()
            ),
        )),
        Ok(meta) if meta.is_dir() => Ok(Some(default_rules)),
        Ok(_) => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: `{}` is not a directory",
                default_rules.display()
            ),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed inspecting `{}`: {e}", default_rules.display()),
        )),
    }
}

fn execute_unborn_head_ci_check(
    opts: &CiCheckOptions,
    batch_reader: &mut GitBatchBlobReader,
    mut report: CiCheckReport,
) -> CiCheckReport {
    if let Some(pdir) = opts.policy_dir.as_deref()
        && let Err(msg) = verify_policy_dir_no_intermediate_symlink(pdir)
    {
        let code = if msg.contains("POLICY_TAMPER_DETECTED") {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        let sym = CanonicalExitCode::from_u8(code)
            .map(CanonicalExitCode::symbol)
            .unwrap_or("CI_ERROR");
        return report.fail_with(code, sym, msg);
    }

    // Enforce `policy.lock.json` integrity and required axioms even on unborn `HEAD` (`ADR-0003`, `ADR-0011`).
    let unborn_lock = match load_unborn_policy_lock(&opts.workspace, opts.policy_dir.as_deref()) {
        Ok(lock_opt) => lock_opt,
        Err(lock_err) if !opts.policy_approved => {
            report.tampered_paths.push(POLICY_LOCK_FILENAME.to_string());
            return report.fail_with(
                POLICY_TAMPER_DETECTED,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                format!("POLICY_TAMPER_DETECTED: {lock_err}"),
            );
        }
        Err(_) => None,
    };
    let unborn_policy = match unborn_lock
        .as_ref()
        .map(|l| RepoPathPolicy::from_controls(&l.effective_controls))
        .transpose()
    {
        Ok(Some(p)) => p,
        Ok(None) => RepoPathPolicy::empty(),
        Err(msg) => {
            return report.fail_with(
                POLICY_TAMPER_DETECTED,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                msg,
            );
        }
    };
    if let Some(ref lock) = unborn_lock
        && !opts.policy_approved
        && let Err(msg) = verify_required_axioms_on_workspace(&opts.workspace, lock)
    {
        return report.fail_with(
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            msg,
        );
    }

    let worktree_files = match collect_unborn_worktree_files(&opts.workspace) {
        Ok(files) => files,
        Err((code, msg)) => {
            let sym = CanonicalExitCode::from_u8(code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(code, sym, msg);
        }
    };
    report.changed_files_count = worktree_files.len();

    let mut tampered: BTreeSet<String> = BTreeSet::new();
    let mut custom_tier2a_audit: BTreeSet<String> = BTreeSet::new();
    for rel in &worktree_files {
        let fname = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
        if (fname == ".env" || fname.starts_with(".env."))
            && !cortex_core::is_env_template_filename(&fname)
        {
            tampered.insert(rel.clone());
        }
    }
    if !opts.skip_worktree_ignored_probe {
        let (hard_hits, audit_hits) = collect_gitignored_protected_paths_in_worktree_with_policy(
            &opts.workspace,
            &unborn_policy,
        );
        tampered.extend(hard_hits);
        custom_tier2a_audit.extend(audit_hits);
    }
    match adr_lifecycle::verify_adr_lifecycle_unborn(
        &opts.workspace,
        &worktree_files,
        opts.policy_dir.as_deref(),
        unborn_lock.as_ref(),
        &mut tampered,
        &crate::serve::monotonic_iso8601_utc(),
    ) {
        Ok(lc_warnings) => report.policy_warnings.extend(lc_warnings),
        Err((code, msg)) => {
            return report.fail_with(
                code,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                msg,
            );
        }
    }
    report.tampered_paths = tampered.into_iter().collect();
    report.custom_tier2a_audit_paths = custom_tier2a_audit.into_iter().collect();

    if !opts.policy_approved {
        for rel in &worktree_files {
            if is_pr_frontmatter_quarantine_md_path(rel) {
                match read_nofollow_utf8_file(&opts.workspace.join(rel), MAX_CI_SOURCE_BLOB_BYTES) {
                    Ok(md_blob) => {
                        if markdown_asserts_human_verified(&md_blob) {
                            report.provisional_quarantine_warnings.push(format!(
                                "PROVISIONAL_QUARANTINE: External PR frontmatter `epistemic_status: HUMAN_VERIFIED` in `{rel}` downgraded to `PROVISIONAL` quarantine"
                            ));
                        }
                    }
                    Err(_) => {
                        report.provisional_quarantine_warnings.push(format!(
                            "PROVISIONAL_QUARANTINE: Non-regular or unscannable ADR/decision markdown `{rel}` forced into `PROVISIONAL` quarantine"
                        ));
                    }
                }
            }
        }
    }

    if !report.tampered_paths.is_empty() && !opts.policy_approved {
        let joined = report.tampered_paths.join(", ");
        return report.fail_with(
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            format!(
                "POLICY_TAMPER_DETECTED: Protected secret/ignored paths detected on unborn HEAD without `--policy-approved`: [{joined}]"
            ),
        );
    }

    // Scan staged + untracked worktree files for inline suppression directives (`L14`), using the
    // full stateful multiline comment/string scanner so multiline block comments are caught and
    // multiline raw/triple-quoted string literals are spared.
    let mut suppression_hits = Vec::new();
    for rel in &worktree_files {
        if crate::harnesses::guard_core::is_suppression_exempt_non_code_path(rel, &opts.workspace) {
            continue;
        }
        if let Ok(src) = read_nofollow_utf8_file(&opts.workspace.join(rel), MAX_CI_SOURCE_BLOB_BYTES)
            && cortex_core::suppression_scan::text_has_inline_suppression_comment_for_path(rel, &src)
        {
            let before = suppression_hits.len();
            for raw_line in src.lines() {
                if cortex_core::suppression_scan::line_has_inline_suppression_comment_for_path(
                    rel, raw_line,
                ) {
                    suppression_hits.push(AddedSuppressionHit {
                        file_path: rel.clone(),
                        added_line: raw_line.trim().to_string(),
                    });
                }
            }
            if suppression_hits.len() == before {
                let tok_cx = concat!("cortex", "-ignore");
                let tok_ag = concat!("ast-grep", "-ignore");
                let matched_line = src
                    .lines()
                    .find(|l| {
                        let lo = l.to_ascii_lowercase();
                        lo.contains(tok_cx) || lo.contains(tok_ag)
                    })
                    .unwrap_or("<multiline block-comment suppression>")
                    .trim()
                    .to_string();
                suppression_hits.push(AddedSuppressionHit {
                    file_path: rel.clone(),
                    added_line: matched_line,
                });
            }
        }
    }
    report.added_suppressions = suppression_hits;
    let lock_forbids_suppressions = unborn_lock
        .as_ref()
        .is_some_and(|lock| !lock.effective_controls.allow_inline_suppressions);
    if !report.added_suppressions.is_empty()
        && (!opts.suppression_approved || lock_forbids_suppressions)
    {
        let preview: Vec<String> = report
            .added_suppressions
            .iter()
            .take(5)
            .map(|h| format!("{}: +{}", h.file_path, h.added_line))
            .collect();
        let detail = if lock_forbids_suppressions && opts.suppression_approved {
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: policy.lock.json sets `allow_inline_suppressions: false`, rejecting `--suppression-approved` bypass on: [{}]",
                preview.join("; ")
            )
        } else {
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: Inline suppression comment(s) detected on unborn HEAD without `--suppression-approved`: [{}]",
                preview.join("; ")
            )
        };
        return report.fail_with(
            SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            CanonicalExitCode::SuppressionBypassRequiresApproval.symbol(),
            detail,
        );
    }

    let resolved_policy_dir =
        match resolve_unborn_policy_dir(&opts.workspace, opts.policy_dir.as_deref()) {
            Ok(p) => p,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };

    if opts.tier == 1 {
        let (mut ast_rules, policy_src) =
            match load_tier1_ast_policies(batch_reader, None, resolved_policy_dir.as_deref()) {
                Ok(pair) => pair,
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            };
        report.policy_source = if opts.policy_dir.is_none() && resolved_policy_dir.is_some() {
            "worktree:.cortex/rules".to_string()
        } else {
            policy_src
        };
        report.rules_loaded = ast_rules.len();

        if let Some(ref lock) = unborn_lock
            && !opts.policy_approved
        {
            let loaded_sevs = match collect_combined_rule_severities(
                batch_reader,
                None,
                resolved_policy_dir.as_deref(),
                Some(&ast_rules),
                None,
            ) {
                Ok(sevs) => sevs,
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            };
            let sev_errs =
                cortex_core::check_rule_severities(&lock.effective_controls, &loaded_sevs);
            if !sev_errs.is_empty() {
                return report.fail_with(
                    POLICY_TAMPER_DETECTED,
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
                );
            }
        }
        apply_locked_ast_rule_severities(&mut ast_rules, unborn_lock.as_ref());

        let mut tier1_files = Vec::new();
        let mut unscannable_violations = Vec::new();
        for rel in &worktree_files {
            if cortex_core::detect_ast_language_from_path(rel).is_none() {
                continue;
            }
            let full = opts.workspace.join(rel);
            match std::fs::symlink_metadata(&full) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    unscannable_violations.push(make_unscannable_ast_violation(
                        "TIER1_SYMLINK_SOURCE_FORBIDDEN",
                        rel,
                        format!("Symlinked source file `{rel}` is forbidden in scanned AST languages"),
                        "symlink".to_string(),
                    ));
                    continue;
                }
                Ok(meta) if !meta.file_type().is_file() => {
                    unscannable_violations.push(make_unscannable_ast_violation(
                        "TIER1_UNSCANNABLE_SOURCE",
                        rel,
                        format!("Non-regular source path `{rel}` cannot be AST-scanned"),
                        "<non-regular>".to_string(),
                    ));
                    continue;
                }
                Err(_) => continue,
                Ok(_) => {}
            }
            match read_nofollow_utf8_file(&full, MAX_CI_SOURCE_BLOB_BYTES) {
                Ok(src) => {
                    tier1_files.push(cortex_core::Tier1ChangedFile {
                        head_path: rel.clone(),
                        base_path: None,
                        base_source: None,
                        head_source: Some(src),
                    });
                }
                Err((_, msg)) => {
                    unscannable_violations.push(make_unscannable_ast_violation(
                        "TIER1_UNSCANNABLE_SOURCE",
                        rel,
                        format!("Unborn-HEAD source `{rel}` could not be safely AST-scanned: {msg}"),
                        "<unscannable>".to_string(),
                    ));
                }
            }
        }

        let mut diff_cfg = Tier1AstDiffConfig {
            min_ast_nodes: opts.min_ast_nodes.max(1),
            min_normalized_tokens: opts.min_normalized_tokens.max(1),
            max_fanout_files: opts.max_fanout_files.max(1),
            min_rename_jaccard: MIN_RENAME_JACCARD,
            collect_moved_symbols_when_clean: false,
        };
        if let Some(ref lock) = unborn_lock {
            let ec = &lock.effective_controls;
            diff_cfg.min_ast_nodes = diff_cfg.min_ast_nodes.max(ec.min_ast_nodes).max(1);
            diff_cfg.min_normalized_tokens = diff_cfg
                .min_normalized_tokens
                .max(ec.min_normalized_tokens)
                .max(1);
            diff_cfg.max_fanout_files = diff_cfg
                .max_fanout_files
                .min(ec.max_fanout_files.max(1))
                .max(1);
        }

        let mut tier1_out = reconcile_tier1_ast_diff_parallel(&tier1_files, &ast_rules, &diff_cfg);
        tier1_out.blocking_violations.extend(unscannable_violations);
        if tier1_out.fanout_limit_reached {
            let anchor_file = tier1_out
                .route_files_evaluated
                .last()
                .cloned()
                .unwrap_or_else(|| "<route-fanout>".to_string());
            tier1_out.blocking_violations.push(AstRuleViolation {
                rule_id: "ROUTE_FANOUT_LIMIT_EXCEEDED".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "Route-guard AST fanout cap exceeded (evaluated {} of max {} route file(s)); failing closed so uninspected route modules cannot bypass auth-guard checks",
                    tier1_out.route_files_evaluated.len(),
                    diff_cfg.max_fanout_files
                ),
                file_path: anchor_file,
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 1,
                matched_snippet: format!("max_fanout_files={}", diff_cfg.max_fanout_files),
                enclosing_function: None,
            });
        }
        report.tier1_exempted_legacy_count = tier1_out.exempted_legacy_violations.len();
        report.tier1_short_wrapper_blocks = tier1_out.short_wrapper_blocks;
        report.moved_symbol_candidates = tier1_out.moved_symbol_candidates;
        report.route_files_evaluated = tier1_out.route_files_evaluated;
        report.skipped_unrelated_files = tier1_out.skipped_unrelated_route_files;
        let (blocking, advisory) = partition_tier1_violations(tier1_out.blocking_violations);
        report.tier1_blocking_violations = blocking;
        report.tier1_advisory_violations = advisory;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_violations = combine_tier1_sarif_violations(
                &report.tier1_blocking_violations,
                &report.tier1_advisory_violations,
            );
            let rule_meta = collect_tier1_sarif_rule_metadata(&ast_rules);
            let log = build_combined_sarif_log_with_metadata(
                "cortex-ci-tier1",
                &sarif_violations,
                &[],
                &[],
                &report.custom_tier2a_audit_paths,
                &rule_meta,
            );
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &opts.workspace, &log) {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
            report.sarif_out_path = Some(sarif_path.display().to_string());
        }

        if !report.tier1_blocking_violations.is_empty() {
            let count = report.tier1_blocking_violations.len();
            return report.fail_with(
                EXIT_CI_VIOLATION,
                "TIER1_AST_POLICY_VIOLATION",
                format!("Tier 1 AST & route-guard gate blocked {count} violation(s) on unborn HEAD"),
            );
        }
        return report;
    }

    let Some(ref head_scip_path) = opts.head_scip else {
        return report.fail_with(
            CORTEX_ERR_SHALLOW_REPO,
            CanonicalExitCode::ShallowRepoOrUsage.symbol(),
            "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
        );
    };
    let (mut scip_rules, policy_src) =
        match load_tier2_scip_policies(batch_reader, None, resolved_policy_dir.as_deref()) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
    report.policy_source = if opts.policy_dir.is_none() && resolved_policy_dir.is_some() {
        "worktree:.cortex/rules".to_string()
    } else {
        policy_src
    };
    report.rules_loaded = scip_rules.len();

    if let Some(ref lock) = unborn_lock
        && !opts.policy_approved
    {
        let loaded_sevs = match collect_combined_rule_severities(
            batch_reader,
            None,
            resolved_policy_dir.as_deref(),
            None,
            Some(&scip_rules),
        ) {
            Ok(sevs) => sevs,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
        let sev_errs = cortex_core::check_rule_severities(&lock.effective_controls, &loaded_sevs);
        if !sev_errs.is_empty() {
            return report.fail_with(
                POLICY_TAMPER_DETECTED,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
            );
        }
    }
    apply_locked_scip_rule_severities(&mut scip_rules, unborn_lock.as_ref());

    let head_graph = match load_scip_graphs_merged_checked(head_scip_path, &opts.head_scip_shards) {
        Ok(g) => g,
        Err((code, msg)) => {
            let sym = CanonicalExitCode::from_u8(code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(code, sym, msg);
        }
    };
    let mut head_sources = BTreeMap::new();
    for rel in &worktree_files {
        let matches_ep = scip_rules.iter().any(|r| {
            r.entrypoints
                .iter()
                .any(|ep| cortex_core::glob_matches_path(&ep.file_glob, rel))
        });
        if matches_ep
            && let Ok(src) = read_nofollow_utf8_file(&opts.workspace.join(rel), MAX_CI_SOURCE_BLOB_BYTES)
        {
            head_sources.insert(rel.clone(), src);
        }
    }
    let empty_base_sources = BTreeMap::new();
    let scip_report = evaluate_scip_assertions_diff_with_changed_files(
        &scip_rules,
        None,
        &head_graph,
        &empty_base_sources,
        &head_sources,
        None,
    );
    report.tier2_blocking_violations = scip_report
        .head_violations
        .into_iter()
        .filter(|v| severity_rank_fail_closed(&v.severity) >= 3)
        .collect();
    if let Some(ref sarif_path) = opts.sarif_out {
        let rule_meta = collect_tier2_sarif_rule_metadata(&scip_rules);
        let sarif_log = build_combined_sarif_log_with_metadata(
            "cortex-ci-tier2",
            &[],
            &[],
            &report.tier2_blocking_violations,
            &report.custom_tier2a_audit_paths,
            &rule_meta,
        );
        if let Err((code, msg)) = write_sarif_checked(sarif_path, &opts.workspace, &sarif_log) {
            let sym = CanonicalExitCode::from_u8(code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(code, sym, msg);
        }
        report.sarif_out_path = Some(sarif_path.display().to_string());
    }
    if !report.tier2_blocking_violations.is_empty() {
        let count = report.tier2_blocking_violations.len();
        return report.fail_with(
            EXIT_CI_VIOLATION,
            "TIER2_SCIP_PATH_VIOLATION",
            format!("Tier 2 SCIP path assertion gate blocked {count} violation(s) on unborn HEAD"),
        );
    }
    report
}

/// Maximum UTF-8 source blob size (`4 MiB`) loaded into `ast-grep` per changed file so RSS stays `< 120 MB`.
pub(crate) const MAX_CI_SOURCE_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `--rename-map` TSV file size (`2 MiB`).
const MAX_RENAME_MAP_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CiCheckOptions {
    pub workspace: PathBuf,
    pub tier: u8,
    pub base: Option<String>,
    pub head: Option<String>,
    pub head_tree: Option<String>,
    pub policy_dir: Option<PathBuf>,
    pub rename_map: Option<PathBuf>,
    pub max_fanout_files: usize,
    pub min_ast_nodes: usize,
    pub min_normalized_tokens: usize,
    pub base_scip: Option<PathBuf>,
    pub base_scip_shards: Vec<PathBuf>,
    pub head_scip: Option<PathBuf>,
    pub head_scip_shards: Vec<PathBuf>,
    pub no_ignore: bool,
    pub policy_approved: bool,
    pub suppression_approved: bool,
    pub sarif_out: Option<PathBuf>,
    pub ci_ephemeral: bool,
    pub offline: bool,
    pub skip_worktree_ignored_probe: bool,
    pub json: bool,
    pub heavy_inits: usize,
}

impl Default for CiCheckOptions {
    fn default() -> Self {
        Self {
            workspace: PathBuf::from("."),
            tier: 1,
            base: None,
            head: None,
            head_tree: None,
            policy_dir: None,
            rename_map: None,
            max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
            min_ast_nodes: DEFAULT_MIN_AST_NODES,
            min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
            base_scip: None,
            base_scip_shards: Vec::new(),
            head_scip: None,
            head_scip_shards: Vec::new(),
            no_ignore: true,
            policy_approved: false,
            suppression_approved: false,
            sarif_out: None,
            ci_ephemeral: false,
            offline: false,
            skip_worktree_ignored_probe: false,
            json: false,
            heavy_inits: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedSuppressionHit {
    pub file_path: String,
    pub added_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiCheckReport {
    pub status: String,
    pub exit_code: u8,
    pub tier: u8,
    pub effective_base: Option<String>,
    pub head_oid: Option<String>,
    pub head_is_tree: bool,
    pub policy_source: String,
    pub rules_loaded: usize,
    pub changed_files_count: usize,
    pub tampered_paths: Vec<String>,
    #[serde(default)]
    pub custom_tier2a_audit_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_warnings: Vec<String>,
    pub provisional_quarantine_warnings: Vec<String>,
    pub added_suppressions: Vec<AddedSuppressionHit>,
    pub tier1_blocking_violations: Vec<AstRuleViolation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tier1_advisory_violations: Vec<AstRuleViolation>,
    pub tier1_exempted_legacy_count: usize,
    pub tier1_short_wrapper_blocks: usize,
    pub moved_symbol_candidates: Vec<MovedSymbolCandidate>,
    pub route_files_evaluated: Vec<String>,
    pub skipped_unrelated_files: Vec<String>,
    pub tier2_blocking_violations: Vec<ScipAssertionViolation>,
    pub tier2_preexisting_count: usize,
    pub sarif_out_path: Option<String>,
    pub heavy_inits: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl CiCheckReport {
    fn empty_for_tier(tier: u8, heavy_inits: usize) -> Self {
        Self {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            tier,
            effective_base: None,
            head_oid: None,
            head_is_tree: false,
            policy_source: "none".to_string(),
            rules_loaded: 0,
            changed_files_count: 0,
            tampered_paths: Vec::new(),
            custom_tier2a_audit_paths: Vec::new(),
            policy_warnings: Vec::new(),
            provisional_quarantine_warnings: Vec::new(),
            added_suppressions: Vec::new(),
            tier1_blocking_violations: Vec::new(),
            tier1_advisory_violations: Vec::new(),
            tier1_exempted_legacy_count: 0,
            tier1_short_wrapper_blocks: 0,
            moved_symbol_candidates: Vec::new(),
            route_files_evaluated: Vec::new(),
            skipped_unrelated_files: Vec::new(),
            tier2_blocking_violations: Vec::new(),
            tier2_preexisting_count: 0,
            sarif_out_path: None,
            heavy_inits,
            error_symbol: None,
            error_message: None,
        }
    }

    fn fail_with(
        mut self,
        exit_code: u8,
        symbol: &str,
        message: impl Into<String>,
    ) -> Self {
        let msg = message.into();
        self.status = "failed".to_string();
        self.exit_code = exit_code;
        self.error_symbol = Some(symbol.to_string());
        self.error_message = Some(msg);
        self
    }
}

/// Execute the full stateless `cortex ci-check` pipeline (`Tier 1` or `Tier 2`).
pub fn execute_ci_check(opts: &CiCheckOptions) -> CiCheckReport {
    let mut report = CiCheckReport::empty_for_tier(opts.tier, opts.heavy_inits);

    if opts.tier != 1 && opts.tier != 2 {
        return report.fail_with(
            CORTEX_ERR_SHALLOW_REPO,
            CanonicalExitCode::ShallowRepoOrUsage.symbol(),
            format!("invalid --tier {} (expected 1 or 2)", opts.tier),
        );
    }

    if let Err(msg) = ensure_non_shallow_git_repo(&opts.workspace) {
        return report.fail_with(
            CORTEX_ERR_SHALLOW_REPO,
            CanonicalExitCode::ShallowRepoOrUsage.symbol(),
            msg,
        );
    }

    let endpoints = match resolve_git_endpoints(
        &opts.workspace,
        opts.base.as_deref(),
        opts.head.as_deref(),
        opts.head_tree.as_deref(),
    ) {
        Ok(ep) => ep,
        Err(msg) => {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                msg,
            );
        }
    };

    let explicit_rename_map = if let Some(ref rm_path) = opts.rename_map {
        match read_nofollow_utf8_file(rm_path, MAX_RENAME_MAP_BYTES) {
            Ok(raw_tsv) => match parse_git_rename_map_tsv(&raw_tsv) {
                Ok(parsed) => Some(parsed),
                Err(msg) => {
                    return report.fail_with(
                        CORTEX_ERR_SHALLOW_REPO,
                        CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                        format!("invalid `--rename-map` `{}`: {msg}", rm_path.display()),
                    );
                }
            },
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        }
    } else {
        None
    };

    let mut batch_reader = GitBatchBlobReader::new(&opts.workspace);

    let Some((effective_base, head_oid, head_is_tree)) = endpoints else {
        return execute_unborn_head_ci_check(opts, &mut batch_reader, report);
    };

    report.effective_base = Some(effective_base.clone());
    report.head_oid = Some(head_oid.clone());
    report.head_is_tree = head_is_tree;

    let (diff_entries, _rename_map) = match collect_diff_entries_and_renames(
        &opts.workspace,
        &effective_base,
        &head_oid,
        explicit_rename_map.as_ref(),
    ) {
        Ok(pair) => pair,
        Err((code, msg)) => {
            let effective_code = if code == POLICY_TAMPER_DETECTED && opts.policy_approved {
                CORTEX_ERR_SHALLOW_REPO
            } else {
                code
            };
            let sym = CanonicalExitCode::from_u8(effective_code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(effective_code, sym, msg);
        }
    };
    report.changed_files_count = diff_entries.len();

    // 1a. Validate `--policy-dir` (if provided) and load `base_policy_lock` FIRST (`ADR-0011` §3)
    //     so `RepoPathPolicy` governs tamper vs. custom Tier-2A audit classification and worktree probes!
    if let Some(pdir) = opts.policy_dir.as_deref()
        && let Err(msg) = verify_policy_dir_no_intermediate_symlink(pdir)
    {
        let code = if msg.contains("POLICY_TAMPER_DETECTED") {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        let sym = CanonicalExitCode::from_u8(code)
            .map(CanonicalExitCode::symbol)
            .unwrap_or("CI_ERROR");
        return report.fail_with(code, sym, msg);
    }

    let mut tampered: BTreeSet<String> = BTreeSet::new();
    let loaded_locks = load_diff_policy_locks(
        &mut batch_reader,
        &opts.workspace,
        &effective_base,
        &head_oid,
        opts.policy_dir.as_deref(),
        &mut tampered,
    );
    let base_repo_policy = match loaded_locks
        .base_policy_lock
        .as_ref()
        .map(|l| RepoPathPolicy::from_controls(&l.effective_controls))
        .transpose()
    {
        Ok(Some(p)) => p,
        Ok(None) => RepoPathPolicy::empty(),
        Err(msg) => {
            return report.fail_with(
                POLICY_TAMPER_DETECTED,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                msg,
            );
        }
    };

    // 1b. Collect touched paths across BOTH endpoints of renames/deletes/adds/modifies and classify
    //     under `base_repo_policy` (`HardTamper` vs `CustomTier2aAudit` vs `Allowed`).
    let mut touched_paths_for_tamper: BTreeSet<String> = BTreeSet::new();
    let mut changed_head_paths: BTreeSet<String> = BTreeSet::new();
    let mut changed_scip_paths: BTreeSet<String> = BTreeSet::new();
    for entry in &diff_entries {
        touched_paths_for_tamper.insert(entry.path.clone());
        changed_scip_paths.insert(entry.path.clone());
        if !matches!(entry.kind, DiffFileKind::Deleted) {
            changed_head_paths.insert(entry.path.clone());
        }
        if let DiffFileKind::Renamed { ref old_path } = entry.kind {
            touched_paths_for_tamper.insert(old_path.clone());
            changed_scip_paths.insert(old_path.clone());
        }
    }

    let mut custom_tier2a_audit: BTreeSet<String> = BTreeSet::new();
    for p in &touched_paths_for_tamper {
        match is_ci_protected_tamper_path_with_policy(p, &base_repo_policy) {
            CiPathClassification::HardTamper => {
                tampered.insert(p.clone());
            }
            CiPathClassification::CustomTier2aAudit => {
                custom_tier2a_audit.insert(p.clone());
            }
            CiPathClassification::Allowed => {}
        }
    }

    let mut gitignored_hard_hits: BTreeSet<String> = BTreeSet::new();
    if head_is_tree && !opts.skip_worktree_ignored_probe {
        let (hard_hits, audit_hits) = collect_gitignored_protected_paths_in_worktree_with_policy(
            &opts.workspace,
            &base_repo_policy,
        );
        gitignored_hard_hits.extend(hard_hits.iter().cloned());
        tampered.extend(hard_hits);
        custom_tier2a_audit.extend(audit_hits);
    }

    report.tampered_paths = tampered.into_iter().collect();
    report.custom_tier2a_audit_paths = custom_tier2a_audit.into_iter().collect();

    // 2. Check unapproved PR `.md` (`_cortex/decisions/*.md`, `docs/adr/*.md`) asserting
    //    `epistemic_status: HUMAN_VERIFIED` -> emit `PROVISIONAL` downgrade quarantine warning!
    if !opts.policy_approved {
        for head_path in &changed_head_paths {
            if is_pr_frontmatter_quarantine_md_path(head_path) {
                match batch_reader.inspect_blob(&head_oid, head_path, MAX_CI_SOURCE_BLOB_BYTES) {
                    GitTreeBlobOutcome::RegularUtf8(md_blob) => {
                        if markdown_asserts_human_verified(&md_blob) {
                            report.provisional_quarantine_warnings.push(format!(
                                "PROVISIONAL_QUARANTINE: External PR frontmatter `epistemic_status: HUMAN_VERIFIED` in `{head_path}` downgraded to `PROVISIONAL` quarantine"
                            ));
                        }
                    }
                    GitTreeBlobOutcome::Missing => {}
                    _ => {
                        report.provisional_quarantine_warnings.push(format!(
                            "PROVISIONAL_QUARANTINE: Non-regular or unscannable ADR/decision markdown `{head_path}` forced into `PROVISIONAL` quarantine"
                        ));
                    }
                }
            }
        }
    }

    // 2b. `H6` / `ADR-0011`: Enforce monotonic `PolicyControls` ratchet + 2-step `parent_controls_floor`
    //     defense, solo-vs-team quorum rules, working-tree constitution digest, and locked `required_axiom_ids`.
    let lock_input = ResolveDiffPolicyLockInput {
        workspace: &opts.workspace,
        effective_base: &effective_base,
        head_oid: &head_oid,
        head_is_tree,
        policy_approved: opts.policy_approved,
        policy_dir: opts.policy_dir.as_deref(),
    };
    let mut resolved_locks = match verify_and_resolve_effective_policy_lock(
        &mut batch_reader,
        &lock_input,
        loaded_locks,
        &mut report.tampered_paths,
    ) {
        Ok(resolved) => resolved,
        Err((code, sym, msg)) => return report.fail_with(code, sym, msg),
    };
    report.policy_warnings = std::mem::take(&mut resolved_locks.policy_warnings);
    let is_local_worktree_head_check =
        effective_base == head_oid && !head_is_tree && opts.policy_dir.is_none();

    let lc_input = adr_lifecycle::VerifyAdrLifecycleDiffInput {
        workspace: &opts.workspace,
        effective_base: &effective_base,
        head_oid: &head_oid,
        is_local_worktree_head_check,
        policy_dir: opts.policy_dir.as_deref(),
        base_lock: resolved_locks.base_policy_lock.as_ref(),
        touched_paths: &touched_paths_for_tamper,
        gitignored_hard_hits: &gitignored_hard_hits,
        now_iso: &crate::serve::monotonic_iso8601_utc(),
    };
    match adr_lifecycle::verify_adr_lifecycle_diff(&mut batch_reader, &lc_input) {
        Ok(lc_out) => {
            if lc_out.exempt_canonical_ledger {
                report
                    .tampered_paths
                    .retain(|p| p != cortex_core::adr_lifecycle::ADR_LIFECYCLE_LEDGER_REL_PATH);
            }
            report.policy_warnings.extend(lc_out.policy_warnings);
        }
        Err((code, msg)) => {
            return report.fail_with(
                code,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                msg,
            );
        }
    }

    if !report.tampered_paths.is_empty() && !opts.policy_approved {
        let joined = report.tampered_paths.join(", ");
        return report.fail_with(
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            format!(
                "POLICY_TAMPER_DETECTED: Protected policy/workflow/plugin/sandbox/.env paths modified without `--policy-approved`: [{joined}]"
            ),
        );
    }

    // 3. Enforce `+`-line inline suppression comment diff gate (`EXIT 79` unless `--suppression-approved`).
    match scan_added_suppression_lines(&opts.workspace, &effective_base, &head_oid) {
        Ok(hits) => {
            report.added_suppressions = hits;
        }
        Err((code, msg)) => {
            let effective_code = if code == POLICY_TAMPER_DETECTED && opts.policy_approved {
                CORTEX_ERR_SHALLOW_REPO
            } else {
                code
            };
            let sym = CanonicalExitCode::from_u8(effective_code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(effective_code, sym, msg);
        }
    }

    let lock_forbids_suppressions = resolved_locks
        .effective_policy_lock
        .as_ref()
        .is_some_and(|lock| !lock.effective_controls.allow_inline_suppressions);
    if !report.added_suppressions.is_empty()
        && (!opts.suppression_approved || lock_forbids_suppressions)
    {
        let preview: Vec<String> = report
            .added_suppressions
            .iter()
            .take(5)
            .map(|h| format!("{}: +{}", h.file_path, h.added_line))
            .collect();
        let detail = if lock_forbids_suppressions && opts.suppression_approved {
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: policy.lock.json sets `allow_inline_suppressions: false`, rejecting `--suppression-approved` bypass on: [{}]",
                preview.join("; ")
            )
        } else {
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: Newly added inline suppression comment(s) detected in diff without `--suppression-approved`: [{}]",
                preview.join("; ")
            )
        };
        return report.fail_with(
            SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            CanonicalExitCode::SuppressionBypassRequiresApproval.symbol(),
            detail,
        );
    }

    // 4. Execute `Tier 1` or `Tier 2` policy evaluation + SARIF `2.1.0` generation.
    if opts.tier == 1 {
        let (mut ast_rules, policy_src) = match load_tier1_ast_policies(
            &mut batch_reader,
            Some(&effective_base),
            opts.policy_dir.as_deref(),
        ) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
        report.policy_source = policy_src;
        report.rules_loaded = ast_rules.len();

        // Enforce locked `rule_severities` against BOTH Tier 1 AST and Tier 2 SCIP rules (`ADR-0003`, `M3`).
        if !opts.policy_approved
            && let Err((code, msg)) = validate_diff_rule_severities(
                &mut batch_reader,
                opts,
                &effective_base,
                is_local_worktree_head_check,
                &resolved_locks,
                PreloadedDiffRules::Tier1(&ast_rules),
            )
        {
            let sym = CanonicalExitCode::from_u8(code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(code, sym, msg);
        }
        apply_locked_ast_rule_severities(
            &mut ast_rules,
            resolved_locks.effective_policy_lock.as_ref(),
        );

        let (tier1_files, unscannable_violations) = build_tier1_changed_files_strict(
            &mut batch_reader,
            &effective_base,
            &head_oid,
            &diff_entries,
        );
        let mut diff_cfg = Tier1AstDiffConfig {
            min_ast_nodes: opts.min_ast_nodes.max(1),
            min_normalized_tokens: opts.min_normalized_tokens.max(1),
            max_fanout_files: opts.max_fanout_files.max(1),
            min_rename_jaccard: MIN_RENAME_JACCARD,
            collect_moved_symbols_when_clean: false,
        };
        if let Some(ref lock) = resolved_locks.effective_policy_lock {
            let ec = &lock.effective_controls;
            diff_cfg.min_ast_nodes = diff_cfg.min_ast_nodes.max(ec.min_ast_nodes).max(1);
            diff_cfg.min_normalized_tokens = diff_cfg
                .min_normalized_tokens
                .max(ec.min_normalized_tokens)
                .max(1);
            diff_cfg.max_fanout_files = diff_cfg
                .max_fanout_files
                .min(ec.max_fanout_files.max(1))
                .max(1);
        }

        let mut tier1_out = reconcile_tier1_ast_diff_parallel(&tier1_files, &ast_rules, &diff_cfg);
        tier1_out.blocking_violations.extend(unscannable_violations);
        if tier1_out.fanout_limit_reached {
            let anchor_file = tier1_out
                .route_files_evaluated
                .last()
                .cloned()
                .unwrap_or_else(|| "<route-fanout>".to_string());
            tier1_out.blocking_violations.push(AstRuleViolation {
                rule_id: "ROUTE_FANOUT_LIMIT_EXCEEDED".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "Route-guard AST fanout cap exceeded (evaluated {} of max {} route file(s)); failing closed so uninspected route modules cannot bypass auth-guard checks",
                    tier1_out.route_files_evaluated.len(),
                    diff_cfg.max_fanout_files
                ),
                file_path: anchor_file,
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 1,
                matched_snippet: format!("max_fanout_files={}", diff_cfg.max_fanout_files),
                enclosing_function: None,
            });
        }

        report.tier1_exempted_legacy_count = tier1_out.exempted_legacy_violations.len();
        report.tier1_short_wrapper_blocks = tier1_out.short_wrapper_blocks;
        report.moved_symbol_candidates = tier1_out.moved_symbol_candidates;
        report.route_files_evaluated = tier1_out.route_files_evaluated;
        report.skipped_unrelated_files = tier1_out.skipped_unrelated_route_files;
        let (blocking, advisory) = partition_tier1_violations(tier1_out.blocking_violations);
        report.tier1_blocking_violations = blocking;
        report.tier1_advisory_violations = advisory;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_violations = combine_tier1_sarif_violations(
                &report.tier1_blocking_violations,
                &report.tier1_advisory_violations,
            );
            let rule_meta = collect_tier1_sarif_rule_metadata(&ast_rules);
            let sarif_log = build_combined_sarif_log_with_metadata(
                "cortex-ci-tier1",
                &sarif_violations,
                &[],
                &[],
                &report.custom_tier2a_audit_paths,
                &rule_meta,
            );
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &opts.workspace, &sarif_log) {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
            report.sarif_out_path = Some(sarif_path.display().to_string());
        }

        if !report.tier1_blocking_violations.is_empty() {
            let count = report.tier1_blocking_violations.len();
            return report.fail_with(
                EXIT_CI_VIOLATION,
                "TIER1_AST_POLICY_VIOLATION",
                format!("Tier 1 AST & route-guard gate blocked {count} violation(s)"),
            );
        }
    } else {
        let Some(ref head_scip_path) = opts.head_scip else {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
            );
        };

        let (mut scip_rules, policy_src) = match load_tier2_scip_policies(
            &mut batch_reader,
            Some(&effective_base),
            opts.policy_dir.as_deref(),
        ) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
        report.policy_source = policy_src;
        report.rules_loaded = scip_rules.len();

        // Enforce locked `rule_severities` across Tier 1 + Tier 2 rules and apply locked floors
        // to Tier 2 SCIP rules/findings (`ADR-0003`, `M3`).
        if !opts.policy_approved
            && let Err((code, msg)) = validate_diff_rule_severities(
                &mut batch_reader,
                opts,
                &effective_base,
                is_local_worktree_head_check,
                &resolved_locks,
                PreloadedDiffRules::Tier2(&scip_rules),
            )
        {
            let sym = CanonicalExitCode::from_u8(code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(code, sym, msg);
        }
        apply_locked_scip_rule_severities(
            &mut scip_rules,
            resolved_locks.effective_policy_lock.as_ref(),
        );

        let has_base_scip = opts.base_scip.is_some();
        let (base_graph_opt, base_sources) =
            if let Some(ref base_scip_path) = opts.base_scip {
                let base_graph =
                    match load_scip_graphs_merged_checked(base_scip_path, &opts.base_scip_shards) {
                        Ok(g) => g,
                        Err((code, msg)) => {
                            let sym = CanonicalExitCode::from_u8(code)
                                .map(CanonicalExitCode::symbol)
                                .unwrap_or("CI_ERROR");
                            return report.fail_with(code, sym, msg);
                        }
                    };
                let base_sources = match collect_entrypoint_git_sources(
                    &mut batch_reader,
                    &effective_base,
                    &scip_rules,
                    &base_graph,
                    None,
                ) {
                    Ok(m) => m,
                    Err((code, msg)) => {
                        let sym = CanonicalExitCode::from_u8(code)
                            .map(CanonicalExitCode::symbol)
                            .unwrap_or("CI_ERROR");
                        return report.fail_with(code, sym, msg);
                    }
                };
                (Some(base_graph), base_sources)
            } else {
                (None, BTreeMap::new())
            };

        let head_graph =
            match load_scip_graphs_merged_checked(head_scip_path, &opts.head_scip_shards) {
                Ok(g) => g,
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            };

        let head_sources = match collect_entrypoint_git_sources(
            &mut batch_reader,
            &head_oid,
            &scip_rules,
            &head_graph,
            Some(&changed_head_paths),
        ) {
            Ok(m) => m,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("TIER2_SCIP_PATH_VIOLATION");
                return report.fail_with(code, sym, msg);
            }
        };

        // `H17`: Include `DiffFileKind::Deleted` & renamed old paths and pass `base_graph_opt` so
        // callers of deleted security guards remain in the reverse diff-cone.
        let changed_filter = (!changed_scip_paths.is_empty()).then_some(&changed_scip_paths);
        let scip_report = evaluate_scip_assertions_diff_with_changed_files(
            &scip_rules,
            base_graph_opt.as_ref(),
            &head_graph,
            &base_sources,
            &head_sources,
            changed_filter,
        );
        report.tier2_preexisting_count = scip_report.base_preexisting_count;

        let blocking_scip: Vec<ScipAssertionViolation> = if has_base_scip {
            scip_report
                .head_violations
                .into_iter()
                .filter(|v| severity_rank_fail_closed(&v.severity) >= 3 && v.is_new_in_head)
                .collect()
        } else {
            scip_report
                .head_violations
                .into_iter()
                .filter(|v| severity_rank_fail_closed(&v.severity) >= 3)
                .collect()
        };
        report.tier2_blocking_violations = blocking_scip;

        if let Some(ref sarif_path) = opts.sarif_out {
            let rule_meta = collect_tier2_sarif_rule_metadata(&scip_rules);
            let sarif_log = build_combined_sarif_log_with_metadata(
                "cortex-ci-tier2",
                &[],
                &[],
                &report.tier2_blocking_violations,
                &report.custom_tier2a_audit_paths,
                &rule_meta,
            );
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &opts.workspace, &sarif_log) {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
            report.sarif_out_path = Some(sarif_path.display().to_string());
        }

        if !report.tier2_blocking_violations.is_empty() {
            let count = report.tier2_blocking_violations.len();
            return report.fail_with(
                EXIT_CI_VIOLATION,
                "TIER2_SCIP_PATH_VIOLATION",
                format!("Tier 2 SCIP path assertion gate blocked {count} violation(s)"),
            );
        }
    }

    report
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
    };
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn ci_check_enforces_policy_lock_policy_dir_fail_closed_and_route_fanout_limit() {
        static SEQ: AtomicU64 = AtomicU64::new(100);
        let dir = std::env::temp_dir().join(format!(
            "cortex-ci-b1-hardening-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules/security")).unwrap();

        let run_git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "ci-test@cortex.local"]);
        run_git(&["config", "user.name", "CI Test"]);

        fs::write(
            dir.join(".cortex/rules/security/ban-todo.yml"),
            "id: ban-todo\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls.max_fanout_files = 1;
        controls.rule_severities.clear();
        controls.rule_severities.insert("ban-todo".to_string(), "block".to_string());
        controls.required_axiom_ids = ["AX-001", "AX-002", "AX-003"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let lock = compute_policy_lock(&dir, &controls, &["repo:strict".to_string()])
            .expect("compute policy lock");
        write_policy_lock_nofollow(&dir, &lock).unwrap();

        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "base-with-lock"]);
        let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

        // 1. Deleting `policy.lock.json` in HEAD -> EXIT 78 with `policy.lock.json` in `tampered_paths`.
        fs::remove_file(dir.join("policy.lock.json")).unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "delete-lock"]);
        let del_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();
        let del_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(del_oid),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(del_rep.exit_code, POLICY_TAMPER_DETECTED);
        assert!(del_rep.tampered_paths.iter().any(|p| p == "policy.lock.json"));

        // 2. Stricter `policy.lock.json` `max_fanout_files = 1` overrides CLI `200` and blocks with `ROUTE_FANOUT_LIMIT_EXCEEDED`.
        run_git(&["checkout", "-q", "--force", &base_oid]);
        fs::write(dir.join("src/a_routes.ts"), "router.post('/a', requireAuth, handleA);\n").unwrap();
        fs::write(dir.join("src/b_routes.ts"), "router.post('/b', requireAuth, handleB);\n").unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "two-routes"]);
        let routes_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();
        let fanout_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(routes_oid),
            max_fanout_files: 200,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(fanout_rep.exit_code, EXIT_CI_VIOLATION);
        assert!(
            fanout_rep
                .tier1_blocking_violations
                .iter()
                .any(|v| v.rule_id == "ROUTE_FANOUT_LIMIT_EXCEEDED"),
            "expected ROUTE_FANOUT_LIMIT_EXCEEDED, got: {:?}",
            fanout_rep.tier1_blocking_violations
        );

        // 3. Nonexistent explicit `--policy-dir` fails closed (EXIT 64).
        let missing_pdir_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(base_oid.clone()),
            policy_dir: Some(dir.join("no-such-policy-dir")),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(missing_pdir_rep.exit_code, CORTEX_ERR_SHALLOW_REPO);

        // 4. Explicit `--policy-dir` recursively loads `.cortex/rules/security/ban-todo.yml`.
        run_git(&["checkout", "-q", "--force", &base_oid]);
        fs::write(dir.join("src/lib.rs"), "pub fn bad() { todo!() }\n").unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "add-todo"]);
        let todo_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();
        let nested_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid),
            head: Some(todo_oid),
            policy_dir: Some(dir.join(".cortex/rules")),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(nested_rep.exit_code, EXIT_CI_VIOLATION);
        assert_eq!(nested_rep.rules_loaded, 1);
        assert!(nested_rep.tier1_blocking_violations.iter().any(|v| v.rule_id == "ban-todo"));

        // 5. SSOT delegation catches nested `_genesis`, traversal-before-scratch, and APFS case variants.
        assert!(is_ci_protected_tamper_path("docs/_genesis/maintainers.toml"));
        assert!(is_ci_protected_tamper_path(".cortex-ci-tmp/../.agents/hooks.json"));
        assert!(is_ci_protected_tamper_path("policy.lock.json"));
        assert!(is_ci_protected_tamper_path("POLICY.LOCK.JSON"));
        assert!(is_pr_frontmatter_quarantine_md_path("Docs/ADR/001.MD"));

        let _ = fs::remove_dir_all(&dir);
    }

    fn gen_ed25519_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        let _ = fs::remove_file(&kp);
        let _ = fs::remove_file(kp.with_extension("pub"));
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pubkey)
    }

    #[test]
    fn h6_policy_ratchet_downgrade_rejected_unless_quorum_signed_and_base_constitution_enforced() {
        static SEQ: AtomicU64 = AtomicU64::new(200);
        let base_tmp = std::env::temp_dir().join(format!(
            "cortex-ci-h6-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base_tmp);
        let dir = base_tmp.join("repo");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("_genesis")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();

        let (k1, pub1) = gen_ed25519_key(&base_tmp, "alice");
        let (k2, pub2) = gen_ed25519_key(&base_tmp, "bob");
        fs::write(
            dir.join("_genesis/maintainers.toml"),
            format!(
                "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
                 [[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{pub1}\"\n\n\
                 [[maintainers]]\nid = \"bob\"\nrole = \"architect\"\npubkey = \"{pub2}\"\n"
            ),
        )
        .unwrap();
        let c = cortex_core::build_constitution_from_template(
            PolicyTemplateKind::Strict,
            Some("h6-test"),
        );
        c.write_to_workspace_nofollow(&dir).unwrap();
        fs::write(
            dir.join(".cortex/rules/ban-todo.yml"),
            "id: ban-todo\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let run_git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "ci@cortex.local"]);
        run_git(&["config", "user.name", "CI"]);

        let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        strict_controls.max_fanout_files = 5;
        strict_controls.quorum_one_way_door = 2;
        strict_controls.rule_severities.clear();
        strict_controls
            .rule_severities
            .insert("ban-todo".to_string(), "block".to_string());
        let base_lock = compute_policy_lock(&dir, &strict_controls, &["repo:strict".to_string()])
            .expect("base lock");
        write_policy_lock_nofollow(&dir, &base_lock).unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "base"]);
        let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

        // 1. Unsigned working-tree downgrade of `max_fanout_files` (5 -> 100) -> EXIT 78 POLICY_RATCHET_DOWNGRADE,
        //    even when `--policy-approved` is passed!
        let mut weaker = strict_controls.clone();
        weaker.max_fanout_files = 100;
        let weaker_lock = compute_policy_lock(&dir, &weaker, &["repo:weaker".to_string()])
            .expect("weaker lock");
        write_policy_lock_nofollow(&dir, &weaker_lock).unwrap();

        let dg_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(base_oid.clone()),
            policy_approved: true,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(dg_rep.exit_code, POLICY_TAMPER_DETECTED, "{dg_rep:?}");
        assert_eq!(
            dg_rep.error_symbol.as_deref(),
            Some("POLICY_RATCHET_DOWNGRADE")
        );

        // 2. Backed by verified 2-of-2 maintainer quorum signatures in `policy.lock.json.sigs` -> permitted!
        let payload = policy_ratchet_quorum_payload(&base_lock, &weaker_lock);
        let sig1 = crate::commands::governance::sig_verify::sign_sshsig_in_namespace_for_test(
            &k1,
            POLICY_RATCHET_SSHSIG_NAMESPACE,
            &payload,
        )
        .expect("sig1");
        let sig2 = crate::commands::governance::sig_verify::sign_sshsig_in_namespace_for_test(
            &k2,
            POLICY_RATCHET_SSHSIG_NAMESPACE,
            &payload,
        )
        .expect("sig2");
        fs::write(dir.join("policy.lock.json.sigs"), format!("{sig1}\n{sig2}\n")).unwrap();
        let signed_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(base_oid.clone()),
            policy_approved: true,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(signed_rep.exit_code, EXIT_OK, "quorum-signed downgrade should pass: {signed_rep:?}");
        let _ = fs::remove_file(dir.join("policy.lock.json.sigs"));

        // 3. Unsigned dirty worktree mutates `_genesis/constitution.yaml` and re-seals `policy.lock.json`
        //    with identical controls: must prefer `base_policy_lock` and reject constitution digest drift!
        let mut tampered_c = c.clone();
        tampered_c.axioms[0].statement = "Tampered axiom statement".to_string();
        tampered_c.write_to_workspace_nofollow(&dir).unwrap();
        let resealed = compute_policy_lock(&dir, &strict_controls, &["repo:strict".to_string()])
            .expect("reseal");
        write_policy_lock_nofollow(&dir, &resealed).unwrap();
        let const_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(base_oid),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(const_rep.exit_code, POLICY_TAMPER_DETECTED, "{const_rep:?}");
        assert!(
            const_rep
                .tampered_paths
                .iter()
                .any(|p| p == "_genesis/constitution.yaml"),
            "expected _genesis/constitution.yaml tamper: {:?}",
            const_rep.tampered_paths
        );

        let _ = fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn m3_tier1_accepts_tier2_rule_ids_and_stop_gate_enforces_locked_axioms_and_severities() {
        static SEQ: AtomicU64 = AtomicU64::new(300);
        let dir = std::env::temp_dir().join(format!(
            "cortex-ci-m3-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();

        let run_git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "ci@cortex.local"]);
        run_git(&["config", "user.name", "CI"]);

        let c = cortex_core::build_constitution_from_template(
            PolicyTemplateKind::Balanced,
            Some("m3-test"),
        );
        c.write_to_workspace_nofollow(&dir).unwrap();
        fs::write(
            dir.join(".cortex/rules/ban-todo.yml"),
            "id: ban-todo\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        fs::write(
            dir.join(".cortex/rules/scip-auth.yml"),
            "id: scip-auth-reach\ntype: scip_path_assertion\nseverity: block\nentrypoints:\n  - file_glob: \"src/routes/**\"\nmust_reach_any:\n  - symbol_glob: \"*require_auth*\"\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.rule_severities.clear();
        controls
            .rule_severities
            .insert("ban-todo".to_string(), "block".to_string());
        controls
            .rule_severities
            .insert("scip-auth-reach".to_string(), "block".to_string());
        let lock = compute_policy_lock(&dir, &controls, &[]).expect("lock");
        write_policy_lock_nofollow(&dir, &lock).unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "base"]);
        let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();
        let tree_oid = run_git(&["rev-parse", "HEAD^{tree}"]).trim().to_string();

        // 1. Tier 1 accepts valid Tier-2 rule ID in `rule_severities`!
        let rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 1,
            base: Some(base_oid.clone()),
            head: Some(base_oid.clone()),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(rep.exit_code, EXIT_OK, "Tier 1 must accept valid Tier-2 rule ID: {rep:?}");

        // 2. `stop_gate` (`evaluate_tier1_snapshot_ast_diff`) accepts both Tier 1 + Tier 2 locked rules!
        evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &tree_oid)
            .expect("stop_gate passes with valid locked axioms and Tier1+Tier2 rules");

        // 3. `stop_gate` rejects missing required axiom locked in `policy.lock.json`!
        let mut missing_ax_controls = controls.clone();
        missing_ax_controls
            .required_axiom_ids
            .insert("AX-999-MISSING".to_string());
        let bad_ax_lock = compute_policy_lock(&dir, &missing_ax_controls, &[]).expect("bad ax lock");
        write_policy_lock_nofollow(&dir, &bad_ax_lock).unwrap();
        let ax_err = evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &tree_oid)
            .expect_err("stop_gate must reject missing required axiom");
        assert!(ax_err.contains("POLICY_TAMPER_DETECTED"), "{ax_err}");

        // 4. `stop_gate` rejects missing locked rule in `rule_severities`!
        let mut missing_rule_controls = controls;
        missing_rule_controls
            .rule_severities
            .insert("nonexistent-locked-rule".to_string(), "block".to_string());
        let bad_rule_lock =
            compute_policy_lock(&dir, &missing_rule_controls, &[]).expect("bad rule lock");
        write_policy_lock_nofollow(&dir, &bad_rule_lock).unwrap();
        let rule_err = evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &tree_oid)
            .expect_err("stop_gate must reject missing locked rule");
        assert!(rule_err.contains("POLICY_TAMPER_DETECTED"), "{rule_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn l14_unborn_head_scans_staged_and_worktree_files_for_ast_and_suppressions() {
        static SEQ: AtomicU64 = AtomicU64::new(400);
        let dir = std::env::temp_dir().join(format!(
            "cortex-ci-l14-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        fs::write(
            dir.join(".cortex/rules/ban-todo.yml"),
            "id: ban-todo\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn bad() { todo!() }\n").unwrap();
        run_git(&["add", "src/lib.rs"]);

        // 1. Unborn HEAD MUST catch AST violation in staged/working-tree file instead of exiting 0!
        let ast_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 1,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(ast_rep.exit_code, EXIT_CI_VIOLATION, "{ast_rep:?}");
        assert!(
            ast_rep
                .tier1_blocking_violations
                .iter()
                .any(|v| v.rule_id == "ban-todo"),
            "expected ban-todo violation on unborn HEAD: {:?}",
            ast_rep.tier1_blocking_violations
        );

        // 2. Unborn HEAD MUST catch inline suppression comments (`EXIT 79`)!
        let suppression_comment = format!("// {}-ignore\npub fn ok() {{}}\n", "cortex");
        fs::write(dir.join("src/lib.rs"), suppression_comment).unwrap();
        let supp_rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 1,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(
            supp_rep.exit_code, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            "{supp_rep:?}"
        );
        assert!(!supp_rep.added_suppressions.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h17_tier2_ci_check_does_not_flag_preexisting_violations_on_modified_files() {
        static SEQ: AtomicU64 = AtomicU64::new(500);
        let dir = std::env::temp_dir().join(format!(
            "cortex-ci-h17-t2-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/api")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();

        let run_git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "ci@cortex.local"]);
        run_git(&["config", "user.name", "CI"]);

        fs::write(
            dir.join(".cortex/rules/t2-auth.yml"),
            "id: H17-T2-AUTH\ntype: scip_path_assertion\nseverity: block\nentrypoints:\n  - file_glob: \"src/api/**\"\nmust_reach_any:\n  - symbol_glob: \"*::requireAuth*\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/api/routes.ts"),
            "export function legacyHandler() { return createOrder(); }\n",
        )
        .unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "base"]);
        let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

        // Modify `src/api/routes.ts` (so it IS in `changed_head_paths`), keeping the same pre-existing violation!
        fs::write(
            dir.join("src/api/routes.ts"),
            "// benign comment edit\nexport function legacyHandler() { return createOrder(); }\n",
        )
        .unwrap();
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "head-comment-edit"]);
        let head_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

        let preexisting_scip_json = r#"{
          "documents": [
            {
              "relative_path": "src/api/routes.ts",
              "language": "TypeScript",
              "symbols": [
                {
                  "symbol": "ts . app 1.0 `routes.ts`/legacyHandler().",
                  "kind": "Function",
                  "display_name": "legacyHandler",
                  "relationships": [
                    {
                      "dst_symbol": "ts . app 1.0 `orders.ts`/createOrder().",
                      "dst_file_path": "src/orders.ts",
                      "rel_kind": "CALLS"
                    }
                  ]
                }
              ],
              "occurrences": []
            }
          ]
        }"#;
        let base_scip = dir.join("base.scip.json");
        let head_scip = dir.join("head.scip.json");
        fs::write(&base_scip, preexisting_scip_json).unwrap();
        fs::write(&head_scip, preexisting_scip_json).unwrap();

        let rep = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 2,
            base: Some(base_oid.clone()),
            head: Some(head_oid.clone()),
            base_scip: Some(base_scip.clone()),
            head_scip: Some(head_scip),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(
            rep.exit_code, EXIT_OK,
            "pre-existing Tier-2 violation (is_new_in_head=false) on modified file must NOT block: {rep:?}"
        );
        assert!(rep.tier2_blocking_violations.is_empty());
        assert_eq!(rep.tier2_preexisting_count, 1);

        // Adding a brand-new unguarded entrypoint in HEAD MUST still block (`is_new_in_head=true`).
        let new_violation_scip_json = r#"{
          "documents": [
            {
              "relative_path": "src/api/routes.ts",
              "language": "TypeScript",
              "symbols": [
                {
                  "symbol": "ts . app 1.0 `routes.ts`/legacyHandler().",
                  "kind": "Function",
                  "display_name": "legacyHandler",
                  "relationships": [
                    {
                      "dst_symbol": "ts . app 1.0 `orders.ts`/createOrder().",
                      "dst_file_path": "src/orders.ts",
                      "rel_kind": "CALLS"
                    }
                  ]
                },
                {
                  "symbol": "ts . app 1.0 `routes.ts`/newHandler().",
                  "kind": "Function",
                  "display_name": "newHandler",
                  "relationships": [
                    {
                      "dst_symbol": "ts . app 1.0 `orders.ts`/createOrder().",
                      "dst_file_path": "src/orders.ts",
                      "rel_kind": "CALLS"
                    }
                  ]
                }
              ],
              "occurrences": []
            }
          ]
        }"#;
        let head_scip_new = dir.join("head_new.scip.json");
        fs::write(&head_scip_new, new_violation_scip_json).unwrap();
        let rep_new = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 2,
            base: Some(base_oid),
            head: Some(head_oid),
            base_scip: Some(base_scip),
            head_scip: Some(head_scip_new),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(rep_new.exit_code, EXIT_CI_VIOLATION, "{rep_new:?}");
        assert_eq!(rep_new.tier2_blocking_violations.len(), 1);
        assert_eq!(
            rep_new.tier2_blocking_violations[0].entrypoint_symbol,
            "newHandler"
        );
        assert_eq!(rep_new.tier2_preexisting_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave6_l14_unborn_head_allows_env_example_and_catches_multiline_block_suppression() {
        let dir = std::env::temp_dir().join(format!("cx-ci-l14-unborn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let git_ok = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&dir)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git_ok(&["init", "-q"]);

        // Benign `.env.example` on unborn HEAD MUST NOT trigger POLICY_TAMPER_DETECTED!
        fs::write(dir.join(".env.example"), "API_URL=http://localhost:8080\n").unwrap();
        fs::write(dir.join("src/ok.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
        git_ok(&["add", ".env.example", "src/ok.rs"]);

        let rep_ok = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 1,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(
            rep_ok.exit_code, EXIT_OK,
            "L14: benign .env.example on unborn HEAD must pass: {rep_ok:?}"
        );

        // Multiline block-comment suppression on unborn HEAD MUST fail EXIT 79!
        let sup_tok = concat!("cortex", "-ignore");
        fs::write(
            dir.join("src/bad.rs"),
            format!("/*\n * bypass {sup_tok}\n */\npub fn bad() {{}}\n"),
        )
        .unwrap();
        git_ok(&["add", "src/bad.rs"]);
        let rep_sup = execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 1,
            skip_worktree_ignored_probe: true,
            ..Default::default()
        });
        assert_eq!(
            rep_sup.exit_code, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            "L14: multiline block-comment suppression on unborn HEAD must exit 79: {rep_sup:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
