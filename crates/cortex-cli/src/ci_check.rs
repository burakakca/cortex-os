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

pub mod git_batch;
pub mod protected;
pub mod tier1;
pub mod tier2;

#[cfg(test)]
mod tests;

pub use git_batch::{GitBatchBlobReader, GitTreeBlobOutcome, GitTreeEntryMeta};
pub use protected::{
    is_ci_protected_tamper_path, is_markdown_prose_path, is_pr_frontmatter_quarantine_md_path,
    markdown_asserts_human_verified,
};
pub use tier1::evaluate_tier1_snapshot_ast_diff;
pub use tier2::load_scip_graph_checked_with_limit;

use crate::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK,
    POLICY_TAMPER_DETECTED, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_core::{
    AstRuleViolation, DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES,
    DEFAULT_MIN_NORMALIZED_TOKENS, MAX_POLICY_LOCK_BYTES, MIN_RENAME_JACCARD,
    MovedSymbolCandidate, POLICY_LOCK_FILENAME, PolicyLockfile, ScipAssertionViolation,
    ScipAssertionViolationKind, Tier1AstDiffConfig, build_tier1_sarif_log, build_tier2_sarif_log,
    evaluate_scip_assertions_diff_with_changed_files, evaluate_scip_assertions_single_graph,
    parse_git_rename_map_tsv, verify_policy_lock_nofollow,
};
use git_batch::{
    DiffFileKind, collect_diff_entries_and_renames, ensure_non_shallow_git_repo,
    resolve_git_endpoints,
};
use protected::{
    collect_gitignored_protected_paths_in_worktree, read_nofollow_utf8_file,
    scan_added_suppression_lines, verify_policy_dir_no_intermediate_symlink, write_sarif_checked,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use tier1::{
    build_tier1_changed_files_strict, load_tier1_ast_policies, reconcile_tier1_ast_diff_parallel,
};
use tier2::{
    collect_entrypoint_git_sources, load_scip_graphs_merged_checked, load_tier2_scip_policies,
};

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
    pub provisional_quarantine_warnings: Vec<String>,
    pub added_suppressions: Vec<AddedSuppressionHit>,
    pub tier1_blocking_violations: Vec<AstRuleViolation>,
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
            provisional_quarantine_warnings: Vec::new(),
            added_suppressions: Vec::new(),
            tier1_blocking_violations: Vec::new(),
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
        // Enforce `policy.lock.json` integrity and required axioms even on unborn `HEAD` (`ADR-0003`).
        let unborn_lock = match verify_policy_lock_nofollow(&opts.workspace) {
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
        if let Some(ref lock) = unborn_lock
            && !opts.policy_approved
        {
            match cortex_core::Constitution::load_from_workspace(&opts.workspace) {
                Ok((c, _)) => {
                    let ax_errs = cortex_core::check_required_axioms(&lock.effective_controls, &c);
                    if !ax_errs.is_empty() {
                        return report.fail_with(
                            POLICY_TAMPER_DETECTED,
                            CanonicalExitCode::PolicyTamperDetected.symbol(),
                            format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
                        );
                    }
                }
                Err(e) => {
                    return report.fail_with(
                        POLICY_TAMPER_DETECTED,
                        CanonicalExitCode::PolicyTamperDetected.symbol(),
                        format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"),
                    );
                }
            }
        }
        if opts.tier == 1 {
            match load_tier1_ast_policies(&mut batch_reader, None, opts.policy_dir.as_deref()) {
                Ok((rules, src)) => {
                    if let Some(ref lock) = unborn_lock
                        && !opts.policy_approved
                    {
                        let mut loaded_sevs = std::collections::BTreeMap::new();
                        for r in &rules {
                            loaded_sevs.insert(r.id.clone(), r.severity.clone());
                        }
                        let sev_errs = cortex_core::check_rule_severities(
                            &lock.effective_controls,
                            &loaded_sevs,
                        );
                        if !sev_errs.is_empty() {
                            return report.fail_with(
                                POLICY_TAMPER_DETECTED,
                                CanonicalExitCode::PolicyTamperDetected.symbol(),
                                format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
                            );
                        }
                    }
                    report.policy_source = src;
                    report.rules_loaded = rules.len();
                }
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            }
            if let Some(ref sarif_path) = opts.sarif_out {
                let log = build_tier1_sarif_log("cortex-ci-tier1", &[], &[]);
                if let Err((code, msg)) = write_sarif_checked(sarif_path, &log) {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
                report.sarif_out_path = Some(sarif_path.display().to_string());
            }
            return report;
        } else {
            if let Some(ref policy_dir) = opts.policy_dir
                && let Err(msg) = verify_policy_dir_no_intermediate_symlink(policy_dir)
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
            if opts.head_scip.is_none() {
                return report.fail_with(
                    CORTEX_ERR_SHALLOW_REPO,
                    CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                    "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
                );
            }
        }
        return report;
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

    // 1. Collect touched paths across BOTH endpoints of renames/deletes/adds/modifies and check
    //    protected governance/plugin/5-harness/workflow/sandbox/toolchain/`.env*` tamper patterns!
    let mut touched_paths_for_tamper: BTreeSet<String> = BTreeSet::new();
    let mut changed_head_paths: BTreeSet<String> = BTreeSet::new();
    for entry in &diff_entries {
        touched_paths_for_tamper.insert(entry.path.clone());
        if !matches!(entry.kind, DiffFileKind::Deleted) {
            changed_head_paths.insert(entry.path.clone());
        }
        if let DiffFileKind::Renamed { ref old_path } = entry.kind {
            touched_paths_for_tamper.insert(old_path.clone());
        }
    }

    let mut tampered: BTreeSet<String> = touched_paths_for_tamper
        .iter()
        .filter(|p| is_ci_protected_tamper_path(p))
        .cloned()
        .collect();

    if head_is_tree && !opts.skip_worktree_ignored_probe {
        for ignored_hit in collect_gitignored_protected_paths_in_worktree(&opts.workspace) {
            tampered.insert(ignored_hit);
        }
    }

    // 1b. Verify `policy.lock.json` presence/immutability against `effective_base` (fail closed if
    //     deleted or tampered in HEAD or working tree) and load verified `effective_controls` (`#24`, `#33`, `ADR-0003`).
    let mut base_had_policy_lock = false;
    let mut base_policy_lock: Option<PolicyLockfile> = None;
    let mut base_lock_err: Option<String> = None;
    match batch_reader.inspect_blob(&effective_base, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(base_lock_raw) => {
            base_had_policy_lock = true;
            match cortex_core::verify_policy_lock_str_canonical(&base_lock_raw) {
                Ok(verified) => base_policy_lock = Some(verified),
                Err(msg) => {
                    tampered.insert(POLICY_LOCK_FILENAME.to_string());
                    base_lock_err = Some(msg);
                }
            }
            match batch_reader.inspect_blob(&head_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
                GitTreeBlobOutcome::RegularUtf8(head_lock_raw) if head_lock_raw == base_lock_raw => {}
                _ => {
                    tampered.insert(POLICY_LOCK_FILENAME.to_string());
                }
            }
        }
        GitTreeBlobOutcome::Missing => {}
        _ => {
            tampered.insert(POLICY_LOCK_FILENAME.to_string());
        }
    }

    let mut active_policy_lock: Option<PolicyLockfile> = None;
    let mut workspace_lock_err: Option<String> = None;
    match verify_policy_lock_nofollow(&opts.workspace) {
        Ok(Some(lock)) => {
            active_policy_lock = Some(lock);
        }
        Ok(None) => {
            if base_had_policy_lock {
                tampered.insert(POLICY_LOCK_FILENAME.to_string());
            }
        }
        Err(lock_err) => {
            tampered.insert(POLICY_LOCK_FILENAME.to_string());
            workspace_lock_err = Some(lock_err);
        }
    }

    report.tampered_paths = tampered.into_iter().collect();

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

    if !opts.policy_approved
        && let Some(lock_err) = workspace_lock_err.or(base_lock_err)
    {
        return report.fail_with(
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            format!("POLICY_TAMPER_DETECTED: {lock_err}"),
        );
    }

    let effective_policy_lock = active_policy_lock.or(base_policy_lock);

    // Enforce locked `required_axiom_ids` against `_genesis/constitution.yaml` (`ADR-0003`).
    if let Some(ref lock) = effective_policy_lock
        && !opts.policy_approved
    {
        match cortex_core::Constitution::load_from_workspace(&opts.workspace) {
            Ok((constitution, _)) => {
                let ax_errs =
                    cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
                if !ax_errs.is_empty() {
                    return report.fail_with(
                        POLICY_TAMPER_DETECTED,
                        CanonicalExitCode::PolicyTamperDetected.symbol(),
                        format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
                    );
                }
            }
            Err(e) => {
                return report.fail_with(
                    POLICY_TAMPER_DETECTED,
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"),
                );
            }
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

    let lock_forbids_suppressions = effective_policy_lock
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
        let (ast_rules, policy_src) = match load_tier1_ast_policies(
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

        // Enforce locked `rule_severities` against compiled Tier 1 AST rules (`ADR-0003`).
        if let Some(ref lock) = effective_policy_lock
            && !opts.policy_approved
        {
            let mut loaded_sevs = std::collections::BTreeMap::new();
            for r in &ast_rules {
                loaded_sevs.insert(r.id.clone(), r.severity.clone());
            }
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
        };
        if let Some(ref lock) = effective_policy_lock {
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
        report.tier1_blocking_violations = tier1_out.blocking_violations;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_log = build_tier1_sarif_log(
                "cortex-ci-tier1",
                &report.tier1_blocking_violations,
                &report.moved_symbol_candidates,
            );
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &sarif_log) {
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

        let (scip_rules, policy_src) = match load_tier2_scip_policies(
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

        let has_base_scip = opts.base_scip.is_some();
        let base_signatures: BTreeSet<(String, String, String, String)> =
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
                let sigs: BTreeSet<(String, String, String, String)> =
                    evaluate_scip_assertions_single_graph(&scip_rules, &base_graph, &base_sources)
                        .into_iter()
                        .map(|v| {
                            let kind_tag = match v.kind {
                                ScipAssertionViolationKind::MissingMustReachAny => "MISSING_GUARD",
                                ScipAssertionViolationKind::ReachedForbiddenSink => "FORBIDDEN_SINK",
                            };
                            (
                                v.rule_id,
                                v.entrypoint_file,
                                v.entrypoint_symbol,
                                kind_tag.to_string(),
                            )
                        })
                        .collect();
                drop(base_sources);
                drop(base_graph);
                sigs
            } else {
                BTreeSet::new()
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

        let empty_base_sources = BTreeMap::new();
        let changed_filter = (!changed_head_paths.is_empty()).then_some(&changed_head_paths);
        let mut scip_report = evaluate_scip_assertions_diff_with_changed_files(
            &scip_rules,
            None,
            &head_graph,
            &empty_base_sources,
            &head_sources,
            changed_filter,
        );
        if has_base_scip {
            for v in &mut scip_report.head_violations {
                let kind_tag = match v.kind {
                    ScipAssertionViolationKind::MissingMustReachAny => "MISSING_GUARD",
                    ScipAssertionViolationKind::ReachedForbiddenSink => "FORBIDDEN_SINK",
                };
                let sig = (
                    v.rule_id.clone(),
                    v.entrypoint_file.clone(),
                    v.entrypoint_symbol.clone(),
                    kind_tag.to_string(),
                );
                if base_signatures.contains(&sig) {
                    v.is_new_in_head = false;
                    scip_report.base_preexisting_count += 1;
                }
            }
        }
        report.tier2_preexisting_count = scip_report.base_preexisting_count;

        let blocking_scip: Vec<ScipAssertionViolation> = if has_base_scip {
            scip_report
                .head_violations
                .into_iter()
                .filter(|v| v.is_new_in_head || changed_head_paths.contains(&v.entrypoint_file))
                .collect()
        } else {
            scip_report.head_violations
        };
        report.tier2_blocking_violations = blocking_scip;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_log =
                build_tier2_sarif_log("cortex-ci-tier2", &report.tier2_blocking_violations);
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &sarif_log) {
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
}
