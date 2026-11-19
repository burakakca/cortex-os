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
    DEFAULT_MIN_NORMALIZED_TOKENS, MIN_RENAME_JACCARD, MovedSymbolCandidate,
    ScipAssertionViolation, ScipAssertionViolationKind, Tier1AstDiffConfig, build_tier1_sarif_log,
    build_tier2_sarif_log, evaluate_scip_assertions_diff_with_changed_files,
    evaluate_scip_assertions_single_graph, parse_git_rename_map_tsv, verify_policy_lock_nofollow,
};
use git_batch::{
    DiffFileKind, collect_diff_entries_and_renames, ensure_non_shallow_git_repo,
    resolve_git_endpoints,
};
use protected::{
    collect_gitignored_protected_paths_in_worktree, read_nofollow_utf8_file,
    scan_added_suppression_lines, write_sarif_checked,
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
        if opts.tier == 1 {
            match load_tier1_ast_policies(&mut batch_reader, None, opts.policy_dir.as_deref()) {
                Ok((rules, src)) => {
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
        } else if opts.head_scip.is_none() {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
            );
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

    if !opts.policy_approved {
        if let Err(lock_err) = verify_policy_lock_nofollow(&opts.workspace) {
            return report.fail_with(
                POLICY_TAMPER_DETECTED,
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                format!("POLICY_TAMPER_DETECTED: {lock_err}"),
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

    if !report.added_suppressions.is_empty() && !opts.suppression_approved {
        let preview: Vec<String> = report
            .added_suppressions
            .iter()
            .take(5)
            .map(|h| format!("{}: +{}", h.file_path, h.added_line))
            .collect();
        return report.fail_with(
            SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            CanonicalExitCode::SuppressionBypassRequiresApproval.symbol(),
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: Newly added inline suppression comment(s) detected in diff without `--suppression-approved`: [{}]",
                preview.join("; ")
            ),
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

        let (tier1_files, unscannable_violations) = build_tier1_changed_files_strict(
            &mut batch_reader,
            &effective_base,
            &head_oid,
            &diff_entries,
        );
        let diff_cfg = Tier1AstDiffConfig {
            min_ast_nodes: opts.min_ast_nodes.max(1),
            min_normalized_tokens: opts.min_normalized_tokens.max(1),
            max_fanout_files: opts.max_fanout_files.max(1),
            min_rename_jaccard: MIN_RENAME_JACCARD,
        };

        let mut tier1_out = reconcile_tier1_ast_diff_parallel(&tier1_files, &ast_rules, &diff_cfg);
        tier1_out.blocking_violations.extend(unscannable_violations);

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
