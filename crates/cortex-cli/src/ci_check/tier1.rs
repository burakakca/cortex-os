//! `Tier 1` Stateless AST Policy Loader, Batch Blob Extraction, Parallel AST Reconciliation
//! (`rayon`), and `hook-agy stop` Snapshot Evaluator (`AC-05.1`, `AC-05.2`, `RISK-S05`).

#![forbid(unsafe_code)]

use super::MAX_CI_SOURCE_BLOB_BYTES;
use super::git_batch::{
    DiffFileEntry, DiffFileKind, GitBatchBlobReader, GitTreeBlobOutcome,
    collect_diff_entries_and_renames, git_rev_parse_verified,
};
use super::protected::verify_policy_dir_no_intermediate_symlink;
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::{
    AstRuleViolation, CompiledAstPolicyRule, Tier1AstDiffConfig, Tier1AstDiffReport,
    Tier1ChangedFile, detect_ast_language_from_path, is_route_guard_target_path,
    load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str, reconcile_tier1_ast_diff,
};
use rayon::prelude::*;
use std::path::Path;

pub(crate) fn make_unscannable_ast_violation(
    rule_id: &str,
    file_path: &str,
    message: String,
    snippet: String,
) -> AstRuleViolation {
    AstRuleViolation {
        rule_id: rule_id.to_string(),
        severity: "error".to_string(),
        message,
        file_path: file_path.to_string(),
        start_line: 1,
        start_col: 1,
        end_line: 1,
        end_col: 1,
        matched_snippet: snippet,
        enclosing_function: None,
    }
}

pub(crate) fn load_git_policy_yaml_strict(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
    rel: &str,
) -> Result<String, (u8, String)> {
    match batch.inspect_blob(base_oid, rel, cortex_core::MAX_POLICY_RULE_YAML_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(raw_yaml) => Ok(raw_yaml),
        GitTreeBlobOutcome::Symlink { target } => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy rule `{base_oid}:{rel}` -> `{target}`"
            ),
        )),
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: non-regular policy rule `{base_oid}:{rel}` ({mode} {kind})"
            ),
        )),
        GitTreeBlobOutcome::Oversize { size_bytes } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "policy rule `{base_oid}:{rel}` ({size_bytes} bytes) exceeds {} byte limit",
                cortex_core::MAX_POLICY_RULE_YAML_BYTES
            ),
        )),
        GitTreeBlobOutcome::InvalidUtf8 { .. } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("policy rule `{base_oid}:{rel}` is not valid UTF-8"),
        )),
        GitTreeBlobOutcome::Missing | GitTreeBlobOutcome::GitError { .. } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed loading policy rule blob `{base_oid}:{rel}`"),
        )),
    }
}

pub(crate) fn load_tier1_ast_policies(
    batch: &mut GitBatchBlobReader,
    effective_base_opt: Option<&str>,
    policy_dir_opt: Option<&Path>,
) -> Result<(Vec<CompiledAstPolicyRule>, String), (u8, String)> {
    if let Some(policy_dir) = policy_dir_opt {
        if let Err(msg) = verify_policy_dir_no_intermediate_symlink(policy_dir) {
            let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            return Err((code, msg));
        }
        let rules = load_ast_rules_from_dir_nofollow(policy_dir).map_err(|e| {
            let code = if e.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            (code, e)
        })?;
        return Ok((rules, format!("policy-dir:{}", policy_dir.display())));
    }

    let Some(base_oid) = effective_base_opt else {
        return Ok((Vec::new(), "unborn-head".to_string()));
    };

    let yaml_paths = batch.list_yaml_files(base_oid, ".cortex/rules")?;
    let mut raw_blobs = Vec::with_capacity(yaml_paths.len());
    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(batch, base_oid, &rel)?;
        let hint = format!("{base_oid}:{rel}");
        raw_blobs.push((hint, raw_yaml));
    }

    let compiled_batches: Result<Vec<Vec<CompiledAstPolicyRule>>, (u8, String)> = raw_blobs
        .par_iter()
        .map(|(hint, raw_yaml)| {
            load_ast_rules_from_yaml_str(raw_yaml, hint).map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))
        })
        .collect();

    let mut rules = Vec::new();
    for mut parsed in compiled_batches? {
        rules.append(&mut parsed);
    }
    Ok((rules, format!("git-base:{base_oid}:.cortex/rules")))
}

fn extract_head_ast_source_or_violation(
    batch: &mut GitBatchBlobReader,
    head_oid: &str,
    rel_path: &str,
    unscannable_violations: &mut Vec<AstRuleViolation>,
) -> Option<String> {
    match batch.inspect_blob(head_oid, rel_path, MAX_CI_SOURCE_BLOB_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(src) => Some(src),
        GitTreeBlobOutcome::Symlink { target } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_SYMLINK_SOURCE_FORBIDDEN",
                rel_path,
                format!(
                    "Symlinked source file `{rel_path}` -> `{target}` (mode 120000) is forbidden in scanned AST languages"
                ),
                format!("symlink -> {target}"),
            ));
            None
        }
        GitTreeBlobOutcome::Oversize { size_bytes } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source file `{rel_path}` is {size_bytes} bytes, exceeding the {MAX_CI_SOURCE_BLOB_BYTES} byte Tier 1 AST scan limit"
                ),
                format!("<oversize:{size_bytes} bytes>"),
            ));
            None
        }
        GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source file `{rel_path}` ({size_bytes} bytes) contains invalid UTF-8 byte sequence(s) and cannot be safely AST-scanned"
                ),
                "<invalid-utf8-source>".to_string(),
            ));
            None
        }
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source path `{rel_path}` is a non-regular git object (`{mode} {kind}`) and cannot be AST-scanned"
                ),
                format!("<non-regular:{mode} {kind}>"),
            ));
            None
        }
        GitTreeBlobOutcome::Missing => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source path `{rel_path}` could not be resolved in HEAD `{head_oid}`"
                ),
                "<missing-head-blob>".to_string(),
            ));
            None
        }
        GitTreeBlobOutcome::GitError { reason } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Failed loading changed source blob `{head_oid}:{rel_path}`: {reason}"
                ),
                "<git-blob-error>".to_string(),
            ));
            None
        }
    }
}

fn extract_base_ast_source(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
    rel_path: &str,
    unscannable_violations: &mut Vec<AstRuleViolation>,
) -> Option<String> {
    match batch.inspect_blob(effective_base, rel_path, MAX_CI_SOURCE_BLOB_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(src) => Some(src),
        GitTreeBlobOutcome::GitError { reason } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Failed loading base source blob `{effective_base}:{rel_path}` for AST/route-guard diff: {reason}"
                ),
                "<git-base-blob-error>".to_string(),
            ));
            None
        }
        _ => None,
    }
}

pub(crate) fn build_tier1_changed_files_strict(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
    head_oid: &str,
    diff_entries: &[DiffFileEntry],
) -> (Vec<Tier1ChangedFile>, Vec<AstRuleViolation>) {
    let mut out = Vec::new();
    let mut unscannable_violations = Vec::new();

    for entry in diff_entries {
        match &entry.kind {
            DiffFileKind::Added => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let head_source = extract_head_ast_source_or_violation(
                    batch,
                    head_oid,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if head_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: None,
                        base_source: None,
                        head_source,
                    });
                }
            }
            DiffFileKind::Modified => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let base_source = extract_base_ast_source(
                    batch,
                    effective_base,
                    &entry.path,
                    &mut unscannable_violations,
                );
                let head_source = extract_head_ast_source_or_violation(
                    batch,
                    head_oid,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if head_source.is_some() || base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(entry.path.clone()),
                        base_source,
                        head_source,
                    });
                }
            }
            DiffFileKind::Renamed { old_path } => {
                let head_is_ast = detect_ast_language_from_path(&entry.path).is_some();
                let base_is_ast = detect_ast_language_from_path(old_path).is_some();
                if !head_is_ast && !base_is_ast {
                    continue;
                }
                let base_source = if base_is_ast {
                    extract_base_ast_source(
                        batch,
                        effective_base,
                        old_path,
                        &mut unscannable_violations,
                    )
                } else {
                    None
                };
                let head_source = if head_is_ast {
                    extract_head_ast_source_or_violation(
                        batch,
                        head_oid,
                        &entry.path,
                        &mut unscannable_violations,
                    )
                } else {
                    None
                };
                if head_source.is_some() || base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(old_path.clone()),
                        base_source,
                        head_source,
                    });
                }
            }
            DiffFileKind::Deleted => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let base_source = extract_base_ast_source(
                    batch,
                    effective_base,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(entry.path.clone()),
                        base_source,
                        head_source: None,
                    });
                }
            }
        }
    }

    (out, unscannable_violations)
}

/// Evaluate Tier 1 AST diff using `rayon` parallel iteration across independent newly added files
/// when safe (`all base_source.is_none()` and route files `<= max_fanout_files`), falling back to
/// unified bipartite Kuhn-Munkres reconciliation whenever base functions exist.
pub(crate) fn reconcile_tier1_ast_diff_parallel(
    changed_files: &[Tier1ChangedFile],
    policy_rules: &[CompiledAstPolicyRule],
    cfg: &Tier1AstDiffConfig,
) -> Tier1AstDiffReport {
    let has_any_base = changed_files.iter().any(|cf| cf.base_source.is_some());
    let route_count = changed_files
        .iter()
        .filter(|cf| is_route_guard_target_path(&cf.head_path))
        .count();

    if !has_any_base && changed_files.len() > 1 && route_count <= cfg.max_fanout_files {
        let partial_reports: Vec<Tier1AstDiffReport> = changed_files
            .par_iter()
            .map(|cf| reconcile_tier1_ast_diff(std::slice::from_ref(cf), policy_rules, cfg))
            .collect();
        let mut merged = Tier1AstDiffReport {
            blocking_violations: Vec::new(),
            exempted_legacy_violations: Vec::new(),
            matched_renames: Vec::new(),
            moved_symbol_candidates: Vec::new(),
            short_wrapper_blocks: 0,
            route_files_evaluated: Vec::new(),
            skipped_unrelated_route_files: Vec::new(),
            fanout_limit_reached: false,
        };
        for mut part in partial_reports {
            merged
                .blocking_violations
                .append(&mut part.blocking_violations);
            merged
                .exempted_legacy_violations
                .append(&mut part.exempted_legacy_violations);
            merged.short_wrapper_blocks += part.short_wrapper_blocks;
            merged.matched_renames.append(&mut part.matched_renames);
            merged
                .moved_symbol_candidates
                .append(&mut part.moved_symbol_candidates);
            merged
                .route_files_evaluated
                .append(&mut part.route_files_evaluated);
            merged
                .skipped_unrelated_route_files
                .append(&mut part.skipped_unrelated_route_files);
            merged.fanout_limit_reached |= part.fanout_limit_reached;
        }
        return merged;
    }

    reconcile_tier1_ast_diff(changed_files, policy_rules, cfg)
}

/// Fast-path Tier 1 AST & Route-Guard snapshot evaluator invoked by `cortex hook-agy stop`
/// on a temporary `GIT_INDEX_FILE` tree (`base_commit = "HEAD"`, `head_tree_oid = snap_tree`).
///
/// Loads policy rules exclusively from `<base_commit>:.cortex/rules/*` via `GitBatchBlobReader`
/// (`git ls-tree -r -z -l` + `git cat-file --batch`, never from the dirty working tree) and returns
/// the full [`Tier1AstDiffReport`], including blocking `TIER1_UNSCANNABLE_SOURCE` /
/// `TIER1_SYMLINK_SOURCE_FORBIDDEN` violations.
pub fn evaluate_tier1_snapshot_ast_diff(
    workspace: &Path,
    base_commit: &str,
    head_tree_oid: &str,
) -> Result<Tier1AstDiffReport, String> {
    let resolved_base = git_rev_parse_verified(workspace, &format!("{base_commit}^{{commit}}"))?;
    let resolved_tree = git_rev_parse_verified(workspace, &format!("{head_tree_oid}^{{tree}}"))?;
    let (diff_entries, _) =
        collect_diff_entries_and_renames(workspace, &resolved_base, &resolved_tree, None)
            .map_err(|(_, msg)| msg)?;
    let mut batch = GitBatchBlobReader::new(workspace);
    let (ast_rules, _) = load_tier1_ast_policies(&mut batch, Some(&resolved_base), None)
        .map_err(|(_, msg)| msg)?;
    let (changed_files, unscannable_violations) = build_tier1_changed_files_strict(
        &mut batch,
        &resolved_base,
        &resolved_tree,
        &diff_entries,
    );
    let mut diff_cfg = Tier1AstDiffConfig::default();
    if let Some(lock) = cortex_core::verify_policy_lock_nofollow(workspace)? {
        let ec = &lock.effective_controls;
        let (constitution, _) = cortex_core::Constitution::load_from_workspace(workspace)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"))?;
        let ax_errs = cortex_core::check_required_axioms(ec, &constitution);
        if !ax_errs.is_empty() {
            return Err(format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")));
        }
        if !ec.rule_severities.is_empty() {
            let (scip_rules, _) =
                super::tier2::load_tier2_scip_policies(&mut batch, Some(&resolved_base), None)
                    .map_err(|(_, msg)| msg)?;
            let mut loaded_sevs = std::collections::BTreeMap::new();
            for r in &ast_rules {
                super::record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
            }
            for r in &scip_rules {
                super::record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
            }
            let sev_errs = cortex_core::check_rule_severities(ec, &loaded_sevs);
            if !sev_errs.is_empty() {
                return Err(format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")));
            }
        }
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
    let mut out = reconcile_tier1_ast_diff_parallel(
        &changed_files,
        &ast_rules,
        &diff_cfg,
    );
    out.blocking_violations.extend(unscannable_violations);
    Ok(out)
}
