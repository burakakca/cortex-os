//! `Tier 1` Stateless AST Policy Loader, Batch Blob Extraction, Parallel AST Reconciliation
//! (`rayon`), and `hook-agy stop` Snapshot Evaluator (`AC-05.1`, `AC-05.2`, `RISK-S05`).

#![forbid(unsafe_code)]

use super::MAX_CI_SOURCE_BLOB_BYTES;
use super::git_batch::{
    DiffFileEntry, DiffFileKind, GitBatchBlobReader, GitTreeBlobOutcome,
    collect_diff_entries_and_renames,
};
use super::protected::verify_policy_dir_no_intermediate_symlink;
use super::tier1_clean::{
    check_worktree_lock_not_weakened, ensure_tamper_prefix, load_git_constitution_for_lock,
    load_git_policy_lock_strict,
};
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::exocortex::Constitution;
use cortex_core::policy_ratchet::{POLICY_LOCK_FILENAME, PolicyLockfile};
use cortex_core::{
    AstRuleViolation, CompiledAstPolicyRule, Tier1AstDiffConfig, Tier1AstDiffReport,
    Tier1ChangedFile, detect_ast_language_from_path, load_ast_rules_from_dir_nofollow,
    load_ast_rules_from_yaml_str, reconcile_tier1_ast_diff, reconcile_tier1_ast_diff_lazy_base,
};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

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

type LoadedGitAstPolicies = (Vec<CompiledAstPolicyRule>, BTreeMap<String, String>);

fn load_tier1_ast_policies_from_git_with_digests(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
) -> Result<LoadedGitAstPolicies, (u8, String)> {
    let yaml_paths = batch.list_yaml_files(base_oid, ".cortex/rules")?;
    let mut raw_blobs = Vec::with_capacity(yaml_paths.len());
    let mut rules_blake3 = BTreeMap::new();
    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(batch, base_oid, &rel)?;
        let rule_key = rel.strip_prefix(".cortex/rules/").unwrap_or(&rel).to_string();
        rules_blake3.insert(rule_key, blake3::hash(raw_yaml.as_bytes()).to_hex().to_string());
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
    Ok((rules, rules_blake3))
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

    let (rules, _) = load_tier1_ast_policies_from_git_with_digests(batch, base_oid)?;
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
    build_tier1_changed_files_inner(batch, effective_base, head_oid, diff_entries, true)
}

fn build_tier1_changed_files_lazy_head_only(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
    head_oid: &str,
    diff_entries: &[DiffFileEntry],
) -> (Vec<Tier1ChangedFile>, Vec<AstRuleViolation>) {
    build_tier1_changed_files_inner(batch, effective_base, head_oid, diff_entries, false)
}

fn build_tier1_changed_files_inner(
    batch: &mut GitBatchBlobReader,
    effective_base: &str,
    head_oid: &str,
    diff_entries: &[DiffFileEntry],
    eager_base: bool,
) -> (Vec<Tier1ChangedFile>, Vec<AstRuleViolation>) {
    let mut head_specs: Vec<&str> = Vec::new();
    let mut base_specs: Vec<&str> = Vec::new();
    for entry in diff_entries {
        match &entry.kind {
            DiffFileKind::Added if detect_ast_language_from_path(&entry.path).is_some() => {
                head_specs.push(&entry.path);
            }
            DiffFileKind::Modified if detect_ast_language_from_path(&entry.path).is_some() => {
                head_specs.push(&entry.path);
                base_specs.push(&entry.path);
            }
            DiffFileKind::Renamed { old_path } => {
                if detect_ast_language_from_path(&entry.path).is_some() {
                    head_specs.push(&entry.path);
                }
                if detect_ast_language_from_path(old_path).is_some() {
                    base_specs.push(old_path);
                }
            }
            DiffFileKind::Deleted if detect_ast_language_from_path(&entry.path).is_some() => {
                base_specs.push(&entry.path);
            }
            _ => {}
        }
    }
    if !head_specs.is_empty() {
        let _ = batch.ensure_scoped_tree_index(head_oid, &head_specs);
    }
    if !base_specs.is_empty() {
        let _ = batch.ensure_scoped_tree_index(effective_base, &base_specs);
    }

    let mut out = Vec::new();
    let mut unscannable_violations = Vec::new();
    for entry in diff_entries {
        match &entry.kind {
            DiffFileKind::Added => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                if let Some(head_source) = extract_head_ast_source_or_violation(
                    batch,
                    head_oid,
                    &entry.path,
                    &mut unscannable_violations,
                ) {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: None,
                        base_source: None,
                        head_source: Some(head_source),
                    });
                }
            }
            DiffFileKind::Modified => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                if !eager_base
                    && let (Ok(Some(bm)), Ok(Some(hm))) = (
                        batch.lookup_entry(effective_base, &entry.path),
                        batch.lookup_entry(head_oid, &entry.path),
                    )
                    && matches!(bm.mode.as_str(), "100644" | "100755")
                    && matches!(hm.mode.as_str(), "100644" | "100755")
                    && bm.oid == hm.oid
                {
                    continue;
                }
                let base_source = eager_base.then(|| {
                    extract_base_ast_source(
                        batch,
                        effective_base,
                        &entry.path,
                        &mut unscannable_violations,
                    )
                }).flatten();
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
                let base_source = (eager_base && base_is_ast)
                    .then(|| {
                        extract_base_ast_source(
                            batch,
                            effective_base,
                            old_path,
                            &mut unscannable_violations,
                        )
                    })
                    .flatten();
                let head_source = head_is_ast
                    .then(|| {
                        extract_head_ast_source_or_violation(
                            batch,
                            head_oid,
                            &entry.path,
                            &mut unscannable_violations,
                        )
                    })
                    .flatten();
                if head_source.is_some() || base_source.is_some() || (!eager_base && base_is_ast) {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: base_is_ast.then(|| old_path.clone()),
                        base_source,
                        head_source,
                    });
                }
            }
            DiffFileKind::Deleted => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                if eager_base {
                    if let Some(base_source) = extract_base_ast_source(
                        batch,
                        effective_base,
                        &entry.path,
                        &mut unscannable_violations,
                    ) {
                        out.push(Tier1ChangedFile {
                            head_path: entry.path.clone(),
                            base_path: Some(entry.path.clone()),
                            base_source: Some(base_source),
                            head_source: None,
                        });
                    }
                } else {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(entry.path.clone()),
                        base_source: None,
                        head_source: None,
                    });
                }
            }
        }
    }
    (out, unscannable_violations)
}

/// Evaluate Tier 1 AST diff using `cortex-core`'s bounded two-phase parallel engine.
pub(crate) fn reconcile_tier1_ast_diff_parallel(
    changed_files: &[Tier1ChangedFile],
    policy_rules: &[CompiledAstPolicyRule],
    cfg: &Tier1AstDiffConfig,
) -> Tier1AstDiffReport {
    reconcile_tier1_ast_diff(changed_files, policy_rules, cfg)
}

fn is_safe_rev_spec(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.starts_with('-')
        && !spec.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

fn resolve_snapshot_base_and_tree(
    workspace: &Path,
    base_commit: &str,
    head_tree_oid: &str,
) -> Result<(String, String, String), String> {
    let base_trimmed = base_commit.trim();
    let head_trimmed = head_tree_oid.trim();
    if !is_safe_rev_spec(base_trimmed) || !is_safe_rev_spec(head_trimmed) {
        return Err("invalid git revision argument".to_string());
    }
    let base_commit_spec = format!("{base_trimmed}^{{commit}}");
    let base_tree_spec = format!("{base_trimmed}^{{tree}}");
    let head_tree_spec = format!("{head_trimmed}^{{tree}}");
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", &base_commit_spec, &base_tree_spec, &head_tree_spec])
        .output()
        .map_err(|e| format!("git rev-parse failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "unable to resolve snapshot git objects (`{base_trimmed}` / `{head_trimmed}`)"
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let (Some(b_commit), Some(b_tree), Some(h_tree), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err("unexpected git rev-parse output for snapshot endpoints".to_string());
    };
    Ok((b_commit.to_string(), b_tree.to_string(), h_tree.to_string()))
}

/// Validate `HEAD ∪ worktree` `policy.lock.json`, failing closed if EITHER fails, if worktree
/// deletes or weakens `HEAD:policy.lock.json`, or if locked axioms/severities drift, and return
/// the strictest [`Tier1AstDiffConfig`] bounds across both (`DF-314-39`).
#[allow(clippy::too_many_arguments)]
fn validate_snapshot_policy_locks_head_union_worktree(
    workspace: &Path,
    batch: &mut GitBatchBlobReader,
    resolved_base: &str,
    preverified_head_lock: Option<Option<&PolicyLockfile>>,
    ast_rules: &mut [CompiledAstPolicyRule],
    head_rules_blake3: &BTreeMap<String, String>,
    preloaded_all_sevs: Option<&BTreeMap<String, String>>,
) -> Result<Tier1AstDiffConfig, String> {
    let owned_head_lock;
    let head_lock: Option<&PolicyLockfile> = match preverified_head_lock {
        Some(opt) => opt,
        None => {
            owned_head_lock = load_git_policy_lock_strict(batch, resolved_base)?;
            owned_head_lock.as_ref()
        }
    };
    let wt_lock = cortex_core::verify_policy_lock_nofollow(workspace).map_err(ensure_tamper_prefix)?;

    if head_lock.is_some() && wt_lock.is_none() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: working-tree `{POLICY_LOCK_FILENAME}` deleted while locked at `{resolved_base}`"
        ));
    }
    if let (Some(h), Some(w)) = (head_lock, wt_lock.as_ref()) {
        check_worktree_lock_not_weakened(h, w)?;
    }

    if let Some(h) = head_lock {
        if head_rules_blake3.len() != h.rules_blake3.len()
            || !head_rules_blake3.iter().all(|(k, v)| {
                h.rules_blake3
                    .get(k)
                    .is_some_and(|exp| crate::ipc::constant_time_eq(v.as_bytes(), exp.as_bytes()))
            })
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed `{resolved_base}:.cortex/rules` drifted from committed policy.lock.json"
            ));
        }
        let head_constitution = load_git_constitution_for_lock(batch, resolved_base, h)?;
        let ax_errs = cortex_core::check_required_axioms(&h.effective_controls, &head_constitution);
        if !ax_errs.is_empty() {
            return Err(format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")));
        }
    }

    if let Some(ref w) = wt_lock {
        let (wt_constitution, _) = Constitution::load_from_workspace(workspace)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"))?;
        let ax_errs = cortex_core::check_required_axioms(&w.effective_controls, &wt_constitution);
        if !ax_errs.is_empty() {
            return Err(format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")));
        }
    }

    let needs_rule_sevs = [head_lock, wt_lock.as_ref()]
        .into_iter()
        .flatten()
        .any(|l| !l.effective_controls.rule_severities.is_empty());
    if needs_rule_sevs {
        let owned_sevs;
        let loaded_sevs: &BTreeMap<String, String> = match preloaded_all_sevs {
            Some(m) => m,
            None => {
                let (scip_rules, _) =
                    super::tier2::load_tier2_scip_policies(batch, Some(resolved_base), None)
                        .map_err(|(_, msg)| msg)?;
                let mut m = BTreeMap::new();
                for r in ast_rules.iter() {
                    super::record_rule_severity_fail_closed(&mut m, &r.id, &r.severity);
                }
                for r in &scip_rules {
                    super::record_rule_severity_fail_closed(&mut m, &r.id, &r.severity);
                }
                owned_sevs = m;
                &owned_sevs
            }
        };
        for lock in [head_lock, wt_lock.as_ref()].into_iter().flatten() {
            if !lock.effective_controls.rule_severities.is_empty() {
                let sev_errs =
                    cortex_core::check_rule_severities(&lock.effective_controls, loaded_sevs);
                if !sev_errs.is_empty() {
                    return Err(format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")));
                }
            }
        }
    }
    for lock in [head_lock, wt_lock.as_ref()].into_iter().flatten() {
        super::apply_locked_ast_rule_severities(ast_rules, Some(lock));
    }

    let mut diff_cfg = Tier1AstDiffConfig::default();
    for lock in [head_lock, wt_lock.as_ref()].into_iter().flatten() {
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
    Ok(diff_cfg)
}

fn validate_zero_ast_snapshot_rules_and_locks(
    workspace: &Path,
    batch: &mut GitBatchBlobReader,
    resolved_base: &str,
    preverified_head_lock: Option<Option<&PolicyLockfile>>,
) -> Result<Tier1AstDiffReport, String> {
    batch
        .ensure_scoped_tree_index(
            resolved_base,
            &[
                ".cortex",
                ".cortex/rules",
                POLICY_LOCK_FILENAME,
                "_genesis",
                "_genesis/constitution.yaml",
            ],
        )
        .map_err(|(_, msg)| msg)?;
    let (head_rules_blake3, loaded_sevs) =
        super::tier1_clean::validate_clean_tree_rules_metadata_from_git(batch, resolved_base)
            .map_err(|(_, msg)| msg)?;
    let _diff_cfg = validate_snapshot_policy_locks_head_union_worktree(
        workspace,
        batch,
        resolved_base,
        preverified_head_lock,
        &mut [],
        &head_rules_blake3,
        Some(&loaded_sevs),
    )?;
    Ok(Tier1AstDiffReport {
        blocking_violations: Vec::new(),
        exempted_legacy_violations: Vec::new(),
        matched_renames: Vec::new(),
        moved_symbol_candidates: Vec::new(),
        short_wrapper_blocks: 0,
        route_files_evaluated: Vec::new(),
        skipped_unrelated_route_files: Vec::new(),
        fanout_limit_reached: false,
    })
}

fn diff_entries_touch_any_ast_language(diff_entries: &[DiffFileEntry]) -> bool {
    diff_entries.iter().any(|entry| {
        detect_ast_language_from_path(&entry.path).is_some()
            || matches!(
                &entry.kind,
                DiffFileKind::Renamed { old_path }
                    if detect_ast_language_from_path(old_path).is_some()
            )
    })
}

/// Shared-reader, pre-resolved-OID Tier 1 AST & Route-Guard snapshot evaluator used by `Stop`
/// to avoid duplicate `rev-parse`, `ls-tree`, `cat-file`, `diff`, and clean/zero-AST rule compilation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_tier1_snapshot_ast_diff_with_context(
    workspace: &Path,
    batch: &mut GitBatchBlobReader,
    resolved_base: &str,
    resolved_base_tree: &str,
    resolved_tree: &str,
    preverified_head_lock: Option<Option<&PolicyLockfile>>,
    precomputed_diff: Option<&[DiffFileEntry]>,
) -> Result<Tier1AstDiffReport, String> {
    if resolved_base_tree == resolved_tree {
        return validate_zero_ast_snapshot_rules_and_locks(
            workspace,
            batch,
            resolved_base,
            preverified_head_lock,
        );
    }

    let owned_diff;
    let diff_entries: &[DiffFileEntry] = match precomputed_diff {
        Some(entries) => entries,
        None => {
            owned_diff =
                collect_diff_entries_and_renames(workspace, resolved_base, resolved_tree, None)
                    .map_err(|(_, msg)| msg)?
                    .0;
            &owned_diff
        }
    };
    if !diff_entries_touch_any_ast_language(diff_entries) {
        return validate_zero_ast_snapshot_rules_and_locks(
            workspace,
            batch,
            resolved_base,
            preverified_head_lock,
        );
    }
    let (mut ast_rules, head_rules_blake3) =
        load_tier1_ast_policies_from_git_with_digests(batch, resolved_base)
            .map_err(|(_, msg)| msg)?;
    let mut diff_cfg = validate_snapshot_policy_locks_head_union_worktree(
        workspace,
        batch,
        resolved_base,
        preverified_head_lock,
        &mut ast_rules,
        &head_rules_blake3,
        None,
    )?;
    diff_cfg.collect_moved_symbols_when_clean = false;
    let (changed_files, mut unscannable_violations) = build_tier1_changed_files_lazy_head_only(
        batch,
        resolved_base,
        resolved_tree,
        diff_entries,
    );
    let mut out = reconcile_tier1_ast_diff_lazy_base(&changed_files, &ast_rules, &diff_cfg, |bp| {
        extract_base_ast_source(batch, resolved_base, bp, &mut unscannable_violations)
    });
    out.blocking_violations.extend(unscannable_violations);
    Ok(out)
}

/// Fast-path Tier 1 AST & Route-Guard snapshot evaluator invoked by `cortex hook-agy stop`
/// on a temporary `GIT_INDEX_FILE` tree (`base_commit = "HEAD"`, `head_tree_oid = snap_tree`).
pub fn evaluate_tier1_snapshot_ast_diff(
    workspace: &Path,
    base_commit: &str,
    head_tree_oid: &str,
) -> Result<Tier1AstDiffReport, String> {
    let (resolved_base, resolved_base_tree, resolved_tree) =
        resolve_snapshot_base_and_tree(workspace, base_commit, head_tree_oid)?;
    let mut batch = GitBatchBlobReader::new_scoped(workspace);
    evaluate_tier1_snapshot_ast_diff_with_context(
        workspace,
        &mut batch,
        &resolved_base,
        &resolved_base_tree,
        &resolved_tree,
        None,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn diff_entries_touch_any_ast_language_catches_renamed_ast_old_path() {
        let mk = |path: &str, kind: DiffFileKind| DiffFileEntry {
            path: path.to_string(),
            kind,
        };
        assert!(!diff_entries_touch_any_ast_language(&[
            mk("README.md", DiffFileKind::Modified),
            mk(
                "docs/guide.md",
                DiffFileKind::Renamed {
                    old_path: "docs/old.md".to_string(),
                },
            ),
        ]));
        assert!(diff_entries_touch_any_ast_language(&[mk(
            "README.md",
            DiffFileKind::Renamed {
                old_path: "src/lib.rs".to_string(),
            },
        )]));
        assert!(diff_entries_touch_any_ast_language(&[mk(
            "src/lib.rs",
            DiffFileKind::Deleted,
        )]));
    }

    #[test]
    fn dirty_zero_ast_tree_validates_rules_metadata_and_fails_closed_on_corrupt_rule() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-tier1-zero-ast-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(".cortex/rules")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();

        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let write_snap_tree = || -> String {
            let tmp_idx = root.join(".git/tmp-zero-ast.idx");
            let add_ok = Command::new("git")
                .current_dir(&root)
                .env("GIT_INDEX_FILE", &tmp_idx)
                .args(["add", "-A"])
                .status()
                .unwrap();
            assert!(add_ok.success());
            let tree = String::from_utf8_lossy(
                &Command::new("git")
                    .current_dir(&root)
                    .env("GIT_INDEX_FILE", &tmp_idx)
                    .args(["write-tree"])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .trim()
            .to_string();
            let _ = fs::remove_file(&tmp_idx);
            tree
        };

        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        // Rule with valid metadata/schema/language/severity but invalid tree-sitter regex syntax:
        // proves the zero-AST dirty-tree fast path engages on docs-only changes while full AST
        // compilation still runs and rejects when an AST file (`src/lib.rs`) changes.
        fs::write(
            root.join(".cortex/rules/meta-valid-bad-regex.yaml"),
            "id: meta-valid-rule\nlanguage: Rust\nseverity: error\nmessage: Test rule\nrule:\n  regex: \"(((\"\n",
        )
        .unwrap();
        fs::write(root.join("README.md"), "# Initial\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "init"]);

        // 1. Dirty docs-only tree: engages zero-AST fast path with strictly 1 scoped ls-tree call.
        fs::write(root.join("README.md"), "# Updated docs only\n").unwrap();
        let snap_docs = write_snap_tree();
        let ok_rep = evaluate_tier1_snapshot_ast_diff(&root, "HEAD", &snap_docs)
            .expect("zero-AST dirty tree must take metadata fast path cleanly");
        assert!(ok_rep.blocking_violations.is_empty());

        let (base_oid, base_tree, resolved_docs) =
            resolve_snapshot_base_and_tree(&root, "HEAD", &snap_docs).unwrap();
        let mut scoped_batch = GitBatchBlobReader::new_scoped(&root);
        let scoped_rep = evaluate_tier1_snapshot_ast_diff_with_context(
            &root,
            &mut scoped_batch,
            &base_oid,
            &base_tree,
            &resolved_docs,
            None,
            None,
        )
        .expect("scoped reader zero-AST dirty tree must succeed");
        assert!(scoped_rep.blocking_violations.is_empty());
        assert_eq!(
            scoped_batch.ls_tree_subprocess_count(),
            1,
            "zero-AST dirty tree must invoke strictly 1 scoped git ls-tree"
        );

        // 2. Tampered worktree `policy.lock.json` on dirty zero-AST tree MUST fail closed via
        //    `scoped_batch` even when `preverified_head_lock == None`.
        fs::write(root.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let mut scoped_tamper = GitBatchBlobReader::new_scoped(&root);
        let tamper_err = evaluate_tier1_snapshot_ast_diff_with_context(
            &root,
            &mut scoped_tamper,
            &base_oid,
            &base_tree,
            &resolved_docs,
            None,
            None,
        )
        .expect_err("tampered worktree policy.lock.json must fail closed on zero-AST dirty tree");
        assert!(tamper_err.contains("POLICY_TAMPER_DETECTED"), "{tamper_err}");
        let _ = fs::remove_file(root.join("policy.lock.json"));

        // 3. Dirty AST file (`src/lib.rs`) MUST bypass zero-AST fast path and compile rules
        //    (rejecting the invalid regex pattern).
        fs::write(root.join("src/lib.rs"), "pub fn f() -> i32 { 2 }\n").unwrap();
        let snap_rs = write_snap_tree();
        let ast_err = evaluate_tier1_snapshot_ast_diff(&root, "HEAD", &snap_rs)
            .expect_err("dirty AST file must compile tree-sitter/regex rules and fail on bad regex");
        assert!(
            ast_err.contains("meta-valid-bad-regex") || ast_err.contains("regex") || ast_err.contains("rule"),
            "{ast_err}"
        );
        fs::write(root.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

        // 4. Corrupt committed `.cortex/rules/bad.yaml` (missing `rule:`) MUST fail closed on
        //    zero-AST dirty tree via both direct and scoped readers.
        fs::write(
            root.join(".cortex/rules/bad.yaml"),
            "id: broken\nlanguage: Rust\nseverity: error\n",
        )
        .unwrap();
        git(&["add", ".cortex/rules/bad.yaml"]);
        git(&["commit", "-q", "-m", "corrupt rule"]);
        fs::write(root.join("README.md"), "# Updated again\n").unwrap();
        let snap_corrupt = write_snap_tree();

        let (base_oid2, base_tree2, resolved_corrupt) =
            resolve_snapshot_base_and_tree(&root, "HEAD", &snap_corrupt).unwrap();
        let mut scoped_bad = GitBatchBlobReader::new_scoped(&root);
        let err = evaluate_tier1_snapshot_ast_diff_with_context(
            &root,
            &mut scoped_bad,
            &base_oid2,
            &base_tree2,
            &resolved_corrupt,
            None,
            None,
        )
        .expect_err("corrupt committed rule must still fail closed on zero-AST dirty tree");
        assert!(err.contains("missing `rule:`"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }
}
