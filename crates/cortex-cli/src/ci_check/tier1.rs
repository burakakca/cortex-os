//! `Tier 1` Stateless AST Policy Loader, Batch Blob Extraction, Parallel AST Reconciliation
//! (`rayon`), and `hook-agy stop` Snapshot Evaluator (`AC-05.1`, `AC-05.2`, `RISK-S05`).

#![forbid(unsafe_code)]

use super::MAX_CI_SOURCE_BLOB_BYTES;
use super::git_batch::{
    DiffFileEntry, DiffFileKind, GitBatchBlobReader, GitTreeBlobOutcome,
    collect_diff_entries_and_renames,
};
use super::protected::verify_policy_dir_no_intermediate_symlink;
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::exocortex::{Constitution, MAX_CONSTITUTION_BYTES};
use cortex_core::policy_ratchet::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, PolicyLockfile, merge_policy_ratchet,
    verify_policy_lock_str_canonical,
};
use cortex_core::{
    AstRuleViolation, CompiledAstPolicyRule, Tier1AstDiffConfig, Tier1AstDiffReport,
    Tier1ChangedFile, detect_ast_language_from_path, is_route_guard_target_path,
    load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str, reconcile_tier1_ast_diff,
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

fn ensure_tamper_prefix(err: String) -> String {
    if err.contains("POLICY_TAMPER_DETECTED") {
        err
    } else {
        format!("POLICY_TAMPER_DETECTED: {err}")
    }
}

fn load_git_policy_lock_strict(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
) -> Result<Option<PolicyLockfile>, String> {
    match batch.inspect_blob(base_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        GitTreeBlobOutcome::Missing => Ok(None),
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            verify_policy_lock_str_canonical(&raw).map(Some).map_err(ensure_tamper_prefix)
        }
        GitTreeBlobOutcome::Symlink { target } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is a symlink (-> {target})"
        )),
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is non-regular ({mode} {kind})"
        )),
        GitTreeBlobOutcome::Oversize { size_bytes } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` exceeds size cap ({size_bytes} bytes)"
        )),
        GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is not valid UTF-8 ({size_bytes} bytes)"
        )),
        GitTreeBlobOutcome::GitError { reason } => Err(format!(
            "POLICY_TAMPER_DETECTED: failed reading `{base_oid}:{POLICY_LOCK_FILENAME}`: {reason}"
        )),
    }
}

fn load_git_constitution_for_lock(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
    head_lock: &PolicyLockfile,
) -> Result<Constitution, String> {
    if matches!(
        batch.inspect_blob(base_oid, "_genesis", 8192),
        GitTreeBlobOutcome::Symlink { .. }
    ) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis` is a symlink"
        ));
    }
    match batch.inspect_blob(base_oid, "_genesis/constitution.yaml", MAX_CONSTITUTION_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            let actual = blake3::hash(raw.as_bytes()).to_hex().to_string();
            let digest_ok = head_lock
                .constitution_blake3
                .as_deref()
                .is_some_and(|exp| crate::ipc::constant_time_eq(actual.as_bytes(), exp.as_bytes()));
            if !digest_ok {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` drifted from committed policy.lock.json"
                ));
            }
            Constitution::from_yaml_str(&raw).map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` parse failed: {e}"
                )
            })
        }
        GitTreeBlobOutcome::Missing => {
            if head_lock.constitution_blake3.is_some() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` missing under committed policy.lock.json"
                ));
            }
            Ok(Constitution::default_profile())
        }
        other => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` unreadable ({other:?})"
        )),
    }
}

fn check_worktree_lock_not_weakened(
    head_lock: &PolicyLockfile,
    wt_lock: &PolicyLockfile,
) -> Result<(), String> {
    let mut downgrades = Vec::new();
    if let Err(v) = merge_policy_ratchet(&head_lock.effective_controls, &wt_lock.effective_controls)
    {
        downgrades.extend(v);
    }
    if let Some(ref base_floor) = head_lock.parent_controls_floor {
        match wt_lock.parent_controls_floor.as_ref() {
            None => downgrades
                .push("parent_controls_floor was dropped from policy.lock.json".to_string()),
            Some(cand_floor) => {
                if let Err(v) = merge_policy_ratchet(base_floor, cand_floor) {
                    downgrades.extend(v);
                }
            }
        }
        if let Err(v) = merge_policy_ratchet(base_floor, &wt_lock.effective_controls) {
            downgrades.extend(v);
        }
    }
    if !downgrades.is_empty() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: working-tree policy.lock.json weakens committed base policy: {}",
            downgrades.join("; ")
        ));
    }
    Ok(())
}

/// Validate `HEAD ∪ worktree` `policy.lock.json`, failing closed if EITHER fails, if worktree
/// deletes or weakens `HEAD:policy.lock.json`, or if locked axioms/severities drift, and return
/// the strictest [`Tier1AstDiffConfig`] bounds across both (`DF-314-39`).
fn validate_snapshot_policy_locks_head_union_worktree(
    workspace: &Path,
    batch: &mut GitBatchBlobReader,
    resolved_base: &str,
    ast_rules: &mut [CompiledAstPolicyRule],
    head_rules_blake3: &BTreeMap<String, String>,
) -> Result<Tier1AstDiffConfig, String> {
    let head_lock = load_git_policy_lock_strict(batch, resolved_base)?;
    let wt_lock = cortex_core::verify_policy_lock_nofollow(workspace).map_err(ensure_tamper_prefix)?;

    if head_lock.is_some() && wt_lock.is_none() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: working-tree `{POLICY_LOCK_FILENAME}` deleted while locked at `{resolved_base}`"
        ));
    }
    if let (Some(h), Some(w)) = (head_lock.as_ref(), wt_lock.as_ref()) {
        check_worktree_lock_not_weakened(h, w)?;
    }

    if let Some(ref h) = head_lock {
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

    let needs_rule_sevs = [head_lock.as_ref(), wt_lock.as_ref()]
        .into_iter()
        .flatten()
        .any(|l| !l.effective_controls.rule_severities.is_empty());
    if needs_rule_sevs {
        let (scip_rules, _) =
            super::tier2::load_tier2_scip_policies(batch, Some(resolved_base), None)
                .map_err(|(_, msg)| msg)?;
        let mut loaded_sevs = BTreeMap::new();
        for r in ast_rules.iter() {
            super::record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
        for r in &scip_rules {
            super::record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
        }
        for lock in [head_lock.as_ref(), wt_lock.as_ref()].into_iter().flatten() {
            if !lock.effective_controls.rule_severities.is_empty() {
                let sev_errs =
                    cortex_core::check_rule_severities(&lock.effective_controls, &loaded_sevs);
                if !sev_errs.is_empty() {
                    return Err(format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")));
                }
            }
        }
    }
    for lock in [head_lock.as_ref(), wt_lock.as_ref()].into_iter().flatten() {
        super::apply_locked_ast_rule_severities(ast_rules, Some(lock));
    }

    let mut diff_cfg = Tier1AstDiffConfig::default();
    for lock in [head_lock.as_ref(), wt_lock.as_ref()].into_iter().flatten() {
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

/// Fast-path Tier 1 AST & Route-Guard snapshot evaluator invoked by `cortex hook-agy stop`
/// on a temporary `GIT_INDEX_FILE` tree (`base_commit = "HEAD"`, `head_tree_oid = snap_tree`).
///
/// Loads policy rules exclusively from `<base_commit>:.cortex/rules/*` via `GitBatchBlobReader`
/// (`git ls-tree -r -z -l` + `git cat-file --batch`, never from the dirty working tree), validates
/// `HEAD ∪ worktree` `policy.lock.json`, short-circuits diff/AST work when `base^{tree} == head_tree`,
/// and returns the full [`Tier1AstDiffReport`], including blocking `TIER1_UNSCANNABLE_SOURCE` /
/// `TIER1_SYMLINK_SOURCE_FORBIDDEN` violations.
pub fn evaluate_tier1_snapshot_ast_diff(
    workspace: &Path,
    base_commit: &str,
    head_tree_oid: &str,
) -> Result<Tier1AstDiffReport, String> {
    let (resolved_base, resolved_base_tree, resolved_tree) =
        resolve_snapshot_base_and_tree(workspace, base_commit, head_tree_oid)?;
    let mut batch = GitBatchBlobReader::new(workspace);

    if resolved_base_tree == resolved_tree {
        batch
            .ensure_scoped_tree_index(
                &resolved_base,
                &[
                    ".cortex",
                    ".cortex/rules",
                    POLICY_LOCK_FILENAME,
                    "_genesis",
                    "_genesis/constitution.yaml",
                ],
            )
            .map_err(|(_, msg)| msg)?;
        let (mut ast_rules, head_rules_blake3) =
            load_tier1_ast_policies_from_git_with_digests(&mut batch, &resolved_base)
                .map_err(|(_, msg)| msg)?;
        let _diff_cfg = validate_snapshot_policy_locks_head_union_worktree(
            workspace,
            &mut batch,
            &resolved_base,
            &mut ast_rules,
            &head_rules_blake3,
        )?;
        return Ok(Tier1AstDiffReport {
            blocking_violations: Vec::new(),
            exempted_legacy_violations: Vec::new(),
            matched_renames: Vec::new(),
            moved_symbol_candidates: Vec::new(),
            short_wrapper_blocks: 0,
            route_files_evaluated: Vec::new(),
            skipped_unrelated_route_files: Vec::new(),
            fanout_limit_reached: false,
        });
    }

    let (diff_entries, _) =
        collect_diff_entries_and_renames(workspace, &resolved_base, &resolved_tree, None)
            .map_err(|(_, msg)| msg)?;
    let (mut ast_rules, head_rules_blake3) =
        load_tier1_ast_policies_from_git_with_digests(&mut batch, &resolved_base)
            .map_err(|(_, msg)| msg)?;
    let diff_cfg = validate_snapshot_policy_locks_head_union_worktree(
        workspace,
        &mut batch,
        &resolved_base,
        &mut ast_rules,
        &head_rules_blake3,
    )?;
    let (changed_files, unscannable_violations) = build_tier1_changed_files_strict(
        &mut batch,
        &resolved_base,
        &resolved_tree,
        &diff_entries,
    );
    let mut out = reconcile_tier1_ast_diff_parallel(&changed_files, &ast_rules, &diff_cfg);
    out.blocking_violations.extend(unscannable_violations);
    Ok(out)
}
