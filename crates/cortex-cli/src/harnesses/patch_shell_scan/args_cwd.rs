//! Working-directory extraction, canonicalization, conflict tainting, and relative target
//! rebasing for tool payloads across harnesses.

#![forbid(unsafe_code)]

use crate::harnesses::path_namei::{
    normalize_lexical_rel, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail,
};
use crate::harnesses::path_policy::{
    PathContext, extract_ws_rel_segments_ctx, is_windows_drive_path,
};
use cortex_core::grants::{eq_path_ci, strip_file_uri_prefix, strip_path_prefix_ci};
use serde_json::Value;

pub(crate) fn norm_key_alnum(k: &str) -> String {
    k.bytes()
        .filter(|b| *b != b'_' && *b != b'-')
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

pub(crate) fn get_unique_str_norm<'a>(
    map: &'a serde_json::Map<String, Value>,
    canonical_norm_keys: &[&str],
) -> Result<Option<&'a str>, &'static str> {
    let mut matched = 0usize;
    let mut found: Option<&'a str> = None;
    for (k, v) in map {
        let nk = norm_key_alnum(k);
        if !canonical_norm_keys.contains(&nk.as_str()) {
            continue;
        }
        matched += 1;
        if matched > 1 {
            return Err("duplicate or conflicting alias keys");
        }
        if !v.is_null() {
            found = Some(v.as_str().ok_or("parameter must be a string")?);
        }
    }
    Ok(found)
}

pub(crate) fn is_cwd_rel_tainted(rel: Option<&[String]>, ctx: &PathContext<'_>) -> bool {
    rel.is_some_and(|segs| {
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        !refs.is_empty()
            && cortex_core::classify_ws_rel_segments_with_policy(&refs, &ctx.policy)
                != cortex_core::GrantTier::NormalWorkspace
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CwdSource {
    SpecificToolInput,
    SecondaryToolInput,
    Envelope,
}

fn collect_shell_args_cwds<'a>(
    val: &'a Value,
    depth: usize,
    is_top_level: bool,
    out: &mut Vec<(CwdSource, &'a str)>,
) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let nk = norm_key_alnum(k);
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        if matches!(nk.as_str(), "cwdoverride" | "workdir" | "workingdirectory") {
                            out.push((CwdSource::SpecificToolInput, trimmed));
                        } else if matches!(nk.as_str(), "cwd" | "worktree")
                            && !(is_top_level && depth == 0)
                        {
                            out.push((CwdSource::SecondaryToolInput, trimmed));
                        }
                    }
                } else if v.is_object() || v.is_array() {
                    collect_shell_args_cwds(v, depth + 1, is_top_level, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_shell_args_cwds(item, depth + 1, is_top_level, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_envelope_cwds<'a>(
    payload: &'a Value,
    include_soft_envelope_cwd: bool,
    out: &mut Vec<&'a str>,
) {
    let Some(map) = payload.as_object() else {
        return;
    };
    for (k, v) in map {
        let nk = norm_key_alnum(k);
        let is_explicit = matches!(nk.as_str(), "workingdirectory" | "cwdoverride" | "workdir");
        let is_soft = include_soft_envelope_cwd && nk == "envelopecwd";
        if (is_explicit || is_soft)
            && let Some(s) = v.as_str()
        {
            let cleaned = strip_file_uri_prefix(s);
            if !cleaned.is_empty() {
                out.push(cleaned);
            }
        }
    }
}

pub(crate) fn canonicalize_ws_cwd_segments(raw_cwd: &str, ctx: &PathContext<'_>) -> Option<Vec<String>> {
    let _lex_segs = extract_ws_rel_segments_ctx(raw_cwd, ctx)?;
    let trimmed = strip_file_uri_prefix(raw_cwd.trim()).replace('\\', "/");
    let raw_path = std::path::Path::new(&trimmed);
    let abs_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        ctx.ws_root.join(raw_path)
    };
    if let Ok(meta) = std::fs::symlink_metadata(&abs_path)
        && meta.file_type().is_symlink()
        && std::fs::canonicalize(&abs_path).is_err()
    {
        return None;
    }
    let abs_str = abs_path.to_string_lossy().replace('\\', "/");
    let canon = resolve_kernel_abs_preserving_tail(&abs_str)?;
    let ws_ref = ctx.ws_canon.as_deref().unwrap_or(&ctx.ws_lex);
    if eq_path_ci(&canon, ws_ref) || eq_path_ci(&canon, &ctx.ws_lex) {
        return Some(Vec::new());
    }
    let rel = strip_path_prefix_ci(&canon, ws_ref)
        .or_else(|| strip_path_prefix_ci(&canon, &ctx.ws_lex))?;
    let canon_segs = normalize_lexical_rel(&rel)?;
    if !raw_path.is_absolute()
        && rejects_raw_ancestor_symlinks_before_dotdot(
            ctx.ws_root,
            ctx.ws_canon_path.as_deref(),
            &trimmed,
        )
    {
        return None;
    }
    Some(canon_segs)
}

#[derive(Debug, Default)]
pub(crate) struct ExtractedArgsCwd {
    pub(crate) rel: Option<Vec<String>>,
    pub(crate) tainted: bool,
    pub(crate) envelope_only: bool,
}

pub(crate) fn extract_shell_args_cwd(
    payload: &Value,
    args: &Value,
    is_top_level_payload: bool,
    ctx: &PathContext<'_>,
) -> ExtractedArgsCwd {
    let mut found = Vec::new();
    collect_shell_args_cwds(args, 0, is_top_level_payload, &mut found);
    if !is_top_level_payload
        && let Some(map) = payload.as_object()
    {
        for (k, v) in map {
            let nk = norm_key_alnum(k);
            if matches!(nk.as_str(), "workingdirectory" | "cwdoverride" | "workdir")
                && let Some(s) = v.as_str()
            {
                let cleaned = strip_file_uri_prefix(s);
                if !cleaned.is_empty() {
                    found.push((CwdSource::SpecificToolInput, cleaned));
                }
            } else if nk == "envelopecwd"
                && let Some(s) = v.as_str()
            {
                let cleaned = strip_file_uri_prefix(s);
                if !cleaned.is_empty() {
                    found.push((CwdSource::Envelope, cleaned));
                }
            }
        }
    }
    if found.is_empty() {
        return ExtractedArgsCwd::default();
    }
    let envelope_only = found.iter().all(|(src, _)| *src == CwdSource::Envelope);
    let mut resolved: Vec<(CwdSource, bool, Vec<String>)> = Vec::with_capacity(found.len());
    for (src, raw_cwd) in found {
        let Some(segs) = canonicalize_ws_cwd_segments(raw_cwd, ctx) else {
            return ExtractedArgsCwd { rel: None, tainted: true, envelope_only };
        };
        let is_abs = std::path::Path::new(strip_file_uri_prefix(raw_cwd.trim())).is_absolute();
        resolved.push((src, is_abs, segs));
    }
    let has_specific = resolved.iter().any(|(s, _, _)| *s == CwdSource::SpecificToolInput);
    let all_specific_abs = has_specific
        && resolved
            .iter()
            .filter(|(s, _, _)| *s == CwdSource::SpecificToolInput)
            .all(|(_, abs, _)| *abs);
    let mut chosen: Option<Vec<String>> = None;
    for (src, _is_abs, segs) in resolved {
        if src == CwdSource::Envelope && has_specific {
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let env_protected = !refs.is_empty()
                && (cortex_core::classify_ws_rel_segments_with_policy(&refs, &ctx.policy)
                    != cortex_core::GrantTier::NormalWorkspace
                    || cortex_core::grants::is_protected_ancestor_ws_segments_with_policy(
                        &refs,
                        Some(ctx.ws_root),
                        &ctx.policy,
                    )
                    || ctx.matches_managed_ancestor_segments(&refs));
            if env_protected {
                return ExtractedArgsCwd { rel: None, tainted: true, envelope_only: false };
            }
            if segs.is_empty() || all_specific_abs {
                continue;
            }
        }
        match &chosen {
            Some(prev) if prev != &segs => {
                return ExtractedArgsCwd { rel: None, tainted: true, envelope_only };
            }
            Some(_) => {}
            None => chosen = Some(segs),
        }
    }
    let segs = chosen.unwrap_or_default();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let tainted = !refs.is_empty()
        && cortex_core::classify_ws_rel_segments_with_policy(&refs, &ctx.policy)
            != cortex_core::GrantTier::NormalWorkspace;
    ExtractedArgsCwd { rel: Some(segs), tainted, envelope_only }
}

pub(crate) fn is_relative_target_str(raw: &str) -> bool {
    let norm = strip_file_uri_prefix(raw.trim()).replace('\\', "/");
    !norm.is_empty()
        && !norm.starts_with('/')
        && !norm.starts_with('~')
        && !is_windows_drive_path(&norm)
}

pub(crate) fn rebase_relative_targets_with_cwd(
    targets: &[&str],
    cwd_rel: &[String],
) -> Vec<String> {
    if cwd_rel.is_empty() {
        return Vec::new();
    }
    let prefix = cwd_rel.join("/");
    let mut out = Vec::new();
    for &t in targets {
        let norm = t.trim().replace('\\', "/");
        if norm.is_empty()
            || norm.starts_with('/')
            || norm.starts_with('~')
            || is_windows_drive_path(&norm)
        {
            continue;
        }
        out.push(format!("{prefix}/{}", norm.trim_start_matches("./")));
    }
    out
}

#[derive(Clone)]
pub(crate) enum WorkflowStepCwd<'a> {
    Inherit,
    Chain(Vec<&'a str>),
    Conflict,
}

#[derive(Clone, Copy)]
pub(crate) enum WorkflowStepTargetKind {
    File,
    Dir,
    Patch,
}

#[derive(Default)]
pub(crate) struct WorkflowScopedItems<'a> {
    pub(crate) cmds: Vec<(WorkflowStepCwd<'a>, &'a str)>,
    pub(crate) targets: Vec<(WorkflowStepCwd<'a>, WorkflowStepTargetKind, &'a str)>,
}

pub(crate) fn collect_workflow_scoped_items<'a>(
    val: &'a Value,
    depth: usize,
    inherited: &WorkflowStepCwd<'a>,
    out: &mut WorkflowScopedItems<'a>,
) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Object(map) => {
            let mut local: Option<&'a str> = None;
            let mut conflict = false;
            for (k, v) in map {
                let nk = norm_key_alnum(k);
                if matches!(nk.as_str(), "cwd" | "workingdirectory" | "workdir" | "cwdoverride")
                    && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    if local.is_some_and(|prev| prev != s) {
                        conflict = true;
                    }
                    local = Some(s);
                }
            }
            let eff = if conflict {
                WorkflowStepCwd::Conflict
            } else if let Some(s) = local {
                if !is_relative_target_str(s) {
                    WorkflowStepCwd::Chain(vec![s])
                } else {
                    match inherited {
                        WorkflowStepCwd::Conflict => WorkflowStepCwd::Conflict,
                        WorkflowStepCwd::Inherit => WorkflowStepCwd::Chain(vec![s]),
                        WorkflowStepCwd::Chain(prev) => {
                            let mut next = prev.clone();
                            next.push(s);
                            WorkflowStepCwd::Chain(next)
                        }
                    }
                }
            } else {
                inherited.clone()
            };
            for (k, v) in map {
                let nk = norm_key_alnum(k);
                if matches!(nk.as_str(), "run" | "command" | "cmd" | "commandline" | "script")
                    && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    out.cmds.push((eff.clone(), s));
                } else if matches!(
                    nk.as_str(),
                    "filepath" | "path" | "targetfile" | "file" | "filename" | "destination"
                        | "dest" | "source" | "src" | "from" | "to" | "uri" | "target"
                        | "scriptpath" | "notebookpath" | "absolutepath" | "targetpath"
                        | "srcpath" | "sourcepath" | "destpath" | "oldpath" | "newpath"
                        | "output" | "outputpath" | "outpath"
                ) && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    out.targets.push((eff.clone(), WorkflowStepTargetKind::File, s));
                } else if matches!(
                    nk.as_str(),
                    "files" | "paths" | "filepaths" | "targetfiles" | "targets" | "uris"
                        | "destinations" | "changedfiles" | "activepaths"
                ) && let Some(arr) = v.as_array()
                {
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.targets.push((eff.clone(), WorkflowStepTargetKind::File, s));
                        } else if item.is_object() || item.is_array() {
                            collect_workflow_scoped_items(item, depth + 1, &eff, out);
                        }
                    }
                } else if matches!(
                    nk.as_str(),
                    "directory" | "dir" | "searchdir" | "dirpath" | "folder" | "searchpath"
                        | "directorypath"
                ) && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    out.targets.push((eff.clone(), WorkflowStepTargetKind::Dir, s));
                } else if matches!(nk.as_str(), "directories" | "dirs")
                    && let Some(arr) = v.as_array()
                {
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.targets.push((eff.clone(), WorkflowStepTargetKind::Dir, s));
                        } else if item.is_object() || item.is_array() {
                            collect_workflow_scoped_items(item, depth + 1, &eff, out);
                        }
                    }
                } else if matches!(nk.as_str(), "patch" | "patchtext" | "diff" | "unifieddiff")
                    && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    out.targets.push((eff.clone(), WorkflowStepTargetKind::Patch, s));
                } else if v.is_object() || v.is_array() {
                    collect_workflow_scoped_items(v, depth + 1, &eff, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_workflow_scoped_items(item, depth + 1, inherited, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn resolve_workflow_step_cwd_rel(
    chain: &[&str],
    top_cwd_rel: Option<&[String]>,
    ctx: &PathContext<'_>,
) -> Option<Vec<String>> {
    let mut cur: Option<Vec<String>> = top_cwd_rel.map(|s| s.to_vec());
    for &raw in chain {
        let norm = raw.trim().replace('\\', "/");
        cur = if !norm.starts_with('/')
            && !norm.starts_with('~')
            && !is_windows_drive_path(&norm)
            && let Some(ref base) = cur
            && !base.is_empty()
        {
            let joined = format!("{}/{}", base.join("/"), norm.trim_start_matches("./"));
            Some(canonicalize_ws_cwd_segments(&joined, ctx)?)
        } else {
            Some(canonicalize_ws_cwd_segments(raw, ctx)?)
        };
    }
    cur
}
