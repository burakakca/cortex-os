//! Target classification (`path_namei.rs` + `lstat` + `.cortex/managed.lock.json`)
//! and `Stop` hook receipt verification for scoped access grants (`ADR-0002`, `ADR-0011`).

#![forbid(unsafe_code)]

use crate::grants::consume::{BatchGrantRequirement, find_matching_grant_for_req};
use crate::grants::store::{
    load_grants_key_readonly, load_verified_consumed_once_receipts, load_verified_workspace_grants,
    load_verified_write_receipts,
};
use crate::harnesses::path_namei::{
    normalize_lexical_abs, normalized_home_roots, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail,
};
use crate::upgrade::manifest::{ManifestError, load_manifest_nofollow};
use cortex_core::RepoPathPolicy;
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantStatus, GrantTier, OperationKind,
    classify_canonical_path_for_op, classify_raw_rel_segments_for_op, eq_path_ci,
    normalize_unicode_nfc_path, strip_path_prefix_ci, validate_raw_grant_target,
};
use cortex_core::ipc_auth::constant_time_eq;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Fully resolved & classified target returned by [`classify_target_for_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedTarget {
    pub tier: GrantTier,
    pub canonical_path: String,
    pub workspace_rel_path: Option<String>,
    pub anchor_ancestor: Option<String>,
    pub rel_tail: Option<String>,
    pub is_existing_dir: bool,
    pub is_existing_file: bool,
    pub saw_symlink: bool,
}

#[cfg(target_os = "macos")]
fn is_macos_os_root_symlink(path: &Path) -> bool {
    let expected = match path.to_str() {
        Some("/tmp") => "private/tmp",
        Some("/var") => "private/var",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_os_root_symlink(_path: &Path) -> bool {
    false
}

/// Resolve canonical workspace root string (normalized POSIX slashes).
pub fn canonical_workspace_root_str(workspace_root: &Path) -> String {
    if let Ok(canon) = fs::canonicalize(workspace_root) {
        return normalize_lexical_abs(&canon.to_string_lossy().replace('\\', "/"));
    }
    let abs = if workspace_root.is_absolute() {
        workspace_root.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(workspace_root)
    } else {
        workspace_root.to_path_buf()
    };
    let s = normalize_lexical_abs(&abs.to_string_lossy().replace('\\', "/"));
    resolve_kernel_abs_preserving_tail(&s).unwrap_or(s)
}

/// Compute normalized `$HOME` root variants (lexical + canonical).
pub fn collect_home_roots(home_dir: Option<&Path>) -> Vec<String> {
    home_dir.map(normalized_home_roots).unwrap_or_default()
}

/// Compute normalized `$CORTEX_HOME` root variants (lexical + canonical).
pub fn collect_cortex_home_roots(
    cortex_home: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<String> {
    let mut roots = Vec::new();
    let mut push_path = |p: &Path| {
        for r in normalized_home_roots(p) {
            if !roots.contains(&r) {
                roots.push(r);
            }
        }
    };
    if let Some(ch) = cortex_home.filter(|p| !p.as_os_str().is_empty()) {
        push_path(ch);
    }
    if let Some(h) = home_dir.filter(|p| !p.as_os_str().is_empty()) {
        push_path(&h.join(".cortex"));
    }
    roots
}

/// Load managed relative entries from `.cortex/managed.lock.json` via `O_NOFOLLOW`.
/// Fails closed (`Err`) if `.cortex/managed.lock.json` is tampered/symlinked/malformed.
pub fn load_managed_entries_strict(workspace_root: &Path) -> Result<Vec<String>, String> {
    match load_manifest_nofollow(workspace_root) {
        Ok(Some(manifest)) => Ok(manifest.entries.keys().cloned().collect()),
        Ok(None) => Ok(Vec::new()),
        Err(ManifestError::TamperedOrMalformed(msg)) => Err(msg),
        Err(ManifestError::Io(msg)) => Err(format!(
            "POLICY_TAMPER_DETECTED: failed reading .cortex/managed.lock.json: {msg}"
        )),
    }
}

struct LstatInspection {
    anchor_ancestor: Option<String>,
    rel_tail: Option<String>,
    is_existing_dir: bool,
    is_existing_file: bool,
    saw_symlink: bool,
}

/// Walk `raw_abs` component-by-component with `lstat` to compute:
/// - whether any existing component is a symlink (ignoring macOS `/tmp`/`/var`/`/etc` OS mounts),
/// - deepest existing non-symlink canonical ancestor + relative tail for pre-creation grants (`TM-07`),
/// - whether the leaf exists as a directory or regular file.
fn inspect_path_components_lstat(raw_abs: &str) -> Result<LstatInspection, String> {
    let mut cur = PathBuf::from("/");
    let mut saw_symlink = false;
    let mut missing = false;
    let mut anchor: Option<String> = None;
    let mut tail_segs: Vec<String> = Vec::new();

    for part in raw_abs.split('/') {
        if matches!(part, "" | ".") {
            continue;
        }
        if missing {
            tail_segs.push(part.to_string());
            continue;
        }
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_os_root_symlink(&cur) {
                    saw_symlink = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                cur.pop();
                let anc = fs::canonicalize(&cur)
                    .map(|p| normalize_lexical_abs(&p.to_string_lossy().replace('\\', "/")))
                    .unwrap_or_else(|_| {
                        normalize_lexical_abs(&cur.to_string_lossy().replace('\\', "/"))
                    });
                anchor = Some(anc);
                tail_segs.push(part.to_string());
                missing = true;
            }
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: lstat failed on `{}`: {e}",
                    cur.display()
                ));
            }
        }
    }

    if missing {
        let rel_tail = (!tail_segs.is_empty()).then(|| tail_segs.join("/"));
        return Ok(LstatInspection {
            anchor_ancestor: anchor,
            rel_tail,
            is_existing_dir: false,
            is_existing_file: false,
            saw_symlink,
        });
    }

    let (is_dir, is_file) = match fs::metadata(&cur) {
        Ok(m) => (m.is_dir(), m.is_file()),
        Err(_) => (false, false),
    };
    Ok(LstatInspection {
        anchor_ancestor: None,
        rel_tail: None,
        is_existing_dir: is_dir,
        is_existing_file: is_file,
        saw_symlink,
    })
}

/// Re-walk every component along `canonical_abs` with `lstat` to defeat pre-creation symlink
/// materialization races (`TM-07`). Fails closed if ANY existing component is a symlink.
pub fn verify_no_materialized_symlink_components(
    canonical_abs: &str,
    anchor_ancestor: Option<&str>,
) -> Result<(), String> {
    if !canonical_abs.starts_with('/') {
        return Err("POLICY_TAMPER_DETECTED: non-absolute canonical path".to_string());
    }
    let mut cur = PathBuf::from("/");
    for part in canonical_abs.split('/') {
        if matches!(part, "" | ".") {
            continue;
        }
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_macos_os_root_symlink(&cur) {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: symlink materialized at `{}` on granted path `{canonical_abs}`",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: lstat re-walk failed at `{}`: {e}",
                    cur.display()
                ));
            }
        }
    }
    if let Some(anc) = anchor_ancestor {
        match fs::symlink_metadata(anc) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            _ => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: pre-creation anchor `{anc}` missing or tampered"
                ));
            }
        }
    }
    Ok(())
}

/// Operation- and policy-aware counterpart of [`classify_target_for_workspace`] applying
/// [`OperationKind`] (`ADR-0020`) and a verified [`RepoPathPolicy`] (`ADR-0011` §2–§3) while
/// combining `raw_tier.max_precedence(canon_tier)` to defeat symlink laundering across tiers.
pub fn classify_target_for_workspace_with_policy_for_op(
    raw_target: &str,
    workspace_root: &Path,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
    policy: &RepoPathPolicy,
    op: OperationKind,
) -> Result<ClassifiedTarget, String> {
    validate_raw_grant_target(raw_target)?;
    let managed_entries = load_managed_entries_strict(workspace_root)?;

    let ws_canon_path = fs::canonicalize(workspace_root).ok();
    let ws_canon = canonical_workspace_root_str(workspace_root);
    let ws_abs_lex_path = if workspace_root.is_absolute() {
        workspace_root.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(workspace_root)
    } else {
        workspace_root.to_path_buf()
    };
    let ws_lex = normalize_lexical_abs(&ws_abs_lex_path.to_string_lossy().replace('\\', "/"));
    let home_roots = collect_home_roots(home_dir);
    let cortex_home_roots = collect_cortex_home_roots(cortex_home, home_dir);

    let stripped = cortex_core::grants::strip_file_uri_prefix(raw_target);
    let norm = stripped.replace('\\', "/");

    let classify_raw_abs = |raw_abs: &str| -> GrantTier {
        let abs_lex = normalize_lexical_abs(raw_abs);
        if let Some(rel) = strip_path_prefix_ci(&abs_lex, &ws_lex)
            .or_else(|| strip_path_prefix_ci(&abs_lex, &ws_canon))
        {
            classify_raw_rel_segments_for_op(&rel, &managed_entries, policy, op)
        } else if eq_path_ci(&abs_lex, &ws_lex) || eq_path_ci(&abs_lex, &ws_canon) {
            if op == OperationKind::Read {
                GrantTier::NormalWorkspace
            } else {
                GrantTier::Tier1CortexInvariant
            }
        } else {
            classify_canonical_path_for_op(
                &abs_lex,
                &ws_canon,
                &home_roots,
                &cortex_home_roots,
                &managed_entries,
                policy,
                op,
            )
        }
    };

    let (abs_raw, raw_tier) = if let Some(after_tilde) = norm.strip_prefix("~/") {
        let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) else {
            return Err(
                "POLICY_TAMPER_DETECTED: cannot expand `~/` when HOME is unset".to_string(),
            );
        };
        let home_lex = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
        let expanded = format!("{home_lex}/{after_tilde}");
        let r_tier = classify_raw_abs(&expanded);
        (expanded, r_tier)
    } else if norm.starts_with('/') {
        let r_tier = classify_raw_abs(&norm);
        (norm.clone(), r_tier)
    } else {
        if rejects_raw_ancestor_symlinks_before_dotdot(
            workspace_root,
            ws_canon_path.as_deref(),
            &norm,
        ) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: raw ancestor symlink traversal rejected for `{raw_target}`"
            ));
        }
        let r_tier = classify_raw_rel_segments_for_op(&norm, &managed_entries, policy, op);
        let joined = format!("{ws_canon}/{}", norm.trim_start_matches('/'));
        (joined, r_tier)
    };

    let LstatInspection {
        anchor_ancestor,
        rel_tail,
        is_existing_dir,
        is_existing_file,
        saw_symlink,
    } = inspect_path_components_lstat(&abs_raw)?;

    let resolved = resolve_kernel_abs_preserving_tail(&abs_raw).ok_or_else(|| {
        format!(
            "POLICY_TAMPER_DETECTED: failed POSIX namei resolution for `{raw_target}` (broken symlink or depth limit)"
        )
    })?;
    let canonical_path = normalize_unicode_nfc_path(&resolved);

    let canon_tier = classify_canonical_path_for_op(
        &canonical_path,
        &ws_canon,
        &home_roots,
        &cortex_home_roots,
        &managed_entries,
        policy,
        op,
    );
    let tier = raw_tier.max_precedence(canon_tier);
    let workspace_rel_path = strip_path_prefix_ci(&canonical_path, &ws_canon);

    Ok(ClassifiedTarget {
        tier,
        canonical_path,
        workspace_rel_path,
        anchor_ancestor,
        rel_tail,
        is_existing_dir,
        is_existing_file,
        saw_symlink,
    })
}

/// Policy-aware counterpart of [`classify_target_for_workspace`] applying a verified
/// [`RepoPathPolicy`] across Layers 4–6 (`ADR-0011` §2–§3) while defaulting to
/// [`OperationKind::Write`].
pub fn classify_target_for_workspace_with_policy(
    raw_target: &str,
    workspace_root: &Path,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
    policy: &RepoPathPolicy,
) -> Result<ClassifiedTarget, String> {
    classify_target_for_workspace_with_policy_for_op(
        raw_target,
        workspace_root,
        home_dir,
        cortex_home,
        policy,
        OperationKind::Write,
    )
}

/// Resolve and classify `raw_target` for `workspace_root` using `path_namei.rs` ancestor-anchored
/// resolution, `lstat` component inspection, Unicode NFC normalization, and dynamic
/// `.cortex/managed.lock.json` (`Tier 0`) checking (`Tier 1 > Tier 0 > Tier 2B > Tier 2A > Normal`).
pub fn classify_target_for_workspace(
    raw_target: &str,
    workspace_root: &Path,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<ClassifiedTarget, String> {
    classify_target_for_workspace_with_policy(
        raw_target,
        workspace_root,
        home_dir,
        cortex_home,
        &RepoPathPolicy::empty(),
    )
}

/// Policy-aware counterpart of [`has_valid_stop_receipt_or_grant`] classifying `rel_path` under
/// `policy` so custom Tier-2A paths accept `HEAD`-bound write receipts while custom Tier-1 paths
/// unconditionally return `false` (`ADR-0011` §3).
#[allow(clippy::too_many_arguments)]
pub fn has_valid_stop_receipt_or_grant_with_policy(
    grants_dir: &Path,
    workspace_root: &Path,
    workspace_ns: &str,
    rel_path: &str,
    current_head_oid: &str,
    session_id: Option<&str>,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
    now_unix: u64,
    policy: &RepoPathPolicy,
) -> bool {
    if current_head_oid.trim().is_empty() {
        return false;
    }
    let Ok(classified) = classify_target_for_workspace_with_policy(
        rel_path,
        workspace_root,
        home_dir,
        cortex_home,
        policy,
    ) else {
        return false;
    };
    if !classified.tier.is_grantable() {
        return false;
    }
    let Some(canon_rel) = classified.workspace_rel_path.as_deref() else {
        return false;
    };

    let Ok(Some(snap)) = load_verified_workspace_grants(grants_dir, workspace_ns) else {
        return false;
    };
    let Ok(Some(key)) = load_grants_key_readonly(grants_dir) else {
        return false;
    };

    // 1. Active non-revoked `FsWrite` grant covering this path.
    let req = BatchGrantRequirement::Path {
        canonical_path: classified.canonical_path.clone(),
        workspace_rel_path: Some(canon_rel.to_string()),
        tier: classified.tier,
        capability: GrantCapability::FsWrite,
    };
    if find_matching_grant_for_req(&snap.grants, &req, now_unix, session_id).is_some() {
        return true;
    }

    let is_revoked_id = |gid: &str| -> bool {
        snap.revoked_tombstones.iter().any(|r| r == gid)
            || snap
                .grants
                .iter()
                .any(|g| g.grant_id == gid && g.status == GrantStatus::Revoked)
    };

    // 2. MAC'd `HEAD`-bound consumed `--once` receipt (`consumed/<grant_id>.used`).
    if let Ok(once_receipts) = load_verified_consumed_once_receipts(grants_dir, &key, workspace_ns) {
        for r in once_receipts {
            if is_revoked_id(&r.grant_id) {
                continue;
            }
            if snap
                .grants
                .iter()
                .find(|g| g.grant_id == r.grant_id)
                .is_some_and(|g| g.capability != GrantCapability::FsWrite)
            {
                continue;
            }
            if !constant_time_eq(r.head_oid.as_bytes(), current_head_oid.as_bytes()) {
                continue;
            }
            if !eq_path_ci(&r.canonical_rel_path, canon_rel) {
                continue;
            }
            if let Some(bound_sid) = r.session_id.as_deref()
                && let Some(cur_sid) = session_id
                && !constant_time_eq(bound_sid.as_bytes(), cur_sid.trim().as_bytes())
            {
                continue;
            }
            return true;
        }
    }

    // 3. MAC'd `HEAD`-bound `GrantWriteReceipt` (`<ws_stem>.receipts.json`).
    if let Ok(write_receipts) = load_verified_write_receipts(grants_dir, &key, workspace_ns) {
        for r in write_receipts {
            if is_revoked_id(&r.grant_id) {
                continue;
            }
            if !constant_time_eq(r.head_oid.as_bytes(), current_head_oid.as_bytes()) {
                continue;
            }
            if !eq_path_ci(&r.canonical_rel_path, canon_rel) {
                continue;
            }
            if let Some(exp) = r.expires_at_unix
                && now_unix > exp
            {
                continue;
            }
            if let Some(bound_sid) = r.session_id.as_deref() {
                let grant_is_session_bound = snap
                    .grants
                    .iter()
                    .find(|g| g.grant_id == r.grant_id)
                    .is_some_and(|g| matches!(g.duration, GrantDuration::Session { .. }));
                match session_id {
                    Some(cur_sid)
                        if cortex_core::grants::is_valid_harness_session_id(cur_sid)
                            && constant_time_eq(bound_sid.as_bytes(), cur_sid.trim().as_bytes()) => {}
                    Some(_) => continue,
                    None if grant_is_session_bound => continue,
                    None => {}
                }
            }
            return true;
        }
    }

    false
}

/// Verify whether `Stop` hook may exempt a modified workspace-relative Tier-2 file (`TM-25`).
///
/// Unconditionally returns `false` for Tier-1, Tier-0, unverified/tampered stores, revoked grants,
/// or mismatched `HEAD` OIDs.
#[allow(clippy::too_many_arguments)]
pub fn has_valid_stop_receipt_or_grant(
    grants_dir: &Path,
    workspace_root: &Path,
    workspace_ns: &str,
    rel_path: &str,
    current_head_oid: &str,
    session_id: Option<&str>,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
    now_unix: u64,
) -> bool {
    has_valid_stop_receipt_or_grant_with_policy(
        grants_dir,
        workspace_root,
        workspace_ns,
        rel_path,
        current_head_oid,
        session_id,
        home_dir,
        cortex_home,
        now_unix,
        &RepoPathPolicy::empty(),
    )
}
