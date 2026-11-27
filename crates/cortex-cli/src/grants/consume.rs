//! Target classification (`path_namei.rs` + `lstat` + `.cortex/managed.lock.json`),
//! two-phase multi-target batch verification, atomic `--once` consumption (`flock` + `O_CREAT|O_EXCL`),
//! and `Stop` hook receipt verification for Phase 1C (`guard_core.rs` / `stop_gate.rs`).

#![forbid(unsafe_code)]

use crate::grants::store::{
    GrantStoreError, acquire_grants_lock, claim_once_receipt_atomic, load_grants_key_readonly,
    load_verified_consumed_once_receipts, load_verified_workspace_grants,
    load_verified_write_receipts, record_write_receipt_locked,
    save_verified_workspace_grants_locked,
};
use crate::harnesses::path_namei::{
    normalize_lexical_abs, normalized_home_roots, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail,
};
use crate::upgrade::manifest::{ManifestError, load_manifest_nofollow};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::{
    EventsStore, GovernanceEventRecord, QueuedEventEnvelope, append_event_jsonl_line,
    grant_audit_action,
};
use cortex_core::grants::{
    ActiveGrant, ConsumedOnceReceipt, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantTarget, GrantTier, GrantWriteReceipt, classify_canonical_path, classify_raw_rel_segments,
    eq_path_ci, format_unix_to_rfc3339_utc, grant_covers_git_action, grant_covers_path,
    is_grant_currently_valid, is_standing_grant_overdue, normalize_unicode_nfc_path,
    strip_path_prefix_ci, validate_raw_grant_target,
};
use cortex_core::ipc_auth::constant_time_eq;
use std::collections::HashSet;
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

/// Single access requirement passed into [`check_and_consume_grants_for_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchGrantRequirement {
    Path {
        canonical_path: String,
        workspace_rel_path: Option<String>,
        tier: GrantTier,
        capability: GrantCapability,
    },
    GitLocal {
        action: GitLocalAction,
    },
}

/// Outcome of evaluating a multi-target batch against verified workspace grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchGrantDecision {
    Allowed {
        matched_grant_ids: Vec<String>,
        consumed_once_ids: Vec<String>,
    },
    Denied {
        code: String,
        reason: String,
    },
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

/// Resolve and classify `raw_target` for `workspace_root` using `path_namei.rs` ancestor-anchored
/// resolution, `lstat` component inspection, Unicode NFC normalization, and dynamic
/// `.cortex/managed.lock.json` (`Tier 0`) checking (`Tier 1 > Tier 0 > Tier 2B > Tier 2A > Normal`).
pub fn classify_target_for_workspace(
    raw_target: &str,
    workspace_root: &Path,
    home_dir: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<ClassifiedTarget, String> {
    validate_raw_grant_target(raw_target)?;
    let managed_entries = load_managed_entries_strict(workspace_root)?;

    let ws_canon_path = fs::canonicalize(workspace_root).ok();
    let ws_canon = canonical_workspace_root_str(workspace_root);
    let home_roots = collect_home_roots(home_dir);
    let cortex_home_roots = collect_cortex_home_roots(cortex_home, home_dir);

    let stripped = cortex_core::grants::strip_file_uri_prefix(raw_target);
    let norm = stripped.replace('\\', "/");

    let (abs_raw, raw_tier) = if let Some(after_tilde) = norm.strip_prefix("~/") {
        let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) else {
            return Err("POLICY_TAMPER_DETECTED: cannot expand `~/` when HOME is unset".to_string());
        };
        let home_lex = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
        let expanded = format!("{home_lex}/{after_tilde}");
        (expanded, GrantTier::NormalWorkspace)
    } else if norm.starts_with('/') {
        (norm.clone(), GrantTier::NormalWorkspace)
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
        let r_tier = classify_raw_rel_segments(&norm, &managed_entries);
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

    let canon_tier = classify_canonical_path(
        &canonical_path,
        &ws_canon,
        &home_roots,
        &cortex_home_roots,
        &managed_entries,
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

/// Fail-closed check whether the current process is a subagent or has unverifiable OS ancestry (`TM-28`).
pub fn check_non_subagent_for_grant_use() -> Result<(), String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process("grant_use")
}

fn find_overdue_standing_grant_for_req<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
) -> Option<&'a ActiveGrant> {
    let BatchGrantRequirement::Path {
        canonical_path,
        tier: GrantTier::Tier2Grantable,
        capability,
        ..
    } = req
    else {
        return None;
    };
    grants.iter().find(|g| {
        is_standing_grant_overdue(g, now_unix) && grant_covers_path(g, canonical_path, *capability)
    })
}

fn deny_for_unmatched_with_grants(
    grants: &[ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
) -> BatchGrantDecision {
    if let Some(overdue) = find_overdue_standing_grant_for_req(grants, req, now_unix) {
        return BatchGrantDecision::Denied {
            code: "STANDING_GRANT_REVIEW_OVERDUE".to_string(),
            reason: format!(
                "STANDING_GRANT_REVIEW_OVERDUE: standing grant `{}` for `{}` exceeded its review horizon and is suspended until renewed. Ask the human user to run `cortex grant review {}` (or `cortex grant revoke {}`) in their terminal.",
                overdue.grant_id,
                overdue.target.display_summary(),
                overdue.grant_id,
                overdue.grant_id
            ),
        };
    }
    deny_for_unmatched(std::slice::from_ref(req))
}

fn grant_matches_req_target_and_cap(g: &ActiveGrant, req: &BatchGrantRequirement) -> bool {
    match req {
        BatchGrantRequirement::Path {
            canonical_path,
            tier,
            capability,
            ..
        } => {
            if !tier.is_grantable() {
                false
            } else if *tier == GrantTier::Tier2SensitiveBreakGlass
                && g.tier != GrantTier::Tier2SensitiveBreakGlass
            {
                // Tier 2A recursive grants NEVER cover Tier 2B targets (`ADR-0002` deny-overrides-allow).
                false
            } else {
                grant_covers_path(g, canonical_path, *capability)
            }
        }
        BatchGrantRequirement::GitLocal { action } => grant_covers_git_action(g, *action),
    }
}

fn find_expired_matching_grants<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
) -> Vec<&'a ActiveGrant> {
    grants
        .iter()
        .filter(|g| {
            g.status == GrantStatus::Active
                && g.expires_at_unix.is_some_and(|exp| now_unix > exp)
                && grant_matches_req_target_and_cap(g, req)
        })
        .collect()
}

fn find_matching_grant_for_req<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
    session_id: Option<&str>,
) -> Option<&'a ActiveGrant> {
    // Prefer reusable grants (Ttl/Session/Standing) over `Once` so we never burn a `--once` pad unnecessarily.
    let mut best_once: Option<&'a ActiveGrant> = None;
    for g in grants {
        if !is_grant_currently_valid(g, now_unix, session_id) {
            continue;
        }
        if grant_matches_req_target_and_cap(g, req) {
            if matches!(g.duration, GrantDuration::Once { .. }) {
                if best_once.is_none() {
                    best_once = Some(g);
                }
            } else {
                return Some(g);
            }
        }
    }
    best_once
}

fn generate_runtime_audit_entry_id(prefix: &str) -> String {
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    format!("{prefix}-{}", nonce[..12].to_ascii_uppercase())
}

fn append_grant_queue_event(
    grants_dir: &Path,
    workspace_ns: &str,
    grant: &ActiveGrant,
    event_kind: &str,
    decision: &str,
    exit_code: i32,
    now_iso: &str,
) {
    let Some(cortex_home) = grants_dir.parent() else {
        return;
    };
    let queue_path = cortex_home.join("queue").join("events.jsonl");
    let event_id = format!(
        "EV-GRT-{}-{}",
        grant.grant_id,
        now_iso.replace([':', '-', '.'], "")
    );
    let detail_json = serde_json::json!({
        "grant_id": grant.grant_id,
        "tier": grant.tier.as_str(),
        "capability": grant.capability.as_str(),
        "target": grant.target.display_summary(),
        "mode": grant.duration.mode_str(),
    })
    .to_string();
    let _ = append_event_jsonl_line(
        &queue_path,
        &QueuedEventEnvelope::Governance(GovernanceEventRecord {
            event_id,
            namespace: workspace_ns.to_string(),
            harness: "pre_tool_use".to_string(),
            event_kind: event_kind.to_string(),
            decision: decision.to_string(),
            exit_code,
            rule_or_uid: Some(grant.grant_id.clone()),
            detail_json,
            created_at: now_iso.to_string(),
        }),
    );
}

fn open_runtime_events_store(grants_dir: &Path) -> Result<Option<EventsStore>, String> {
    let Some(cortex_home) = grants_dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let events_db = cortex_home.join("events.sqlite");
    EventsStore::open(&events_db).map(Some).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed opening grant audit ledger `{}`: {e}",
            events_db.display()
        )
    })
}

/// Persist a grant lifecycle runtime event (`used`, `consumed`, or `expired`) into BOTH the
/// `StatelessZeroModel` JSONL queue and the hash-chained `audit_ledger` inside `events.sqlite`
/// (`M7`, `ADR-0002` guardrail #5).
fn persist_grant_runtime_audit(
    grants_dir: &Path,
    ev_store_opt: Option<&EventsStore>,
    workspace_ns: &str,
    grant: &ActiveGrant,
    verb: &str,
    now_unix: u64,
    now_iso: &str,
) -> Result<(), String> {
    let queue_kind = if grant.tier == GrantTier::Tier2SensitiveBreakGlass {
        format!("break_glass_grant_{verb}")
    } else {
        format!("grant_{verb}")
    };
    let (decision, exit_code) = if verb == "expired" {
        ("deny", 78)
    } else {
        ("allow", 0)
    };
    append_grant_queue_event(
        grants_dir,
        workspace_ns,
        grant,
        &queue_kind,
        decision,
        exit_code,
        now_iso,
    );

    let Some(ev_store) = ev_store_opt else {
        return Ok(());
    };
    if verb == "consumed" {
        ev_store
            .mark_access_grant_consumed(&grant.grant_id, now_iso)
            .map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: failed marking grant `{}` consumed in events.sqlite: {e}",
                    grant.grant_id
                )
            })?;
    } else if verb == "expired" {
        ev_store
            .expire_stale_access_grants(workspace_ns, now_unix)
            .map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: failed expiring stale grants in events.sqlite: {e}"
                )
            })?;
    }

    let action = grant_audit_action(grant.tier, verb);
    let prefix = match verb {
        "consumed" => "AUD-CON",
        "expired" => "AUD-EXP",
        _ => "AUD-USE",
    };
    let detail = serde_json::json!({
        "grant_id": grant.grant_id,
        "tier": grant.tier.as_str(),
        "capability": grant.capability.as_str(),
        "target": grant.target.display_summary(),
        "mode": grant.duration.mode_str(),
        "expires_at": grant.expires_at,
    })
    .to_string();
    ev_store
        .record_grant_audit_entry(
            &generate_runtime_audit_entry_id(prefix),
            "pre_tool_use",
            &action,
            Some(&grant.grant_id),
            workspace_ns,
            &detail,
            now_iso,
        )
        .map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: failed persisting `{action}` audit ledger entry for `{}`: {e}",
                grant.grant_id
            )
        })?;
    Ok(())
}

fn record_expired_matches_on_denial(
    grants_dir: &Path,
    grants: &[ActiveGrant],
    req: &BatchGrantRequirement,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<(), String> {
    let expired = find_expired_matching_grants(grants, req, now_unix);
    if expired.is_empty() {
        return Ok(());
    }
    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let ev_store_opt = open_runtime_events_store(grants_dir)?;
    for g in expired {
        persist_grant_runtime_audit(
            grants_dir,
            ev_store_opt.as_ref(),
            workspace_ns,
            g,
            "expired",
            now_unix,
            &now_iso,
        )?;
    }
    Ok(())
}

/// Evaluate a multi-target batch with strict **all-targets-must-pass conjunction** (`TM-13`),
/// pre-creation `lstat` symlink re-walk (`TM-07`), atomic `--once` consumption under `flock(LOCK_EX)`
/// + `O_CREAT|O_EXCL` (`TM-18`), and MAC'd write receipt emission for `Stop` hook parity (`TM-25`).
///
/// NOTE: Callers in `PreToolUse` MUST verify subagent quarantine (`check_non_subagent_for_grant_use`)
/// before invoking this function (or deny immediately on subagent taint).
#[allow(clippy::too_many_arguments)]
pub fn check_and_consume_grants_for_batch(
    grants_dir: &Path,
    _workspace_root: &Path,
    workspace_ns: &str,
    session_id: Option<&str>,
    head_oid: Option<&str>,
    requirements: &[BatchGrantRequirement],
    now_unix: u64,
) -> BatchGrantDecision {
    if requirements.is_empty() {
        return BatchGrantDecision::Allowed {
            matched_grant_ids: Vec::new(),
            consumed_once_ids: Vec::new(),
        };
    }

    // Phase 1: Unconditional Tier-1 / Tier-0 Deny-Overrides-Allow floor (zero store I/O!).
    for req in requirements {
        if let BatchGrantRequirement::Path {
            canonical_path,
            tier,
            ..
        } = req
        {
            match tier {
                GrantTier::Tier1CortexInvariant => {
                    return BatchGrantDecision::Denied {
                        code: "NON_GRANTABLE_INVARIANT".to_string(),
                        reason: format!(
                            "NON_GRANTABLE_INVARIANT: target `{canonical_path}` is a Tier-1 protected invariant and can never be granted"
                        ),
                    };
                }
                GrantTier::Tier0ManagedTemplate => {
                    return BatchGrantDecision::Denied {
                        code: "MANAGED_BY_CORTEX_UPGRADE".to_string(),
                        reason: format!(
                            "MANAGED_BY_CORTEX_UPGRADE: target `{canonical_path}` is owned by .cortex/managed.lock.json (run `cortex upgrade`)"
                        ),
                    };
                }
                GrantTier::NormalWorkspace
                | GrantTier::Tier2Grantable
                | GrantTier::Tier2SensitiveBreakGlass => {}
            }
        }
    }

    // Phase 2: Re-walk `lstat` component-by-component on every path target (`TM-07`).
    for req in requirements {
        if let BatchGrantRequirement::Path { canonical_path, .. } = req
            && let Err(msg) = verify_no_materialized_symlink_components(canonical_path, None)
        {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
    }

    // Phase 3: Read-only verified load + pre-check conjunction (zero `--once` consumed if anything fails!).
    let initial_snap = match load_verified_workspace_grants(grants_dir, workspace_ns) {
        Ok(Some(s)) => s,
        Ok(None) => return deny_for_unmatched(requirements),
        Err(e) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: e.to_string(),
            };
        }
    };

    let mut needs_lock = false;
    let mut initial_matched_ids = Vec::new();
    for req in requirements {
        let Some(g) = find_matching_grant_for_req(&initial_snap.grants, req, now_unix, session_id)
        else {
            if let Err(msg) = record_expired_matches_on_denial(
                grants_dir,
                &initial_snap.grants,
                req,
                workspace_ns,
                now_unix,
            ) {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
            return deny_for_unmatched_with_grants(&initial_snap.grants, req, now_unix);
        };
        // Also check pre-creation anchor integrity if grant carries `anchor_ancestor`.
        if let GrantTarget::Path {
            anchor_ancestor: Some(anc),
            ..
        } = &g.target
            && let BatchGrantRequirement::Path { canonical_path, .. } = req
            && let Err(msg) = verify_no_materialized_symlink_components(canonical_path, Some(anc))
        {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
        if matches!(g.duration, GrantDuration::Once { .. }) {
            needs_lock = true;
        }
        if matches!(
            req,
            BatchGrantRequirement::Path {
                capability: GrantCapability::FsWrite,
                workspace_rel_path: Some(_),
                ..
            }
        ) && head_oid.is_some()
        {
            needs_lock = true;
        }
        if !initial_matched_ids.contains(&g.grant_id) {
            initial_matched_ids.push(g.grant_id.clone());
        }
    }

    if !needs_lock {
        let now_iso = format_unix_to_rfc3339_utc(now_unix);
        let ev_store_opt = match open_runtime_events_store(grants_dir) {
            Ok(s) => s,
            Err(msg) => {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
        };
        for gid in &initial_matched_ids {
            if let Some(g) = initial_snap.grants.iter().find(|x| &x.grant_id == gid)
                && let Err(msg) = persist_grant_runtime_audit(
                    grants_dir,
                    ev_store_opt.as_ref(),
                    workspace_ns,
                    g,
                    "used",
                    now_unix,
                    &now_iso,
                )
            {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
        }
        return BatchGrantDecision::Allowed {
            matched_grant_ids: initial_matched_ids,
            consumed_once_ids: Vec::new(),
        };
    }

    // Phase 4: Exclusive `flock(LOCK_EX)` re-verification + atomic `--once` consumption + `Stop` receipts.
    let _lock = match acquire_grants_lock(grants_dir) {
        Ok(l) => l,
        Err(e) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: e.to_string(),
            };
        }
    };

    let key = match load_grants_key_readonly(grants_dir) {
        Ok(Some(k)) => k,
        Ok(None) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: "POLICY_TAMPER_DETECTED: grants.key missing under lock".to_string(),
            };
        }
        Err(e) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: e.to_string(),
            };
        }
    };

    let mut snap = match load_verified_workspace_grants(grants_dir, workspace_ns) {
        Ok(Some(s)) => s,
        Ok(None) => return deny_for_unmatched(requirements),
        Err(e) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: e.to_string(),
            };
        }
    };

    // Re-match EVERY requirement under lock.
    let mut matched_ids = Vec::new();
    let mut once_targets: Vec<(String, String)> = Vec::new(); // (grant_id, canonical_rel_or_abs)
    let mut seen_once: HashSet<String> = HashSet::new();
    let mut write_receipt_specs: Vec<(String, String, GrantTier, Option<u64>)> = Vec::new();

    for req in requirements {
        let Some(g) = find_matching_grant_for_req(&snap.grants, req, now_unix, session_id) else {
            if let Err(msg) =
                record_expired_matches_on_denial(grants_dir, &snap.grants, req, workspace_ns, now_unix)
            {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
            return deny_for_unmatched_with_grants(&snap.grants, req, now_unix);
        };
        if !matched_ids.contains(&g.grant_id) {
            matched_ids.push(g.grant_id.clone());
        }
        if matches!(g.duration, GrantDuration::Once { .. }) && seen_once.insert(g.grant_id.clone()) {
            let rel_or_abs = match req {
                BatchGrantRequirement::Path {
                    workspace_rel_path: Some(rel),
                    ..
                } => rel.clone(),
                BatchGrantRequirement::Path { canonical_path, .. } => canonical_path.clone(),
                BatchGrantRequirement::GitLocal { action } => {
                    format!("git_local:{}", action.as_str())
                }
            };
            once_targets.push((g.grant_id.clone(), rel_or_abs));
        }
        if let BatchGrantRequirement::Path {
            capability: GrantCapability::FsWrite,
            workspace_rel_path: Some(rel),
            tier,
            ..
        } = req
        {
            write_receipt_specs.push((g.grant_id.clone(), rel.clone(), *tier, g.expires_at_unix));
        }
    }

    // Open the audit ledger BEFORE consuming any `--once` receipt so tampered/unwritable
    // `events.sqlite` fails closed before burning a single-use grant (`M7`).
    let ev_store_opt = match open_runtime_events_store(grants_dir) {
        Ok(s) => s,
        Err(msg) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
    };

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let effective_head = head_oid.unwrap_or("NO_HEAD").to_string();
    let mut consumed_once_ids = Vec::new();

    for (gid, rel_path) in &once_targets {
        let mut receipt = ConsumedOnceReceipt {
            grant_id: gid.clone(),
            workspace_ns: workspace_ns.to_string(),
            head_oid: effective_head.clone(),
            canonical_rel_path: rel_path.clone(),
            session_id: session_id.map(ToOwned::to_owned),
            consumed_at: now_iso.clone(),
            consumed_at_unix: now_unix,
            mac_hex: String::new(),
        };
        match claim_once_receipt_atomic(grants_dir, &key, &mut receipt) {
            Ok(_) => consumed_once_ids.push(gid.clone()),
            Err(GrantStoreError::AlreadyConsumed(msg)) => {
                return BatchGrantDecision::Denied {
                    code: "ACCESS_GRANT_ALREADY_CONSUMED".to_string(),
                    reason: msg,
                };
            }
            Err(e) => {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: e.to_string(),
                };
            }
        }
    }

    if !consumed_once_ids.is_empty() {
        for g in &mut snap.grants {
            if consumed_once_ids.contains(&g.grant_id) {
                g.status = GrantStatus::Consumed;
                g.consumed_at = Some(now_iso.clone());
                g.use_count = g.use_count.saturating_add(1);
                if let Err(msg) = persist_grant_runtime_audit(
                    grants_dir,
                    ev_store_opt.as_ref(),
                    workspace_ns,
                    g,
                    "consumed",
                    now_unix,
                    &now_iso,
                ) {
                    return BatchGrantDecision::Denied {
                        code: "POLICY_TAMPER_DETECTED".to_string(),
                        reason: msg,
                    };
                }
            }
        }
        snap.updated_at = now_iso.clone();
        if let Err(e) = save_verified_workspace_grants_locked(grants_dir, &key, &mut snap) {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: e.to_string(),
            };
        }
    }

    if let Some(oid) = head_oid {
        for (gid, rel, tier, exp_unix) in write_receipt_specs {
            let mut wr = GrantWriteReceipt {
                grant_id: gid,
                workspace_ns: workspace_ns.to_string(),
                head_oid: oid.to_string(),
                canonical_rel_path: rel,
                tier,
                session_id: session_id.map(ToOwned::to_owned),
                issued_at: now_iso.clone(),
                issued_at_unix: now_unix,
                expires_at_unix: exp_unix,
                mac_hex: String::new(),
            };
            if let Err(e) = record_write_receipt_locked(grants_dir, &key, &mut wr) {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: e.to_string(),
                };
            }
        }
    }

    // Record `GRANT_USED` / `BREAK_GLASS_GRANT_USED` for every reusable matched grant in the locked path.
    for gid in &matched_ids {
        if consumed_once_ids.contains(gid) {
            continue;
        }
        if let Some(g) = snap.grants.iter().find(|x| &x.grant_id == gid)
            && let Err(msg) = persist_grant_runtime_audit(
                grants_dir,
                ev_store_opt.as_ref(),
                workspace_ns,
                g,
                "used",
                now_unix,
                &now_iso,
            )
        {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
    }

    BatchGrantDecision::Allowed {
        matched_grant_ids: matched_ids,
        consumed_once_ids,
    }
}

fn deny_for_unmatched(reqs: &[BatchGrantRequirement]) -> BatchGrantDecision {
    let has_2b = reqs.iter().any(|r| {
        matches!(
            r,
            BatchGrantRequirement::Path {
                tier: GrantTier::Tier2SensitiveBreakGlass,
                ..
            }
        )
    });
    if has_2b {
        let target_desc = reqs
            .iter()
            .find_map(|r| match r {
                BatchGrantRequirement::Path {
                    canonical_path,
                    tier: GrantTier::Tier2SensitiveBreakGlass,
                    ..
                } => Some(canonical_path.as_str()),
                _ => None,
            })
            .unwrap_or("<sensitive>");
        BatchGrantDecision::Denied {
            code: "TIER2_SENSITIVE_BREAK_GLASS".to_string(),
            reason: format!(
                "TIER2_SENSITIVE_BREAK_GLASS: target `{target_desc}` is a sensitive secret/persistence file denied by default. Call `cortex_request_access` for single-file ephemeral break-glass approval (requires human `/dev/tty` `--ack-secret-risk` + PIN + verbatim path)."
            ),
        }
    } else {
        let target_desc = reqs
            .first()
            .map(|r| match r {
                BatchGrantRequirement::Path { canonical_path, .. } => canonical_path.clone(),
                BatchGrantRequirement::GitLocal { action } => {
                    format!("git_local:{}", action.as_str())
                }
            })
            .unwrap_or_else(|| "<target>".to_string());
        BatchGrantDecision::Denied {
            code: "ACCESS_GRANT_REQUIRED".to_string(),
            reason: format!(
                "ACCESS_GRANT_REQUIRED: target `{target_desc}` is Tier-2 protected by default with no active grant. Call MCP tool `cortex_request_access` and present the returned `cortex grant approve <ID> ...` command to the human operator."
            ),
        }
    }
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
    if current_head_oid.trim().is_empty() {
        return false;
    }
    let Ok(classified) = classify_target_for_workspace(rel_path, workspace_root, home_dir, cortex_home) else {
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
