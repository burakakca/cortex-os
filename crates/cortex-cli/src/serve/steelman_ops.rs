//! Daemon `cortex_steelman_challenge` execution, bounded workspace tracked-file caching,
//! confined `PROVISIONAL` `draft_adr_path` auditing, unified DTO mapping, and sanitized
//! prunable `governance_events` provenance recording (`ADR-20261223-4A6AF8`).

#![forbid(unsafe_code)]

use super::backend_ops::run_blocking_safe;
use super::backend_ops_policy::{
    compute_adr_dirs_stat_fingerprint, is_adr_dirs_fingerprint_cache_safe,
};
use super::{
    CachedWorkspaceAdrUids, CortexCoreBackend, FileStatFingerprint, MAX_POLICY_CACHE_WORKSPACES,
    monotonic_iso8601_utc,
};
use crate::ipc::{SteelmanRequest, SteelmanResponse, current_euid};
use cortex_core::adr_health::steelman_drift::{
    DEFAULT_STEELMAN_DRIFT_BUDGET, GitTrackedFilesSnapshot, collect_git_tracked_files_bounded,
};
use cortex_core::exocortex_dialectic::format_prior_failure_entry;
use cortex_core::exocortex_steelman_draft::{
    DraftAdrError, ValidatedDraftAdr, load_and_validate_draft_adr,
};
use cortex_core::{
    DEFAULT_STEELMAN_SCIP_DEADLINE, EventsStore, GovernanceEventRecord, RepoPathPolicy,
    Reversibility, Sensitivity, SteelmanChallengeOptions, SteelmanChallengeResponse,
    SteelmanDriftContext, SteelmanRequest as CoreSteelmanRequest, effective_repo_scip_ceiling,
    enrich_steelman_with_packs_scoped_bounded, execute_steelman_challenge_with_options,
    verify_no_symlink_chain_full,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const GIT_FILES_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_GIT_POINTER_FILE_BYTES: u64 = 4096;
const MAX_GIT_HEAD_FILE_BYTES: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitIndexStatFingerprint {
    head: Option<FileStatFingerprint>,
    resolved_ref: Option<FileStatFingerprint>,
    packed_refs: Option<FileStatFingerprint>,
    index: Option<FileStatFingerprint>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedGitTrackedFiles {
    fingerprint: GitIndexStatFingerprint,
    captured_at: Instant,
    snapshot: Arc<GitTrackedFilesSnapshot>,
}

fn stat_fp_from_meta(meta: &fs::Metadata) -> FileStatFingerprint {
    FileStatFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        mtime_secs: meta.mtime(),
        mtime_nanos: meta.mtime_nsec(),
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
        len: meta.len(),
    }
}

fn stat_regular_file_nofollow(path: &Path) -> Option<Option<FileStatFingerprint>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                None
            } else {
                Some(Some(stat_fp_from_meta(&meta)))
            }
        }
    }
}

fn read_bounded_regular_utf8_nofollow(
    path: &Path,
    max_bytes: u64,
    expected_euid: u32,
) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.uid() != expected_euid
        || meta.len() > max_bytes
    {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.uid() != expected_euid || fmeta.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::new();
    (&file).take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > max_bytes || bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Resolve `(worktree_git_dir, common_git_dir)` under `workspace_root` strictly without
/// following symlinks and enforcing current-user EUID ownership.
fn resolve_git_dirs_nofollow(workspace_root: &Path, expected_euid: u32) -> Option<(PathBuf, PathBuf)> {
    let dot_git = workspace_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || meta.uid() != expected_euid {
        return None;
    }
    if meta.is_dir() {
        return Some((dot_git.clone(), dot_git));
    }
    if !meta.file_type().is_file() {
        return None;
    }
    let pointer = read_bounded_regular_utf8_nofollow(&dot_git, MAX_GIT_POINTER_FILE_BYTES, expected_euid)?;
    let raw_target = pointer
        .lines()
        .next()?
        .trim()
        .strip_prefix("gitdir:")?
        .trim();
    if raw_target.is_empty() || raw_target.contains('\0') {
        return None;
    }
    let worktree_git_dir = if Path::new(raw_target).is_absolute() {
        PathBuf::from(raw_target)
    } else {
        workspace_root.join(raw_target)
    };
    let wt_meta = fs::symlink_metadata(&worktree_git_dir).ok()?;
    if wt_meta.file_type().is_symlink() || !wt_meta.is_dir() || wt_meta.uid() != expected_euid {
        return None;
    }
    let commondir_file = worktree_git_dir.join("commondir");
    let common_git_dir = match read_bounded_regular_utf8_nofollow(
        &commondir_file,
        MAX_GIT_POINTER_FILE_BYTES,
        expected_euid,
    ) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return None;
            }
            let cand = if Path::new(trimmed).is_absolute() {
                PathBuf::from(trimmed)
            } else {
                worktree_git_dir.join(trimmed)
            };
            let cm = fs::symlink_metadata(&cand).ok()?;
            if cm.file_type().is_symlink() || !cm.is_dir() || cm.uid() != expected_euid {
                return None;
            }
            cand
        }
        None => worktree_git_dir.clone(),
    };
    Some((worktree_git_dir, common_git_dir))
}

fn compute_git_index_stat_fingerprint(
    workspace_root: &Path,
    expected_euid: u32,
) -> Option<GitIndexStatFingerprint> {
    let (wt_git_dir, common_git_dir) = resolve_git_dirs_nofollow(workspace_root, expected_euid)?;
    let head_path = wt_git_dir.join("HEAD");
    let head = stat_regular_file_nofollow(&head_path)?;
    let resolved_ref = if head.is_some() {
        let head_text = read_bounded_regular_utf8_nofollow(
            &head_path,
            MAX_GIT_HEAD_FILE_BYTES,
            expected_euid,
        )?;
        let first_line = head_text.lines().next().unwrap_or("").trim();
        if let Some(raw_ref) = first_line.strip_prefix("ref:") {
            let ref_rel = raw_ref.trim();
            if ref_rel.starts_with("refs/")
                && !ref_rel.contains("..")
                && !ref_rel.contains('\\')
                && !ref_rel.chars().any(char::is_control)
            {
                let common_ref = stat_regular_file_nofollow(&common_git_dir.join(ref_rel))?;
                if common_ref.is_some() {
                    common_ref
                } else {
                    stat_regular_file_nofollow(&wt_git_dir.join(ref_rel))?
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let packed_refs = stat_regular_file_nofollow(&common_git_dir.join("packed-refs"))?;
    let index = stat_regular_file_nofollow(&wt_git_dir.join("index"))?;
    Some(GitIndexStatFingerprint {
        head,
        resolved_ref,
        packed_refs,
        index,
    })
}

fn draft_err_to_backend_string(err: DraftAdrError) -> String {
    match err {
        DraftAdrError::InvalidParams(m) => {
            if m.starts_with("INVALID_PARAMS") {
                m
            } else {
                format!("INVALID_PARAMS: {m}")
            }
        }
        DraftAdrError::LintFailed(m) => {
            if m.starts_with("ADR_LINT_FAILED") {
                m
            } else {
                format!("ADR_LINT_FAILED: {m}")
            }
        }
        DraftAdrError::EgressDenied(m) => {
            if m.starts_with("POLICY_EGRESS_DENIED") {
                m
            } else {
                format!("POLICY_EGRESS_DENIED: {m}")
            }
        }
        DraftAdrError::PolicyTamper(m) => {
            if m.starts_with("POLICY_TAMPER_DETECTED") {
                m
            } else {
                format!("POLICY_TAMPER_DETECTED: {m}")
            }
        }
    }
}

/// Priority-ordered cap on total blind spots surfaced in [`SteelmanResponse::blind_spots`].
/// Core rubric, draft-audit, risk-lens, drift, and rejected-option findings precede SCIP-impact
/// and cartridge pack blind spots so high-severity warnings are never truncated by pack checklists.
const MAX_STEELMAN_BLIND_SPOTS: usize = 10;

/// Unified DTO mapper shared across daemon `exec_steelman` and stateless offline Steelman
/// responses, chaining rubric, draft-audit, risk-lens, drift, rejected-option, SCIP-impact,
/// and relevance-gated pack blind spots in priority order alongside `revocation_kind`-tagged
/// `prior_failures`.
pub(crate) fn map_steelman_challenge_to_response(
    out: SteelmanChallengeResponse,
    suggested_adr_uid: Option<String>,
    offline_prefix: Option<&str>,
) -> SteelmanResponse {
    let blind_spots = out
        .blind_spot_rubric
        .iter()
        .map(|b| {
            format!(
                "[{}: {}] {} (Anchor: {})",
                b.slot, b.category, b.challenge_question, b.anchored_evidence
            )
        })
        .chain(out.draft_audit_blind_spots.iter().cloned())
        .chain(out.risk_lens_blind_spots.iter().cloned())
        .chain(out.drift_blind_spots.iter().cloned())
        .chain(out.rejected_option_blind_spots.iter().cloned())
        .chain(out.scip_impact_blind_spots.iter().cloned())
        .chain(out.pack_blind_spots.iter().cloned())
        .take(MAX_STEELMAN_BLIND_SPOTS)
        .collect();

    let guardian_domains = out
        .guardian_alerts
        .iter()
        .map(|g| format!("{} ({})", g.domain, g.sensitivity))
        .chain(
            out.active_pack_ids
                .iter()
                .map(|pid| format!("cartridge:{pid}")),
        )
        .collect();

    let counter_thesis = match offline_prefix {
        Some(prefix) => format!("{prefix} {}", out.counter_thesis),
        None => out.counter_thesis,
    };

    SteelmanResponse {
        counter_thesis,
        blind_spots,
        guardian_domains,
        active_pack_ids: out.active_pack_ids,
        pack_blind_spots: out.pack_blind_spots,
        relevant_axioms: out
            .cited_axioms
            .iter()
            .map(|a| format!("[{}] {} (weight={:.2})", a.id, a.statement, a.weight))
            .collect(),
        prior_failures: out
            .revoked_decisions
            .iter()
            .map(format_prior_failure_entry)
            .collect(),
        reversibility: out.reversibility.as_str().to_string(),
        requires_checklist_coverage: out.requires_explicit_rationale,
        dropped_pack_ids: out.dropped_pack_ids,
        suggested_adr_uid,
        scip_timed_out: out.scip_timed_out,
        scip_timeout_cause: out.scip_timeout_cause,
    }
}

impl CortexCoreBackend {
    /// Resolve occupied ADR UIDs under `workspace_root` using a bounded `O_NOFOLLOW`
    /// stat-fingerprint cache, failing closed with `POLICY_TAMPER_DETECTED` on symlink/EUID tamper.
    pub(crate) fn load_cached_workspace_adr_uids(
        &self,
        workspace_root: &Path,
    ) -> Result<Option<Arc<std::collections::HashSet<String>>>, String> {
        let fp_before = compute_adr_dirs_stat_fingerprint(workspace_root);
        let cache_key = workspace_root.to_path_buf();
        if let Some(ref fp) = fp_before {
            let guard = self.adr_uid_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&cache_key).filter(|c| c.fingerprint == *fp) {
                return Ok(Some(Arc::clone(&cached.occupied_upper_uids)));
            }
        }
        let scanned = match cortex_core::scan_workspace_adr_uids_nofollow(workspace_root) {
            Ok(set) => Arc::new(set),
            Err(cortex_core::AdrScanError::Tamper(msg)) => return Err(msg),
            Err(cortex_core::AdrScanError::LimitOrIo(_)) => return Ok(None),
        };
        if let Some(fp_b) = fp_before
            && let Some(fp_after) = compute_adr_dirs_stat_fingerprint(workspace_root)
            && fp_after == fp_b
            && is_adr_dirs_fingerprint_cache_safe(&fp_after)
        {
            let mut guard = self.adr_uid_cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_POLICY_CACHE_WORKSPACES && !guard.contains_key(&cache_key) {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedWorkspaceAdrUids {
                    fingerprint: fp_after,
                    occupied_upper_uids: Arc::clone(&scanned),
                },
            );
        }
        Ok(Some(scanned))
    }

    pub(crate) fn suggest_adr_uid_for_steelman(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
    ) -> Result<Option<String>, String> {
        let occupied_disk_opt = self.load_cached_workspace_adr_uids(workspace_root)?;
        let Some(occupied_disk) = occupied_disk_opt else {
            return Ok(None);
        };
        let (yyyymmdd, _) = cortex_core::current_utc_yyyymmdd_and_iso_date();
        let conn = self
            .engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("steelman_challenge DB acquire failed: {e}"))?;
        let suggested = cortex_core::generate_collision_safe_adr_uid_with(&yyyymmdd, |cand| {
            if occupied_disk.contains(&cand.to_ascii_uppercase()) {
                return Ok(true);
            }
            cortex_core::db::namespace_has_uid_ci(&conn, authorized_namespace, cand)
                .map_err(|e| format!("SQLite UID collision check failed: {e}"))
        })
        .ok();
        Ok(suggested)
    }

    fn load_cached_git_tracked_files(
        &self,
        workspace_root: &Path,
        deadline: Instant,
        expected_euid: u32,
    ) -> Option<Arc<GitTrackedFilesSnapshot>> {
        let fp_before = compute_git_index_stat_fingerprint(workspace_root, expected_euid);
        let cache_key = workspace_root.to_path_buf();
        if let Some(ref fp) = fp_before {
            let guard = self.git_files_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&cache_key)
                && cached.fingerprint == *fp
                && cached.captured_at.elapsed() < GIT_FILES_CACHE_TTL
            {
                return Some(Arc::clone(&cached.snapshot));
            }
        }
        let snap_raw = collect_git_tracked_files_bounded(workspace_root, deadline);
        if !snap_raw.has_git {
            return None;
        }
        let snap = Arc::new(snap_raw);
        if let Some(fp_b) = fp_before
            && let Some(fp_after) = compute_git_index_stat_fingerprint(workspace_root, expected_euid)
            && fp_after == fp_b
        {
            let mut guard = self.git_files_cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_POLICY_CACHE_WORKSPACES && !guard.contains_key(&cache_key) {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedGitTrackedFiles {
                    fingerprint: fp_after,
                    captured_at: Instant::now(),
                    snapshot: Arc::clone(&snap),
                },
            );
        }
        Some(snap)
    }

    /// Resolve sibling `events.sqlite` strictly for file-backed `cortex.sqlite` engines
    /// (returns `None` for `:memory:` DBs in tests and evals).
    fn resolve_file_backed_events_db_path(&self) -> Option<PathBuf> {
        let conn = self.engine.cortex_pool().acquire().ok()?;
        let mut stmt = conn.prepare("PRAGMA database_list;").ok()?;
        let mut rows = stmt.query([]).ok()?;
        while let Ok(Some(row)) = rows.next() {
            if row.get::<_, String>(1).unwrap_or_default() == "main" {
                let file_path: String = row.get(2).unwrap_or_default();
                let trimmed = file_path.trim();
                if !trimmed.is_empty() {
                    return Path::new(trimmed).parent().map(|p| p.join("events.sqlite"));
                }
            }
        }
        None
    }

    /// Record a sanitized prunable `governance_events` provenance receipt for file-backed daemon
    /// Steelman invocations (`decision = "recorded"`, `exit_code = 0`). Fails closed strictly on
    /// symlink/non-regular/EUID tamper on `events.sqlite` and degrades silently on `SQLITE_BUSY`,
    /// read-only directories, or OS sandbox `EPERM`.
    fn record_steelman_provenance_receipt(
        &self,
        authorized_namespace: &str,
        egress_mode: &str,
        now_iso: &str,
        out: &SteelmanChallengeResponse,
        validated_draft: Option<&ValidatedDraftAdr>,
        suggested_adr_uid: Option<&str>,
    ) -> Result<(), String> {
        let Some(events_db) = self.resolve_file_backed_events_db_path() else {
            return Ok(());
        };
        let expected_euid = current_euid();
        if let Err(err) = verify_no_symlink_chain_full(&events_db) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: events.sqlite symlink verification failed: {err}"
            ));
        }
        if let Some(parent) = events_db.parent()
            && !parent.as_os_str().is_empty()
        {
            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    let is_disallowed_symlink = meta.file_type().is_symlink()
                        && !cortex_core::is_macos_os_root_symlink(parent);
                    let is_dir_ok = meta.is_dir()
                        || (meta.file_type().is_symlink()
                            && cortex_core::is_macos_os_root_symlink(parent));
                    if is_disallowed_symlink || !is_dir_ok {
                        return Err(
                            "POLICY_TAMPER_DETECTED: events.sqlite parent directory is invalid or symlinked"
                                .to_string(),
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Ok(()),
            }
        }
        match fs::symlink_metadata(&events_db) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || !meta.file_type().is_file()
                    || meta.uid() != expected_euid
                {
                    return Err(
                        "POLICY_TAMPER_DETECTED: events.sqlite is a symlink, non-regular file, or owned by another user"
                            .to_string(),
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Ok(()),
        }

        let store = match EventsStore::open(&events_db) {
            Ok(s) => s,
            Err(err) => {
                let raw = err.to_string();
                if raw.contains("POLICY_TAMPER_DETECTED") || raw.contains("symlink") {
                    return Err(format!("POLICY_TAMPER_DETECTED: {raw}"));
                }
                return Ok(());
            }
        };

        let rule_or_uid = match validated_draft {
            Some(draft) => (draft.sensitivity != Sensitivity::LocalOnly).then(|| draft.uid.clone()),
            None => suggested_adr_uid.map(ToOwned::to_owned),
        };
        let nonce = crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| now_iso.replace([':', '.', '-'], ""));
        let event_id = format!("steelman-{}", &nonce[..nonce.len().min(24)]);
        let detail_json = serde_json::json!({
            "reversibility": out.reversibility.as_str(),
            "has_draft": validated_draft.is_some(),
            "requires_explicit_rationale": out.requires_explicit_rationale,
            "egress_mode": egress_mode,
        })
        .to_string();

        let rec = GovernanceEventRecord {
            event_id,
            namespace: authorized_namespace.to_string(),
            harness: "mcp_steelman_challenge".to_string(),
            event_kind: "steelman_challenge".to_string(),
            decision: "recorded".to_string(),
            exit_code: 0,
            rule_or_uid,
            detail_json,
            created_at: now_iso.to_string(),
        };
        let _ = store.record_governance_event(&rec);
        Ok(())
    }

    pub(crate) fn exec_steelman(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SteelmanRequest,
    ) -> Result<SteelmanResponse, String> {
        run_blocking_safe(|| {
            let _fg_guard = self.foreground_activity.enter();
            self.sync_external_sqlite_wal()?;
            let bundle =
                self.load_verified_workspace_bundle_full(workspace_root, Some(egress_mode), true)?;
            self.sync_verified_bundle_constitution(authorized_namespace, &bundle)?;
            let (constitution, policy_lock, packs) =
                (bundle.effective_constitution, bundle.policy_lock, bundle.packs);
            let repo_ceiling = effective_repo_scip_ceiling(
                Some(&constitution),
                policy_lock.as_ref(),
            );
            let repo_policy = policy_lock
                .as_ref()
                .and_then(|l| RepoPathPolicy::from_controls(&l.effective_controls).ok())
                .unwrap_or_else(RepoPathPolicy::empty);

            let expected_euid = current_euid();
            let validated_draft = match req.draft_adr_path.as_deref() {
                Some(raw_path) => Some(
                    load_and_validate_draft_adr(
                        workspace_root,
                        raw_path,
                        egress_mode,
                        expected_euid,
                        &repo_policy,
                    )
                    .map_err(draft_err_to_backend_string)?,
                ),
                None => None,
            };

            let mut rev = req
                .reversibility
                .parse::<Reversibility>()
                .unwrap_or(Reversibility::OneWayDoor);
            if validated_draft
                .as_ref()
                .is_some_and(|d| d.declared_reversibility == Some(Reversibility::OneWayDoor))
            {
                rev = Reversibility::OneWayDoor;
            }

            let core_req = CoreSteelmanRequest {
                decision_summary: &req.decision_summary,
                reversibility: rev,
                namespace: authorized_namespace,
                egress_mode,
            };
            let head = self.engine.decision_head();
            let now_iso = self
                .now_iso_override
                .clone()
                .unwrap_or_else(monotonic_iso8601_utc);

            let code_pool_opt =
                if egress_mode != "strictly_local" && repo_ceiling == Sensitivity::LocalOnly {
                    None
                } else {
                    self.engine.code_pool()
                };
            let git_snap_deadline = Instant::now() + DEFAULT_STEELMAN_DRIFT_BUDGET;
            let git_snap_opt =
                self.load_cached_git_tracked_files(workspace_root, git_snap_deadline, expected_euid);
            let drift_ctx = git_snap_opt.as_ref().map(|snap| SteelmanDriftContext {
                canon_ws_root: workspace_root,
                git_snap: snap.as_ref(),
                drift_code_pool: code_pool_opt,
                expected_euid,
                budget: DEFAULT_STEELMAN_DRIFT_BUDGET,
            });

            let mut out = execute_steelman_challenge_with_options(
                self.engine.cortex_pool(),
                None,
                self.engine.rcu(),
                self.engine.embedder().as_ref(),
                Some(head.as_ref()),
                self.engine.cache(),
                &constitution,
                &core_req,
                &SteelmanChallengeOptions {
                    changed_files: &req.changed_files,
                    now_iso_opt: Some(now_iso.as_str()),
                    draft: validated_draft.as_ref(),
                    drift_ctx,
                    prebuilt_drift: None,
                    live_snapshot_for_draft: true,
                },
            )
            .map_err(|e| format!("steelman_challenge failed: {e}"))?;

            let scip_deadline = Instant::now() + DEFAULT_STEELMAN_SCIP_DEADLINE;
            enrich_steelman_with_packs_scoped_bounded(
                &mut out,
                &packs,
                code_pool_opt,
                &constitution,
                &req.changed_files,
                authorized_namespace,
                egress_mode,
                Some(scip_deadline),
            )
            .map_err(|e| format!("steelman_challenge pack enrichment failed: {e}"))?;

            let draft_globs: &[String] = validated_draft
                .as_ref()
                .map(|d| d.path_globs.as_slice())
                .unwrap_or(&[]);
            cortex_core::exocortex_risk_lenses::apply_repo_policy_protected_path_lens_with_globs(
                &mut out,
                &req.changed_files,
                draft_globs,
                egress_mode,
                &repo_policy,
            );

            let suggested_adr_uid =
                self.suggest_adr_uid_for_steelman(workspace_root, authorized_namespace)?;
            self.record_steelman_provenance_receipt(
                authorized_namespace,
                egress_mode,
                &now_iso,
                &out,
                validated_draft.as_ref(),
                suggested_adr_uid.as_deref(),
            )?;

            Ok(map_steelman_challenge_to_response(out, suggested_adr_uid, None))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::CortexEngine;
    use std::os::unix::fs::symlink;

    #[test]
    fn file_backed_steelman_records_sanitized_governance_event_and_blocks_symlink_tamper() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-sm-ev-{}", &nonce[..10]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("ch");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let canon_ws = fs::canonicalize(&ws).unwrap();

        let local_draft = "---\nuid: ADR-20261223-SECRET\ntitle: \"Private Local\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: local_only\n---\n\n# Local\n\n## Decision\n\nPrivate body.\n";
        fs::write(canon_ws.join("docs/adr/ADR-20261223-SECRET.md"), local_draft).unwrap();

        let db_path = ch.join("cortex.sqlite");
        let eng = Arc::new(
            CortexEngine::open(&db_path, None, None, None, 2).expect("open file-backed engine"),
        );
        let backend = CortexCoreBackend::new(eng).with_cortex_home(&ch);

        // 1. Plain Steelman records `event_kind = steelman_challenge`, `decision = recorded`, `exit_code = 0`.
        let resp = backend
            .exec_steelman(
                &canon_ws,
                "ws:ev-test",
                "cloud_llm",
                &SteelmanRequest {
                    decision_summary: "RAW_PROSE_MUST_NOT_APPEAR_IN_EVENTS".to_string(),
                    reversibility: "one_way_door".to_string(),
                    namespace: None,
                    changed_files: Vec::new(),
                    draft_adr_path: None,
                },
            )
            .expect("plain steelman succeeds");
        assert!(resp.suggested_adr_uid.is_some());

        // 2. Local-only draft under strictly_local records receipt with `rule_or_uid = None` (never leaks local_only UID).
        let _ = backend
            .exec_steelman(
                &canon_ws,
                "ws:ev-test",
                "strictly_local",
                &SteelmanRequest {
                    decision_summary: "Audit private draft".to_string(),
                    reversibility: "one_way_door".to_string(),
                    namespace: None,
                    changed_files: Vec::new(),
                    draft_adr_path: Some("docs/adr/ADR-20261223-SECRET.md".to_string()),
                },
            )
            .expect("local draft under strictly_local succeeds");

        let events_db = ch.join("events.sqlite");
        let conn = rusqlite::Connection::open(&events_db).expect("open events.sqlite");
        let mut stmt = conn
            .prepare(
                "SELECT event_kind, decision, exit_code, rule_or_uid, detail_json FROM governance_events WHERE namespace = 'ws:ev-test' ORDER BY id ASC",
            )
            .unwrap();
        let rows: Vec<(String, String, i32, Option<String>, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2, "expected 2 steelman provenance rows: {rows:?}");
        for (kind, dec, exit_code, uid_opt, detail) in &rows {
            assert_eq!(kind, "steelman_challenge");
            assert_eq!(dec, "recorded");
            assert_eq!(*exit_code, 0);
            assert!(!detail.contains("RAW_PROSE_MUST_NOT_APPEAR_IN_EVENTS"));
            assert!(!detail.contains("ADR-20261223-SECRET"));
            assert!(uid_opt.as_deref() != Some("ADR-20261223-SECRET"));
        }
        assert!(rows[0].3.is_some(), "plain call records suggested_adr_uid");
        assert!(rows[1].3.is_none(), "local_only draft call must omit rule_or_uid");
        drop(stmt);
        drop(conn);

        // 3. Symlinked `events.sqlite` fails closed with `POLICY_TAMPER_DETECTED`.
        let decoy = base.join("decoy.sqlite");
        fs::write(&decoy, b"").unwrap();
        fs::remove_file(&events_db).unwrap();
        symlink(&decoy, &events_db).unwrap();
        let tamper_err = backend
            .exec_steelman(
                &canon_ws,
                "ws:ev-test",
                "cloud_llm",
                &SteelmanRequest {
                    decision_summary: "Check symlink tamper".to_string(),
                    reversibility: "one_way_door".to_string(),
                    namespace: None,
                    changed_files: Vec::new(),
                    draft_adr_path: None,
                },
            )
            .expect_err("symlinked events.sqlite must fail closed");
        assert!(tamper_err.contains("POLICY_TAMPER_DETECTED"), "{tamper_err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn map_steelman_challenge_caps_blind_spots_in_priority_order() {
        use cortex_core::exocortex::{BlindSpotDimension, SteelmanChallengeResponse};
        use cortex_core::Reversibility;

        let dim = |slot: u8| BlindSpotDimension {
            slot,
            category: "Core".to_string(),
            challenge_question: format!("Rubric Q{slot}"),
            anchored_evidence: format!("Anchor {slot}"),
        };
        let out = SteelmanChallengeResponse {
            decision_summary: "Update snapshot framing".to_string(),
            reversibility: Reversibility::OneWayDoor,
            counter_thesis: "Consider migration risk.".to_string(),
            blind_spot_rubric: [dim(1), dim(2), dim(3)],
            guardian_alerts: Vec::new(),
            cited_axioms: Vec::new(),
            revoked_decisions: Vec::new(),
            requires_explicit_rationale: true,
            active_pack_ids: vec!["pack-a".to_string()],
            dropped_pack_ids: Vec::new(),
            pack_blind_spots: vec![
                "[pack-a] Pack 1".to_string(),
                "[pack-a] Pack 2".to_string(),
                "[pack-a] Pack 3".to_string(),
            ],
            scip_impact_blind_spots: vec![
                "SCIP 1".to_string(),
                "SCIP 2".to_string(),
            ],
            risk_lens_blind_spots: vec![
                "RISK 1".to_string(),
                "RISK 2".to_string(),
            ],
            drift_blind_spots: vec![
                "DRIFT 1".to_string(),
                "DRIFT 2".to_string(),
            ],
            rejected_option_blind_spots: vec![
                "REJECTED 1".to_string(),
                "REJECTED 2".to_string(),
            ],
            draft_audit_blind_spots: vec![
                "AUDIT 1".to_string(),
                "AUDIT 2".to_string(),
            ],
            scip_timed_out: false,
            scip_timeout_cause: None,
        };

        let resp = map_steelman_challenge_to_response(out, None, None);
        assert_eq!(resp.blind_spots.len(), MAX_STEELMAN_BLIND_SPOTS);
        assert!(resp.blind_spots[0].starts_with("[1: Core]"));
        assert_eq!(resp.blind_spots[3], "AUDIT 1");
        assert_eq!(resp.blind_spots[4], "AUDIT 2");
        assert_eq!(resp.blind_spots[5], "RISK 1");
        assert_eq!(resp.blind_spots[6], "RISK 2");
        assert_eq!(resp.blind_spots[7], "DRIFT 1");
        assert_eq!(resp.blind_spots[8], "DRIFT 2");
        assert_eq!(resp.blind_spots[9], "REJECTED 1");
    }

    #[test]
    fn map_steelman_challenge_slots_rejected_options_before_scip_and_packs() {
        use cortex_core::exocortex::{BlindSpotDimension, SteelmanChallengeResponse};
        use cortex_core::Reversibility;

        let dim = |slot: u8| BlindSpotDimension {
            slot,
            category: "Core".to_string(),
            challenge_question: format!("Rubric Q{slot}"),
            anchored_evidence: format!("Anchor {slot}"),
        };
        let out = SteelmanChallengeResponse {
            decision_summary: "Propose external policy DSL".to_string(),
            reversibility: Reversibility::OneWayDoor,
            counter_thesis: "Consider prior rejections.".to_string(),
            blind_spot_rubric: [dim(1), dim(2), dim(3)],
            guardian_alerts: Vec::new(),
            cited_axioms: Vec::new(),
            revoked_decisions: Vec::new(),
            requires_explicit_rationale: true,
            active_pack_ids: vec!["pack-a".to_string()],
            dropped_pack_ids: Vec::new(),
            pack_blind_spots: vec!["PACK 1".to_string()],
            scip_impact_blind_spots: vec!["SCIP 1".to_string()],
            risk_lens_blind_spots: Vec::new(),
            drift_blind_spots: vec!["DRIFT 1".to_string()],
            rejected_option_blind_spots: vec!["REJECTED 1".to_string(), "REJECTED 2".to_string()],
            draft_audit_blind_spots: Vec::new(),
            scip_timed_out: false,
            scip_timeout_cause: None,
        };

        let resp = map_steelman_challenge_to_response(out, None, None);
        assert_eq!(resp.blind_spots.len(), 8);
        assert_eq!(resp.blind_spots[3], "DRIFT 1");
        assert_eq!(resp.blind_spots[4], "REJECTED 1");
        assert_eq!(resp.blind_spots[5], "REJECTED 2");
        assert_eq!(resp.blind_spots[6], "SCIP 1");
        assert_eq!(resp.blind_spots[7], "PACK 1");
    }
}
