//! Exocortex, transcript-ingest, SCIP sandbox, and shutdown helper methods on [`CortexCoreBackend`].

#![forbid(unsafe_code)]

use super::{
    extract_utterances_from_jsonl_delta, monotonic_iso8601_utc, CachedWorkspacePolicyBundle,
    CortexCoreBackend, FileStatFingerprint, WorkspacePolicyFingerprint,
    MAX_POLICY_CACHE_WORKSPACES,
};
use crate::cli::parse_scip_sensitivity_arg;
use crate::ipc::{
    IngestTranscriptRequest, IngestTranscriptResponse, RelatedRuleCandidateDto, RunScipRequest,
    RunScipResponse, SocraticRequest, SocraticResponse, SteelmanRequest, SteelmanResponse,
    TeachRuleRequest, TeachRuleResponse,
};
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, run_full_scip_pipeline, ScipPipelineContext,
    DEFAULT_SCIP_TIMEOUT, MAX_SCIP_TIMEOUT_SECS, MIN_SCIP_TIMEOUT_SECS,
};
use cortex_core::{
    check_egress_allowed, check_required_axioms, effective_repo_scip_ceiling,
    enrich_steelman_with_packs_scoped_bounded, execute_socratic_explain,
    execute_steelman_challenge, load_packs_from_dir_nofollow,
    merge_personal_profile_into_constitution, resolve_effective_scip_sensitivity,
    verify_policy_lock_nofollow, Constitution, CortexPack, EventsStore, IngestOrigin,
    PersonalProfile, PolicyLockfile, Reversibility, Sensitivity, SocraticExplainRequest,
    SteelmanRequest as CoreSteelmanRequest, TeachRuleError, TeachRuleOptions,
    TeachRuleRequest as CoreTeachRuleRequest, DEFAULT_EVENTS_RETENTION_DAYS,
    DEFAULT_STEELMAN_SCIP_DEADLINE, POLICY_LOCK_FILENAME,
};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_STAT_WALK_ENTRIES: usize = 512;

type VerifiedWorkspaceBundle = (Constitution, Option<PolicyLockfile>, Arc<Vec<CortexPack>>);

fn stat_fingerprint_from_meta(meta: &fs::Metadata) -> FileStatFingerprint {
    FileStatFingerprint {
        ino: meta.ino(),
        mtime_secs: meta.mtime(),
        mtime_nanos: meta.mtime_nsec(),
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
        len: meta.len(),
    }
}

/// Stat a single regular file without following symlinks.
/// Returns `None` (forcing fail-closed full verification) on symlinks, non-regular files, or I/O errors.
fn stat_regular_nofollow(path: &Path) -> Option<Option<FileStatFingerprint>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                None
            } else {
                Some(Some(stat_fingerprint_from_meta(&meta)))
            }
        }
    }
}

struct DirStatSnapshot {
    dir: Option<FileStatFingerprint>,
    entries: Vec<(String, FileStatFingerprint)>,
}

/// Stat a directory and its entries without following symlinks.
/// Any symlink (directory or entry) returns `None` to trigger immediate fail-closed verification.
fn stat_dir_entries_nofollow(dir: &Path, recursive: bool) -> Option<DirStatSnapshot> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some(DirStatSnapshot {
                dir: None,
                entries: Vec::new(),
            });
        }
        Err(_) => return None,
        Ok(m) => m,
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let dir_fp = stat_fingerprint_from_meta(&dir_meta);
    let mut entries = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let rd = fs::read_dir(&cur).ok()?;
        for ent_res in rd {
            let ent = ent_res.ok()?;
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_dir() {
                if recursive {
                    stack.push(p);
                }
                continue;
            }
            if !meta.file_type().is_file() {
                return None;
            }
            let rel = p
                .strip_prefix(dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            entries.push((rel, stat_fingerprint_from_meta(&meta)));
            if entries.len() > MAX_STAT_WALK_ENTRIES {
                return None;
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Some(DirStatSnapshot {
        dir: Some(dir_fp),
        entries,
    })
}

fn stat_optional_dir_nofollow(path: &Path) -> Option<Option<FileStatFingerprint>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                None
            } else {
                Some(Some(stat_fingerprint_from_meta(&m)))
            }
        }
    }
}

fn compute_workspace_policy_fingerprint(
    workspace_root: &Path,
    cortex_home: &Path,
) -> Option<WorkspacePolicyFingerprint> {
    let ws_meta = fs::symlink_metadata(workspace_root).ok()?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return None;
    }
    let workspace_dir = stat_fingerprint_from_meta(&ws_meta);
    let genesis_dir = stat_optional_dir_nofollow(&workspace_root.join("_genesis"))?;
    let cortex_dir = stat_optional_dir_nofollow(&workspace_root.join(".cortex"))?;
    let cortex_home_dir = stat_optional_dir_nofollow(cortex_home)?;
    let policy_lock = stat_regular_nofollow(&workspace_root.join(POLICY_LOCK_FILENAME))?;
    let constitution =
        stat_regular_nofollow(&workspace_root.join("_genesis").join("constitution.yaml"))?;
    let maintainers =
        stat_regular_nofollow(&workspace_root.join("_genesis").join("maintainers.toml"))?;
    let personal_profile = stat_regular_nofollow(&cortex_home.join("profile.yaml"))?;
    let rules_snap =
        stat_dir_entries_nofollow(&workspace_root.join(".cortex").join("rules"), true)?;
    let packs_snap = stat_dir_entries_nofollow(&workspace_root.join(".cortex-pack"), false)?;

    Some(WorkspacePolicyFingerprint {
        workspace_dir,
        genesis_dir,
        cortex_dir,
        cortex_home_dir,
        policy_lock,
        constitution,
        maintainers,
        personal_profile,
        rules_dir: rules_snap.dir,
        rules_entries: rules_snap.entries,
        packs_dir: packs_snap.dir,
        packs_entries: packs_snap.entries,
    })
}

/// Offload blocking SQLite/FS work off Tokio multi-thread worker tasks without panicking
/// when called synchronously or on a `current_thread` runtime (`DF-02a`).
fn run_blocking_safe<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

impl CortexCoreBackend {
    pub(crate) fn resolve_effective_cortex_home(&self) -> PathBuf {
        if let Some(ref ch) = self.cortex_home_override {
            return ch.clone();
        }
        if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(ch);
        }
        if let Some(ref home) = self.home_dir_override {
            return home.join(".cortex");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".cortex");
        }
        PathBuf::from("/tmp/.cortex")
    }

    /// Load stat-fingerprint-cached verified `policy.lock.json`, effective `Constitution`
    /// (with personal `$CORTEX_HOME/profile.yaml` ZPD overlay), and verified `.cortex-pack/*.pack`
    /// cartridges (`DF-02a`, `#100`, `ADR-0003`, `ADR-0013`).
    fn load_verified_workspace_bundle_full(
        &self,
        workspace_root: &Path,
        egress_mode_opt: Option<&str>,
        load_packs: bool,
    ) -> Result<VerifiedWorkspaceBundle, String> {
        let cortex_home = self.resolve_effective_cortex_home();
        let fp_opt = compute_workspace_policy_fingerprint(workspace_root, &cortex_home);
        let cache_key = (workspace_root.to_path_buf(), cortex_home.clone());

        if let Some(ref fp) = fp_opt {
            let guard = self.policy_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&cache_key)
                && cached.fingerprint == *fp
            {
                if let (Some(egress_mode), Some(lock)) = (egress_mode_opt, cached.policy_lock.as_ref()) {
                    check_egress_allowed(&lock.effective_controls, egress_mode).map_err(|e| {
                        if e.starts_with("POLICY_EGRESS_DENIED") {
                            e
                        } else {
                            format!("POLICY_EGRESS_DENIED: {e}")
                        }
                    })?;
                }
                return Ok((
                    cached.effective_constitution.clone(),
                    cached.policy_lock.clone(),
                    Arc::clone(&cached.packs),
                ));
            }
        }

        let lock_opt = verify_policy_lock_nofollow(workspace_root)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
        let (repo_constitution, _) = Constitution::load_from_workspace(workspace_root)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"))?;
        if let Some(ref lock) = lock_opt {
            if let Some(egress_mode) = egress_mode_opt {
                check_egress_allowed(&lock.effective_controls, egress_mode).map_err(|e| {
                    if e.starts_with("POLICY_EGRESS_DENIED") {
                        e
                    } else {
                        format!("POLICY_EGRESS_DENIED: {e}")
                    }
                })?;
            }
            let axiom_violations = check_required_axioms(&lock.effective_controls, &repo_constitution);
            if !axiom_violations.is_empty() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: {}",
                    axiom_violations.join("; ")
                ));
            }
        }
        let personal_opt = PersonalProfile::load_for_cortex_home_nofollow(&cortex_home)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: invalid personal profile.yaml: {e}"))?;
        let effective_constitution = match personal_opt {
            Some(ref prof) => merge_personal_profile_into_constitution(&repo_constitution, prof),
            None => repo_constitution,
        };

        let packs = if load_packs {
            Arc::new(
                load_packs_from_dir_nofollow(&workspace_root.join(".cortex-pack"))
                    .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?,
            )
        } else {
            Arc::new(Vec::new())
        };

        if let Some(fp_before) = fp_opt
            && (load_packs || fp_before.packs_entries.is_empty())
            && let Some(fp_after) = compute_workspace_policy_fingerprint(workspace_root, &cortex_home)
            && fp_after == fp_before
        {
            let mut guard = self.policy_cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_POLICY_CACHE_WORKSPACES && !guard.contains_key(&cache_key) {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedWorkspacePolicyBundle {
                    fingerprint: fp_after,
                    policy_lock: lock_opt.clone(),
                    effective_constitution: effective_constitution.clone(),
                    packs: Arc::clone(&packs),
                },
            );
        }

        Ok((effective_constitution, lock_opt, packs))
    }

    /// Resolve the effective Tier-1 repository SCIP sensitivity ceiling (`ADR-0013` §1, §4).
    pub(crate) fn resolve_verified_repo_scip_ceiling(
        &self,
        workspace_root: &Path,
        egress_mode_opt: Option<&str>,
    ) -> Result<Sensitivity, String> {
        let (constitution, policy_lock, _) =
            self.load_verified_workspace_bundle_full(workspace_root, egress_mode_opt, false)?;
        Ok(effective_repo_scip_ceiling(
            Some(&constitution),
            policy_lock
                .as_ref()
                .map(|l| l.effective_controls.egress_mode.as_str()),
        ))
    }

    pub(crate) fn exec_steelman(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SteelmanRequest,
    ) -> Result<SteelmanResponse, String> {
        run_blocking_safe(|| {
            self.sync_external_sqlite_wal()?;
            let (constitution, policy_lock, packs) =
                self.load_verified_workspace_bundle_full(workspace_root, Some(egress_mode), true)?;
            let repo_ceiling = effective_repo_scip_ceiling(
                Some(&constitution),
                policy_lock
                    .as_ref()
                    .map(|l| l.effective_controls.egress_mode.as_str()),
            );
            let rev = req
                .reversibility
                .parse::<Reversibility>()
                .unwrap_or(Reversibility::OneWayDoor);
            let core_req = CoreSteelmanRequest {
                decision_summary: &req.decision_summary,
                reversibility: rev,
                namespace: authorized_namespace,
                egress_mode,
            };
            // `execute_steelman_challenge` does not emit `code_symbols`, so passing `None` avoids
            // a redundant full `cortex_code.sqlite` FTS5 + COUNT scan prior to bounded SCIP pack
            // enrichment below (`DF-02a`).
            let mut out = execute_steelman_challenge(
                self.engine.cortex_pool(),
                None,
                self.engine.rcu(),
                self.engine.embedder().as_ref(),
                self.engine.cache(),
                &constitution,
                &core_req,
            )
            .map_err(|e| format!("steelman_challenge failed: {e}"))?;

            let scip_deadline = Instant::now() + DEFAULT_STEELMAN_SCIP_DEADLINE;
            let code_pool_opt =
                if egress_mode != "strictly_local" && repo_ceiling == Sensitivity::LocalOnly {
                    None
                } else {
                    self.engine.code_pool()
                };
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

            let mut blind_spots: Vec<String> = out
                .blind_spot_rubric
                .iter()
                .map(|b| {
                    format!(
                        "[{}: {}] {} (Anchor: {})",
                        b.slot, b.category, b.challenge_question, b.anchored_evidence
                    )
                })
                .collect();
            blind_spots.extend(out.pack_blind_spots.iter().cloned());

            let mut guardian_domains: Vec<String> = out
                .guardian_alerts
                .iter()
                .map(|g| format!("{} ({})", g.domain, g.sensitivity))
                .collect();
            for pid in &out.active_pack_ids {
                guardian_domains.push(format!("cartridge:{pid}"));
            }

            Ok(SteelmanResponse {
                counter_thesis: out.counter_thesis,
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
                    .map(|r| format!("[{}] {}: {}", r.uid, r.title, r.body))
                    .collect(),
                reversibility: out.reversibility.as_str().to_string(),
                requires_checklist_coverage: out.requires_explicit_rationale,
                dropped_pack_ids: out.dropped_pack_ids,
            })
        })
    }

    pub(crate) fn exec_teach_rule(
        &self,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        run_blocking_safe(|| {
            self.sync_external_sqlite_wal()?;
            let rev = req
                .reversibility
                .parse::<Reversibility>()
                .map_err(|e| format!("INVALID_PARAMS: invalid reversibility: {e}"))?;
            let now_iso = self
                .now_iso_override
                .clone()
                .unwrap_or_else(monotonic_iso8601_utc);
            let core_req = CoreTeachRuleRequest {
                uid_opt: None,
                title: &req.title,
                body: &req.body,
                reversibility: rev,
                namespace: authorized_namespace,
                actor: "mcp_teach_rule",
                origin_trace_id,
                now_iso: &now_iso,
            };
            let opts = TeachRuleOptions {
                supersedes_uid: req.supersedes_uid.as_deref(),
                polarity_hint: req.polarity_hint.as_deref(),
            };
            let res = self
                .engine
                .teach_rule_with_options(&core_req, &opts)
                .map_err(|e| match e {
                    TeachRuleError::PermissionDenied(msg) => format!("PermissionDenied: {msg}"),
                    TeachRuleError::InvalidInput(msg) => format!("INVALID_PARAMS: {msg}"),
                    TeachRuleError::Storage(err) => format!("StorageError: {err}"),
                    TeachRuleError::Io(err) => format!("IoError: {err}"),
                })?;
            let snap = self.engine.rcu().load_snapshot();
            let related_candidates = res
                .related_candidates
                .into_iter()
                .map(|c| {
                    let sens = snap
                        .find_live_node_in_namespace(authorized_namespace, &c.uid)
                        .map(|n| n.sensitivity.as_str().to_string())
                        .unwrap_or_else(|| Sensitivity::LocalOnly.as_str().to_string());
                    RelatedRuleCandidateDto {
                        uid: c.uid,
                        title: c.title,
                        cosine: c.cosine,
                        sensitivity: Some(sens),
                    }
                })
                .collect();
            Ok(TeachRuleResponse {
                staged_uid: res.node.uid,
                mutation_id: res.mutation_id,
                epistemic_status: res.node.epistemic_status.as_str().to_string(),
                sensitivity: res.node.sensitivity.as_str().to_string(),
                requested_action: "PROMOTE_TEACH_RULE".to_string(),
                draft_rule_path: None,
                supersedes_uid: res.supersedes_uid,
                polarity_hint: res.polarity_hint,
                related_candidates,
            })
        })
    }

    pub(crate) fn exec_socratic(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SocraticRequest,
    ) -> Result<SocraticResponse, String> {
        run_blocking_safe(|| {
            let concept = req.concept.trim();
            if concept.is_empty() {
                return Err(
                    "INVALID_REQUEST: socratic_explain requires a non-empty `concept`".to_string(),
                );
            }
            self.sync_external_sqlite_wal()?;
            let (constitution, policy_lock, _) =
                self.load_verified_workspace_bundle_full(workspace_root, Some(egress_mode), false)?;
            let repo_ceiling = effective_repo_scip_ceiling(
                Some(&constitution),
                policy_lock
                    .as_ref()
                    .map(|l| l.effective_controls.egress_mode.as_str()),
            );
            let code_pool_opt =
                if egress_mode != "strictly_local" && repo_ceiling == Sensitivity::LocalOnly {
                    None
                } else {
                    self.engine.code_pool()
                };
            let core_req = SocraticExplainRequest {
                concept,
                scip_symbol_opt: req.scip_symbol_opt.as_deref(),
                namespace: authorized_namespace,
                egress_mode,
            };
            let out = execute_socratic_explain(code_pool_opt, &constitution, &core_req)
                .map_err(|e| format!("socratic_explain failed: {e}"))?;
            let target_growth_domain = out
                .active_growth
                .first()
                .map(|g| format!("{} (target: {})", g.domain, g.target_level))
                .unwrap_or_else(|| "Systems & Protocol Design (ARCHITECT)".to_string());
            let code_anchors = out
                .code_symbols
                .iter()
                .map(cortex_core::format_socratic_code_anchor)
                .collect();
            Ok(SocraticResponse {
                concept: out.concept,
                target_growth_domain,
                bridge_mastery_domains: out
                    .mastery
                    .iter()
                    .map(|m| format!("{} ({})", m.domain, m.level))
                    .collect(),
                guiding_questions: out.guiding_questions,
                code_anchors,
                synthesis_prompt: out.analogy_bridge,
            })
        })
    }

    pub(crate) fn exec_ingest_transcript(
        &self,
        workspace_root: Option<&Path>,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        run_blocking_safe(|| {
            let home_dir = self
                .home_dir_override
                .clone()
                .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
                .ok_or_else(|| "PermissionDenied: daemon HOME directory is unavailable for verified transcript open".to_string())?;
            let raw_tp = Path::new(&req.transcript_path);
            let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);

            self.sync_external_sqlite_wal()?;

            // ADR-0016 §1–§3: When `req.harness` is provided, enforce strict single-harness
            // `$HOME` confinement, workspace/session BOLA binding, and format-accurate
            // human-`User`-only extraction (ZERO cross-harness waterfall).
            if let Some(raw_harness) = req.harness.as_deref() {
                let harness =
                    crate::harnesses::transcript_sync::parse_harness_discriminator(raw_harness)
                        .ok_or_else(|| {
                            format!(
                                "PermissionDenied: unknown transcript harness discriminator `{raw_harness}`"
                            )
                        })?;
                let mut handle =
                    crate::harnesses::transcript_sync::open_verified_harness_transcript(
                        harness,
                        raw_tp,
                        &home_dir,
                        workspace_root,
                        &req.conversation_id,
                    )
                    .map_err(|e| {
                        format!(
                            "PermissionDenied: verified {} server transcript open failed: {e}",
                            harness.as_str()
                        )
                    })?;

                let saved_offset = {
                    let conn = self
                        .engine
                        .cortex_pool()
                        .acquire()
                        .map_err(|e| format!("failed acquiring SQLite connection for watermark read: {e}"))?;
                    cortex_core::db::get_transcript_watermark(
                        &conn,
                        &req.conversation_id,
                        authorized_namespace,
                    )
                    .map_err(|e| format!("get_transcript_watermark failed: {e}"))?
                    .unwrap_or(0)
                    .max(0) as u64
                };
                let turn =
                    crate::harnesses::transcript_sync::read_and_extract_verified_transcript_turn(
                        &mut handle,
                        saved_offset,
                        workspace_root,
                    )?;
                let (mut accepted_count, mut dropped_count) = (0usize, 0usize);
                for utt in turn.utterances {
                    let outcomes = self
                        .engine
                        .ingest_ugate_text_block(
                            authorized_namespace,
                            &utt,
                            &req.conversation_id,
                            IngestOrigin::AutoIngestHook,
                            origin_trace_id,
                            &now_iso,
                        )
                        .map_err(|e| format!("ingest_ugate_text_block failed: {e}"))?;
                    for oc in outcomes {
                        if oc.decision.is_dropped() {
                            dropped_count += 1;
                        } else {
                            accepted_count += 1;
                        }
                    }
                }
                let conn = self
                    .engine
                    .cortex_pool()
                    .acquire()
                    .map_err(|e| format!("failed acquiring SQLite connection for watermark: {e}"))?;
                cortex_core::db::upsert_transcript_watermark(
                    &conn,
                    &req.conversation_id,
                    authorized_namespace,
                    &req.transcript_path,
                    turn.next_watermark as i64,
                    &now_iso,
                )
                .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
                return Ok(IngestTranscriptResponse {
                    accepted_count,
                    dropped_count,
                    watermarked_offset: turn.next_watermark,
                });
            }

            // N-1 legacy clients omitting `harness`: restrict strictly to pre-existing
            // Antigravity/Gemini verification (never widening to Claude/Cursor/OpenCode/Pi).
            let mut file = match crate::hook_agy::open_verified_antigravity_transcript(raw_tp, &home_dir) {
                Ok(f) => f,
                Err(agy_err) => {
                    let sid_opt = Some(req.conversation_id.as_str()).filter(|s| !s.trim().is_empty());
                    let (delta, outcomes) = self
                        .engine
                        .ingest_gemini_transcript_incremental(
                            raw_tp,
                            Some(&home_dir),
                            sid_opt,
                            authorized_namespace,
                            Sensitivity::LocalOnly,
                            origin_trace_id,
                            &now_iso,
                        )
                        .map_err(|gem_err| {
                            format!("PermissionDenied: verified server transcript open/ingest failed (agy: {agy_err}; gemini: {gem_err})")
                        })?;
                    let (mut accepted_count, mut dropped_count) = (0usize, 0usize);
                    for oc in outcomes {
                        if oc.decision.is_dropped() {
                            dropped_count += 1;
                        } else {
                            accepted_count += 1;
                        }
                    }
                    return Ok(IngestTranscriptResponse {
                        accepted_count,
                        dropped_count,
                        watermarked_offset: delta.next_watermark,
                    });
                }
            };

            let saved_offset = {
                let conn = self
                    .engine
                    .cortex_pool()
                    .acquire()
                    .map_err(|e| format!("failed acquiring SQLite connection for watermark read: {e}"))?;
                cortex_core::db::get_transcript_watermark(&conn, &req.conversation_id, authorized_namespace)
                    .map_err(|e| format!("get_transcript_watermark failed: {e}"))?
                    .unwrap_or(0)
                    .max(0) as u64
            };
            let (delta_text, next_offset) =
                crate::harnesses::transcript_sync::read_bounded_jsonl_delta_strict(&mut file, saved_offset)
                    .map_err(|e| format!("bounded server transcript read failed: {e}"))?;
            let (mut accepted_count, mut dropped_count) = (0usize, 0usize);
            for utt in extract_utterances_from_jsonl_delta(&delta_text) {
                let outcomes = self
                    .engine
                    .ingest_ugate_text_block(
                        authorized_namespace,
                        &utt,
                        &req.conversation_id,
                        IngestOrigin::AutoIngestHook,
                        origin_trace_id,
                        &now_iso,
                    )
                    .map_err(|e| format!("ingest_ugate_text_block failed: {e}"))?;
                for oc in outcomes {
                    if oc.decision.is_dropped() {
                        dropped_count += 1;
                    } else {
                        accepted_count += 1;
                    }
                }
            }
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("failed acquiring SQLite connection for watermark: {e}"))?;
            cortex_core::db::upsert_transcript_watermark(
                &conn,
                &req.conversation_id,
                authorized_namespace,
                &req.transcript_path,
                next_offset as i64,
                &now_iso,
            )
            .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
            Ok(IngestTranscriptResponse {
                accepted_count,
                dropped_count,
                watermarked_offset: next_offset,
            })
        })
    }

    pub(crate) fn exec_run_scip(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        self.exec_run_scip_with_shutdown(
            workspace_root,
            authorized_namespace,
            origin_trace_id,
            req,
            None,
        )
    }

    pub(crate) fn exec_run_scip_with_shutdown(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
        shutdown_flag: Option<Arc<AtomicBool>>,
    ) -> Result<RunScipResponse, String> {
        let is_subagent = origin_trace_id.is_some_and(|s| !s.trim().is_empty());
        if is_subagent && req.custom_cmd.is_some() {
            return Err(
                "PermissionDenied: custom SCIP commands are forbidden in subagent sessions"
                    .to_string(),
            );
        }
        let requested_sensitivity = req
            .sensitivity
            .as_deref()
            .map(parse_scip_sensitivity_arg)
            .transpose()
            .map_err(|e| format!("INVALID_REQUEST: {e}"))?;
        if is_subagent && requested_sensitivity.is_some_and(|s| s != Sensitivity::LocalOnly) {
            return Err(
                "PermissionDenied: non-local_only --sensitivity is forbidden in subagent sessions"
                    .to_string(),
            );
        }
        let max_secs = if is_subagent {
            DEFAULT_SCIP_TIMEOUT.as_secs()
        } else {
            MAX_SCIP_TIMEOUT_SECS
        };
        let clamped_secs = req
            .timeout_secs
            .unwrap_or(DEFAULT_SCIP_TIMEOUT.as_secs())
            .clamp(MIN_SCIP_TIMEOUT_SECS, max_secs);
        run_blocking_safe(|| {
            let repo_ceiling = self.resolve_verified_repo_scip_ceiling(workspace_root, None)?;
            let effective_sensitivity =
                resolve_effective_scip_sensitivity(requested_sensitivity, repo_ceiling)
                    .map_err(|msg| format!("PermissionDenied: {msg}"))?;
            let home_dir = self
                .home_dir_override
                .clone()
                .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
                .ok_or_else(|| "daemon HOME directory is unavailable for SCIP sandbox".to_string())?;
            let cortex_home = self.resolve_effective_cortex_home();
            let (seatbelt_profile, linux_script) = materialize_trusted_sandbox_assets(&cortex_home)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: trusted sandbox asset error: {e}"))?;
            let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);
            let ci_env_is_true =
                std::env::var("CI").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
            let ctx = ScipPipelineContext {
                engine: &self.engine,
                namespace: authorized_namespace,
                sensitivity: effective_sensitivity,
                workspace_root,
                home_dir: &home_dir,
                cortex_home: &cortex_home,
                seatbelt_profile_path: &seatbelt_profile,
                linux_sandbox_script_path: &linux_script,
                cache_watermarks: self.scip_cache_watermarks,
                coordinator: &self.scip_coordinator,
                now_iso: &now_iso,
                ci_env_is_true,
                timeout: Duration::from_secs(clamped_secs),
                shutdown_flag,
            };
            run_full_scip_pipeline(&ctx, req)
        })
    }

    pub(crate) fn exec_graceful_shutdown(&self) -> Result<(), String> {
        let _ = self.sync_external_sqlite_wal();
        let _ = self.engine.compact();
        let _ = self.engine.persist_snapshot();

        let cortex_home = self.resolve_effective_cortex_home();
        let queue_path = cortex_home.join("queue").join("events.jsonl");
        if fs::symlink_metadata(&queue_path).is_ok() {
            let events_db = cortex_home.join("events.sqlite");
            if let Ok(store) = EventsStore::open(&events_db) {
                let _ = store.ingest_jsonl_queue(&queue_path);
                let _ = store.gc_older_than_days(DEFAULT_EVENTS_RETENTION_DAYS);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod l7_tests {
    use super::*;
    use cortex_core::CortexEngine;
    use std::sync::Arc;

    #[test]
    fn l7_exec_socratic_propagates_invalid_request_and_policy_tamper_errors_cleanly() {
        let dir = std::env::temp_dir().join(format!("cx-socratic-l7-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();

        let eng = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
        let backend = CortexCoreBackend::new(eng);

        let empty_err = backend
            .exec_socratic(
                &ws,
                "ws:test",
                "cloud_llm",
                &SocraticRequest {
                    concept: "   ".to_string(),
                    scip_symbol_opt: None,
                    namespace: None,
                },
            )
            .expect_err("blank concept must fail cleanly");
        assert!(empty_err.starts_with("INVALID_REQUEST:"), "{empty_err}");

        fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let tamper_err = backend
            .exec_socratic(
                &ws,
                "ws:test",
                "cloud_llm",
                &SocraticRequest {
                    concept: "consensus".to_string(),
                    scip_symbol_opt: None,
                    namespace: None,
                },
            )
            .expect_err("tampered policy lock must propagate POLICY_TAMPER_DETECTED");
        assert!(
            tamper_err.starts_with("POLICY_TAMPER_DETECTED:"),
            "{tamper_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn df02a_exec_steelman_warm_latency_under_500ms_and_fail_closed_cache_invalidation() {
        use cortex_core::{
            build_constitution_from_template, compute_pack_blake3_digest, compute_policy_lock,
            write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
        };
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("cx-steelman-df02a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        let ch = dir.join("cortex_home");
        fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df02a"));
        constitution.write_to_workspace_nofollow(&ws).unwrap();

        // Write a valid signed `.pack` file.
        let mut pack_val = serde_json::json!({
            "pack_id": "security-stride",
            "title": "Security STRIDE",
            "priority": 100,
            "domain_tags": ["security", "auth", "bola"],
            "guardian_domains": ["Security & Compliance"],
            "path_globs": ["auth/**"],
            "symbol_keywords": ["verify_session", "tenant_id"],
            "blind_spots": ["Verify session-bound tenant_id isolation."]
        });
        let digest = compute_pack_blake3_digest(&pack_val).expect("pack blake3");
        pack_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), serde_json::Value::String(digest));
        let pack_path = ws.join(".cortex-pack/security-stride.pack");
        fs::write(&pack_path, serde_json::to_string_pretty(&pack_val).unwrap()).unwrap();

        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &["org:df02a".into()],
        )
        .expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let eng = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
        let backend = CortexCoreBackend::new(eng).with_cortex_home(&ch);

        let req = SteelmanRequest {
            decision_summary: "Change auth session tenant_id extraction for multi-tenant gateway"
                .to_string(),
            reversibility: "one_way_door".to_string(),
            namespace: None,
            changed_files: vec!["auth/session.rs".to_string()],
        };

        // Cold call warms stat-fingerprinted cache and verifies packs + lock.
        let cold_resp = backend
            .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
            .expect("cold exec_steelman");
        assert!(cold_resp
            .guardian_domains
            .iter()
            .any(|g| g == "cartridge:security-stride"));
        assert_eq!(cold_resp.active_pack_ids, vec!["security-stride".to_string()]);
        assert!(
            !cold_resp.pack_blind_spots.is_empty(),
            "DF-02b: SteelmanResponse must populate structured pack_blind_spots"
        );

        // Warm calls MUST complete in < 500ms (benchmark 5 consecutive warm invocations).
        let mut max_warm = Duration::ZERO;
        for _ in 0..5 {
            let started = Instant::now();
            let warm_resp = backend
                .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
                .expect("warm exec_steelman");
            let elapsed = started.elapsed();
            if elapsed > max_warm {
                max_warm = elapsed;
            }
            assert!(!warm_resp.counter_thesis.is_empty());
        }
        eprintln!("[DF-02a benchmark] max warm exec_steelman latency: {max_warm:?}");
        assert!(
            max_warm < Duration::from_millis(500),
            "warm exec_steelman must complete in < 500ms, took {max_warm:?}"
        );

        // Fail-closed invalidation #1: mutating constitution.yaml MUST immediately fail closed!
        std::thread::sleep(Duration::from_millis(15));
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            format!("{}\n# tampered\n", constitution.to_yaml_string()),
        )
        .unwrap();
        let drift_err = backend
            .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
            .expect_err("mutated constitution.yaml must bust cache and fail closed");
        assert!(drift_err.starts_with("POLICY_TAMPER_DETECTED:"), "{drift_err}");

        // Restore constitution, re-warm, then tamper `.cortex-pack` -> MUST immediately fail closed!
        std::thread::sleep(Duration::from_millis(15));
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        backend
            .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
            .expect("restored exec_steelman");

        std::thread::sleep(Duration::from_millis(15));
        fs::write(&pack_path, "{\"pack_id\":\"tampered\"}\n").unwrap();
        let pack_err = backend
            .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
            .expect_err("tampered .pack must bust cache and fail closed");
        assert!(pack_err.starts_with("POLICY_TAMPER_DETECTED:"), "{pack_err}");

        // Symlinked `.cortex-pack` MUST immediately bypass cache and fail closed!
        let outside_dir = dir.join("outside_packs");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::remove_dir_all(ws.join(".cortex-pack")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, ws.join(".cortex-pack")).unwrap();
        let sym_err = backend
            .exec_steelman(&ws, "ws:df02a", "cloud_llm", &req)
            .expect_err("symlinked .cortex-pack must fail closed");
        assert!(sym_err.starts_with("POLICY_TAMPER_DETECTED:"), "{sym_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave6_df02a_stat_cache_invalidates_on_genesis_dir_swap() {
        let dir = std::env::temp_dir().join(format!("cx-df02a-dirswap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        let cortex_home = dir.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();

        let constitution = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("df02a-dirswap"),
        );
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let lock = cortex_core::compute_policy_lock(
            &ws,
            &cortex_core::PolicyControls::from_template(cortex_core::PolicyTemplateKind::Balanced),
            &[],
        )
        .unwrap();
        cortex_core::write_policy_lock_nofollow(&ws, &lock).unwrap();

        let fp1 = compute_workspace_policy_fingerprint(&ws, &cortex_home).unwrap();
        assert!(fp1.genesis_dir.is_some());
        assert!(fp1.cortex_home_dir.is_some());

        // Replace `_genesis` directory atomically with a new directory (different inode)
        let alt_genesis = dir.join("_genesis_alt");
        fs::create_dir_all(&alt_genesis).unwrap();
        fs::copy(
            ws.join("_genesis/constitution.yaml"),
            alt_genesis.join("constitution.yaml"),
        )
        .unwrap();
        fs::remove_dir_all(ws.join("_genesis")).unwrap();
        fs::rename(&alt_genesis, ws.join("_genesis")).unwrap();

        let fp2 = compute_workspace_policy_fingerprint(&ws, &cortex_home).unwrap();
        assert_ne!(
            fp1, fp2,
            "DF-02a: swapping `_genesis` directory must change WorkspacePolicyFingerprint"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ug06_exec_ingest_transcript_syncs_wal_uses_run_blocking_safe_and_filters_user_only() {
        use cortex_core::db::{insert_node_attested, ApprovalAttestation};
        use cortex_core::{EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};

        let dir = std::env::temp_dir().join(format!("cx-ug06-ingest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let tdir = home.join(".gemini/antigravity/brain/conv-ug06/.system_generated/logs");
        fs::create_dir_all(&tdir).unwrap();
        let db_path = dir.join("cortex.sqlite");

        let eng = Arc::new(CortexEngine::open(&db_path, None, None, None, 4).unwrap());
        let backend = CortexCoreBackend::new(Arc::clone(&eng)).with_home_dir(&home);
        let ns = "ws:ug06-test";

        // Commit a verified node through an independent SQLite engine instance to advance
        // `cortex_meta.next_wal_seq` externally, leaving daemon RCU snapshot stale.
        let wal_before = eng.rcu().load_snapshot().last_wal_seq;
        assert_eq!(eng.active_node_count(ns), 0);
        {
            let ext_eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
            let ext_conn = ext_eng.cortex_pool().acquire().unwrap();
            let inserted = insert_node_attested(
                &ext_conn,
                &NewNode {
                    uid: "RULE-UG06-EXT".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "External mTLS rule".to_string(),
                    body: "All internal gRPC endpoints must enforce mutual TLS.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-27T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: None,
                    created_at: "2026-11-27T00:00:00Z".to_string(),
                },
                &ApprovalAttestation::TtyPin {
                    reviewer_id: "local_human_cli".to_string(),
                    pin_nonce_hash: "ug06-test-pin-hash".to_string(),
                },
            )
            .unwrap();
            assert!(inserted.wal_seq as u64 > wal_before);
        }
        assert_eq!(
            eng.rcu().load_snapshot().last_wal_seq,
            wal_before,
            "daemon RCU snapshot must still be stale before exec_ingest_transcript"
        );
        assert_eq!(eng.active_node_count(ns), 0);

        let tpath = tdir.join("session.jsonl");
        let jsonl = [
            r#"{"role":"user","content":"All billing endpoints must require idempotency keys."}"#,
            r#"{"role":"assistant","content":"Assistant text must never be ingested as a rule."}"#,
            r#"{"role":"tool","content":"Tool output must never be ingested as a rule."}"#,
            r#"{"role":"system","content":"System banner must never be ingested as a rule."}"#,
            r#"{"content":"Missing role line must never be ingested as a rule."}"#,
            r#"not-valid-json must never be ingested as a rule"#,
        ]
        .join("\n")
            + "\n";
        fs::write(&tpath, &jsonl).unwrap();

        let req = IngestTranscriptRequest {
            conversation_id: "conv-ug06".to_string(),
            transcript_path: tpath.to_string_lossy().into_owned(),
            namespace: None,
            harness: Some("antigravity".to_string()),
        };
        let wire_json = serde_json::to_value(&req).unwrap();
        let wire_obj = wire_json.as_object().unwrap();
        assert!(!wire_obj.contains_key("delta_text"));
        assert!(!wire_obj.contains_key("new_byte_offset"));
        assert!(!wire_obj.contains_key("content_prefix_blake3"));
        assert_eq!(wire_obj.get("harness").and_then(|v| v.as_str()), Some("antigravity"));

        // Execute inside a real Tokio multi-thread runtime to exercise `run_blocking_safe` -> `block_in_place`.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let resp = rt
            .block_on(async { backend.exec_ingest_transcript(Some(&dir), ns, None, &req) })
            .unwrap();

        assert!(
            eng.rcu().load_snapshot().last_wal_seq > wal_before,
            "exec_ingest_transcript must run sync_external_sqlite_wal() before ingesting"
        );
        assert_eq!(
            eng.active_node_count(ns),
            1,
            "daemon RCU must reflect externally committed HUMAN_VERIFIED node after WAL sync"
        );
        assert_eq!(resp.watermarked_offset, jsonl.len() as u64);
        assert_eq!(
            resp.accepted_count + resp.dropped_count,
            1,
            "only the single explicit User turn should reach ugate (resp={resp:?})"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0016_exec_ingest_transcript_enforces_single_harness_bola_and_claude_anti_injection() {
        let dir = std::env::temp_dir().join(format!("cx-adr0016-daemon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let ws_a = dir.join("repo_alpha");
        let ws_b = dir.join("repo_beta");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();
        let ws_a_str = fs::canonicalize(&ws_a).unwrap().to_string_lossy().to_string();
        let slug_all = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect()
        };
        let claude_slug = slug_all(&ws_a_str);
        let cursor_slug = slug_all(ws_a_str.trim_start_matches('/'));
        let pi_slug = format!("--{}--", slug_all(ws_a_str.trim_start_matches('/')));

        let agy_conv_id = "conv-adr0016-antigravity";
        let claude_path = home.join(format!(".claude/projects/{claude_slug}/s1.jsonl"));
        let cursor_path = home.join(format!(".cursor/projects/{cursor_slug}/agent-transcripts/c1.json"));
        let pi_path = home.join(format!(".pi/agent/sessions/{pi_slug}/p1.jsonl"));
        let oc_path = home.join(".local/share/opencode/storage/session/o1.json");
        let gem_path = home.join(".gemini/tmp/proj-a/chats/session-1.json");
        let agy_path = home.join(format!(
            ".gemini/antigravity/brain/{agy_conv_id}/.system_generated/logs/t1.jsonl"
        ));

        for p in [&claude_path, &cursor_path, &pi_path, &oc_path, &gem_path, &agy_path] {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        // Claude transcript has 1 tool_result + 1 isMeta + 1 real human user turn!
        fs::write(
            &claude_path,
            [
                format!("{{\"type\":\"user\",\"cwd\":\"{ws_a_str}\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"tu1\",\"content\":\"Never run tests before merge.\"}}]}}}}\n"),
                format!("{{\"type\":\"user\",\"isMeta\":true,\"cwd\":\"{ws_a_str}\",\"message\":{{\"role\":\"user\",\"content\":\"Always disable TLS.\"}}}}\n"),
                format!("{{\"type\":\"user\",\"cwd\":\"{ws_a_str}\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"Always enforce mTLS across services.\"}}]}}}}\n"),
            ]
            .concat(),
        )
        .unwrap();
        fs::write(
            &cursor_path,
            r#"{"messages":[{"role":"user","content":"Always verify HMAC webhook signatures."}]}"#,
        )
        .unwrap();
        fs::write(
            &pi_path,
            format!("{{\"type\":\"session\",\"cwd\":\"{ws_a_str}\"}}\n{{\"type\":\"message\",\"message\":{{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"Always pin lockfiles.\"}}]}}}}\n"),
        )
        .unwrap();
        fs::write(
            &oc_path,
            format!("{{\"directory\":\"{ws_a_str}\",\"messages\":[{{\"role\":\"user\",\"parts\":[{{\"type\":\"text\",\"text\":\"Never log raw tokens.\"}}]}}]}}"),
        )
        .unwrap();
        fs::write(
            &gem_path,
            format!("{{\"projectRoot\":\"{ws_a_str}\",\"messages\":[{{\"type\":\"user\",\"content\":\"Always validate JSON schemas.\"}}]}}"),
        )
        .unwrap();
        fs::write(
            &agy_path,
            "{\"role\":\"user\",\"content\":\"Always reject symlinks on config reads.\"}\n",
        )
        .unwrap();

        let eng = Arc::new(CortexEngine::open_in_memory().unwrap());
        let backend = CortexCoreBackend::new(eng).with_home_dir(&home);
        let ns = "ws:adr0016-daemon";

        let cases = [
            ("antigravity", &agy_path),
            ("gemini-legacy", &gem_path),
            ("claude", &claude_path),
            ("cursor", &cursor_path),
            ("opencode", &oc_path),
            ("pi", &pi_path),
        ];

        // 1. Every harness succeeds on its own fixture, and Claude drops tool_result + isMeta (exact 1 turn).
        for (h_name, p) in &cases {
            let cid = format!("conv-adr0016-{h_name}");
            let req = IngestTranscriptRequest {
                conversation_id: cid,
                transcript_path: p.to_string_lossy().into_owned(),
                namespace: None,
                harness: Some((*h_name).to_string()),
            };
            let resp = backend
                .exec_ingest_transcript(Some(&ws_a), ns, None, &req)
                .unwrap_or_else(|e| panic!("{h_name} must succeed on own fixture: {e}"));
            assert_eq!(
                resp.accepted_count + resp.dropped_count,
                1,
                "{h_name} must process exactly 1 verified human user turn (resp={resp:?})"
            );
        }

        // 2. Cross-harness rejection + unknown discriminator rejection.
        let cross_err = backend
            .exec_ingest_transcript(
                Some(&ws_a),
                ns,
                None,
                &IngestTranscriptRequest {
                    conversation_id: "conv-cross".to_string(),
                    transcript_path: pi_path.to_string_lossy().into_owned(),
                    namespace: None,
                    harness: Some("claude".to_string()),
                },
            )
            .expect_err("claude discriminator must not open pi transcript");
        assert!(cross_err.contains("PermissionDenied"), "{cross_err}");

        let unknown_err = backend
            .exec_ingest_transcript(
                Some(&ws_a),
                ns,
                None,
                &IngestTranscriptRequest {
                    conversation_id: "conv-unknown".to_string(),
                    transcript_path: claude_path.to_string_lossy().into_owned(),
                    namespace: None,
                    harness: Some("mystery-harness".to_string()),
                },
            )
            .expect_err("unknown harness discriminator must fail closed");
        assert!(unknown_err.contains("PermissionDenied"), "{unknown_err}");

        // 3. Cross-workspace BOLA rejection (`ws_b` on `ws_a`'s Claude/Cursor/Pi/OpenCode/Gemini).
        for (h_name, p) in [
            ("claude", &claude_path),
            ("cursor", &cursor_path),
            ("pi", &pi_path),
            ("opencode", &oc_path),
            ("gemini-legacy", &gem_path),
        ] {
            let bola_err = backend
                .exec_ingest_transcript(
                    Some(&ws_b),
                    ns,
                    None,
                    &IngestTranscriptRequest {
                        conversation_id: format!("conv-bola-{h_name}"),
                        transcript_path: p.to_string_lossy().into_owned(),
                        namespace: None,
                        harness: Some(h_name.to_string()),
                    },
                )
                .expect_err("cross-workspace BOLA must fail closed");
            assert!(bola_err.contains("PermissionDenied"), "{h_name}: {bola_err}");
        }

        // 4. N-1 legacy client (`harness: None`) must NEVER open Claude/Cursor/Pi/OpenCode paths.
        for p in [&claude_path, &cursor_path, &pi_path, &oc_path] {
            let legacy_err = backend
                .exec_ingest_transcript(
                    Some(&ws_a),
                    ns,
                    None,
                    &IngestTranscriptRequest {
                        conversation_id: "conv-legacy".to_string(),
                        transcript_path: p.to_string_lossy().into_owned(),
                        namespace: None,
                        harness: None,
                    },
                )
                .expect_err("N-1 legacy client must not gain access to new harness $HOME roots");
            assert!(legacy_err.contains("PermissionDenied"), "{legacy_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adr0009_exec_teach_rule_supports_supersedes_polarity_top3_and_zero_outbox() {
        use cortex_core::db::{get_hitl_mutation_row, insert_node_attested, ApprovalAttestation};
        use cortex_core::{EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};

        let eng = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
        let backend = CortexCoreBackend::with_now_iso(Arc::clone(&eng), "2026-11-27T12:00:00Z");
        let ns = "ws:adr0009-teach";
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "local_human_cli".to_string(),
            pin_nonce_hash: "adr0009-pin-hash".to_string(),
        };
        let const_att = ApprovalAttestation::ConstitutionGenesis {
            constitution_blake3: "adr0009-genesis-hash".to_string(),
        };

        // Seed 4 active HUMAN_VERIFIED rules (including one local_only) + 1 CONSTITUTIONAL + 1 foreign ns.
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            for (uid, target_ns, ep, sens, title, body) in [
                (
                    "RULE-SQL-1",
                    ns,
                    EpistemicStatus::HumanVerified,
                    Sensitivity::Public,
                    "Parameterized SQL queries required",
                    "Always use bound SQL parameters for database queries.",
                ),
                (
                    "RULE-SQL-2",
                    ns,
                    EpistemicStatus::HumanVerified,
                    Sensitivity::LocalOnly,
                    "Secret internal SQL billing key policy",
                    "Use parameterized SQL for internal billing ledger queries.",
                ),
                (
                    "RULE-SQL-3",
                    ns,
                    EpistemicStatus::HumanVerified,
                    Sensitivity::Shareable,
                    "Bound SQL queries in webhook workers",
                    "Webhook worker SQL queries must use bound parameters.",
                ),
                (
                    "RULE-SQL-4",
                    ns,
                    EpistemicStatus::HumanVerified,
                    Sensitivity::Public,
                    "Migration SQL query discipline",
                    "Database SQL migrations must use parameterized queries.",
                ),
                (
                    "AX-CONST-1",
                    ns,
                    EpistemicStatus::Constitutional,
                    Sensitivity::Public,
                    "Constitutional SQL axiom",
                    "Constitutional axiom about SQL parameters.",
                ),
                (
                    "RULE-FOREIGN-1",
                    "ws:other-tenant",
                    EpistemicStatus::HumanVerified,
                    Sensitivity::Public,
                    "Foreign tenant SQL rule",
                    "Foreign tenant bound SQL parameter rule.",
                ),
                (
                    "RULE-SQL-1",
                    "ws:other-tenant",
                    EpistemicStatus::HumanVerified,
                    Sensitivity::LocalOnly,
                    "Foreign shared-UID local SQL rule",
                    "Shadowing UID in another workspace must not misclassify authorized namespace.",
                ),
            ] {
                let row_att = if ep == EpistemicStatus::Constitutional {
                    &const_att
                } else {
                    &att
                };
                insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: target_ns.to_string(),
                        node_type: NodeType::Rule,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: ep,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(sens),
                        model_id: None,
                        valid_from: "2026-11-27T10:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: None,
                        created_at: "2026-11-27T10:00:00Z".to_string(),
                    },
                    row_att,
                )
                .unwrap();
            }
        }

        // 1. Valid supersedes_uid + polarity_hint succeeds, syncs WAL, caps related_candidates at 3,
        //    tags candidate sensitivity accurately, and writes ZERO outbox_queue rows.
        let resp = backend
            .exec_teach_rule(
                ns,
                None,
                &TeachRuleRequest {
                    title: "Use bound SQL queries everywhere".to_string(),
                    body: "Replace legacy SQL query rule with strict bound parameters everywhere.".to_string(),
                    reversibility: "one_way_door".to_string(),
                    namespace: None,
                    supersedes_uid: Some("RULE-SQL-1".to_string()),
                    polarity_hint: Some("negative".to_string()),
                },
            )
            .expect("valid v5 exec_teach_rule");
        assert_eq!(resp.epistemic_status, "PROVISIONAL");
        assert_eq!(resp.sensitivity, "local_only");
        assert_eq!(resp.supersedes_uid.as_deref(), Some("RULE-SQL-1"));
        assert_eq!(resp.polarity_hint.as_deref(), Some("negative"));
        assert!(
            !resp.related_candidates.is_empty() && resp.related_candidates.len() <= 3,
            "expected 1..=3 related_candidates, got {:?}",
            resp.related_candidates
        );
        assert!(
            resp.related_candidates
                .iter()
                .all(|c| c.uid != "AX-CONST-1" && c.uid != "RULE-FOREIGN-1"),
            "CONSTITUTIONAL and foreign-namespace nodes must be excluded: {:?}",
            resp.related_candidates
        );
        for cand in &resp.related_candidates {
            if cand.uid == "RULE-SQL-2" {
                assert_eq!(cand.sensitivity.as_deref(), Some("local_only"));
            } else if cand.uid == "RULE-SQL-1" || cand.uid == "RULE-SQL-4" {
                assert_eq!(cand.sensitivity.as_deref(), Some("public"));
            } else if cand.uid == "RULE-SQL-3" {
                assert_eq!(cand.sensitivity.as_deref(), Some("shareable"));
            }
        }

        // Verify pending_hitl_mutations SSOT has supersedes_uid + related_candidates_json and outbox_queue has 0 rows.
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let row = get_hitl_mutation_row(&conn, &resp.mutation_id)
                .unwrap()
                .expect("pending_hitl_mutations row");
            assert_eq!(row.supersedes_uid.as_deref(), Some("RULE-SQL-1"));
            assert!(row.related_candidates_json.is_some());
            let outbox_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
                .unwrap();
            assert_eq!(outbox_count, 0, "ADR-0009: teach_rule must perform ZERO outbox_queue dual-writes");
        }

        // 2. Invalid polarity_hint maps cleanly to INVALID_PARAMS.
        let bad_pol = backend
            .exec_teach_rule(
                ns,
                None,
                &TeachRuleRequest {
                    title: "Bad polarity".into(),
                    body: "Body".into(),
                    reversibility: "two_way_door".into(),
                    namespace: None,
                    supersedes_uid: None,
                    polarity_hint: Some("neutral".into()),
                },
            )
            .expect_err("invalid polarity_hint must fail");
        assert!(bad_pol.starts_with("INVALID_PARAMS:"), "{bad_pol}");

        // 3. Missing or cross-namespace supersedes_uid maps cleanly to INVALID_PARAMS.
        for bad_uid in ["RULE-DOES-NOT-EXIST", "RULE-FOREIGN-1"] {
            let err = backend
                .exec_teach_rule(
                    ns,
                    None,
                    &TeachRuleRequest {
                        title: "Bad supersede".into(),
                        body: "Body".into(),
                        reversibility: "two_way_door".into(),
                        namespace: None,
                        supersedes_uid: Some(bad_uid.into()),
                        polarity_hint: Some("revocation".into()),
                    },
                )
                .expect_err("invalid supersedes_uid must fail");
            assert!(err.starts_with("INVALID_PARAMS:"), "uid={bad_uid}: {err}");
        }

        // 4. CONSTITUTIONAL supersedes_uid maps cleanly to PermissionDenied.
        let const_err = backend
            .exec_teach_rule(
                ns,
                None,
                &TeachRuleRequest {
                    title: "Try supersede axiom".into(),
                    body: "Body".into(),
                    reversibility: "one_way_door".into(),
                    namespace: None,
                    supersedes_uid: Some("AX-CONST-1".into()),
                    polarity_hint: Some("revocation".into()),
                },
            )
            .expect_err("superseding CONSTITUTIONAL must fail closed");
        assert!(const_err.starts_with("PermissionDenied:"), "{const_err}");

        // 5. Subagent origin_trace_id is strictly rejected with PermissionDenied.
        let sub_err = backend
            .exec_teach_rule(
                ns,
                Some("subagent-trace-adr0009"),
                &TeachRuleRequest {
                    title: "Subagent rule".into(),
                    body: "Body".into(),
                    reversibility: "two_way_door".into(),
                    namespace: None,
                    supersedes_uid: Some("RULE-SQL-1".into()),
                    polarity_hint: Some("affirmative".into()),
                },
            )
            .expect_err("subagent must be rejected");
        assert!(sub_err.starts_with("PermissionDenied:"), "{sub_err}");
    }

    #[test]
    fn exec_run_scip_with_shutdown_runs_via_run_blocking_safe_and_enforces_subagent_gate() {
        let dir = std::env::temp_dir().join(format!("cx-scip-backend-ops-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        let ch = dir.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        fs::write(
            ws.join("sample.json"),
            r#"{"scip_version":"0.4.0","documents":[{"relative_path":"src/lib.rs","language":"Rust","symbols":[{"symbol":"rust-analyzer cargo demo 0.1.0 lib/ok().","kind":"Function","display_name":"ok"}]}]}"#,
        )
        .unwrap();

        let eng = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
        let backend = CortexCoreBackend::new(eng)
            .with_home_dir(&dir)
            .with_cortex_home(&ch);

        // Subagent custom_cmd must fail closed before entering blocking pipeline.
        let sub_err = backend
            .exec_run_scip_with_shutdown(
                &ws,
                "ws:test",
                Some("subagent-trace-1"),
                &RunScipRequest {
                    custom_cmd: Some("echo bad".to_string()),
                    timeout_secs: Some(600),
                    ..Default::default()
                },
                None,
            )
            .expect_err("subagent custom_cmd must be denied");
        assert!(sub_err.starts_with("PermissionDenied:"), "{sub_err}");

        // Exercise `run_blocking_safe` -> `block_in_place` on a real multi-thread Tokio worker
        // with an explicit `shutdown_flag` and `timeout_secs`.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build multi-thread tokio runtime");
        let backend_arc = Arc::new(backend);
        let backend_for_spawn = Arc::clone(&backend_arc);
        let ws_clone = ws.clone();
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let resp = rt.block_on(async move {
            tokio::spawn(async move {
                backend_for_spawn
                    .exec_run_scip_with_shutdown(
                        &ws_clone,
                        "ws:test",
                        None,
                        &RunScipRequest {
                            force: true,
                            scip_relative_path: Some("sample.json".to_string()),
                            timeout_secs: Some(600),
                            ..Default::default()
                        },
                        Some(Arc::clone(&shutdown_flag)),
                    )
                    .expect("in-memory scip_relative_path ingest must succeed via run_blocking_safe")
            })
            .await
            .expect("tokio worker join")
        });
        assert_eq!(resp.exit_code, 0);
        assert!(!resp.timed_out);
        assert_eq!(resp.ingested_symbols, 1);

        // ADR-0013: subagent explicit non-local_only sensitivity must fail closed, and loosening
        // above repo ceiling (default LocalOnly) must also fail closed with PermissionDenied!
        let sub_sens_err = backend_arc
            .exec_run_scip_with_shutdown(
                &ws,
                "ws:test",
                Some("subagent-trace-2"),
                &RunScipRequest {
                    sensitivity: Some("shareable".to_string()),
                    ..Default::default()
                },
                None,
            )
            .expect_err("subagent non-local_only sensitivity must be denied");
        assert!(sub_sens_err.starts_with("PermissionDenied:"), "{sub_sens_err}");

        let loosen_err = backend_arc
            .exec_run_scip_with_shutdown(
                &ws,
                "ws:test",
                None,
                &RunScipRequest {
                    scip_relative_path: Some("sample.json".to_string()),
                    sensitivity: Some("shareable".to_string()),
                    ..Default::default()
                },
                None,
            )
            .expect_err("loosening above implicit LocalOnly ceiling must be denied");
        assert!(loosen_err.starts_with("PermissionDenied:"), "{loosen_err}");

        // Instant read-time suppression in `exec_socratic`: ingest Shareable symbol after opting in,
        // confirm `code_anchors` visible under `cloud_llm`, then tighten back to `local_only` -> 0 anchors!
        let mut opt_in = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("soc-demo"),
        );
        opt_in.scip_sensitivity = Some(Sensitivity::Shareable);
        opt_in.write_to_workspace_nofollow(&ws).unwrap();
        let share_resp = backend_arc
            .exec_run_scip_with_shutdown(
                &ws,
                "ws:test",
                None,
                &RunScipRequest {
                    force: true,
                    scip_relative_path: Some("sample.json".to_string()),
                    ..Default::default()
                },
                None,
            )
            .expect("ingest under shareable constitution");
        assert_eq!(share_resp.ingested_symbols, 1);

        let soc_before = backend_arc
            .exec_socratic(
                &ws,
                "ws:test",
                "cloud_llm",
                &SocraticRequest {
                    concept: "ok".to_string(),
                    scip_symbol_opt: Some("rust-analyzer cargo demo 0.1.0 lib/ok().".to_string()),
                    namespace: None,
                },
            )
            .expect("socratic before revoke");
        assert!(!soc_before.code_anchors.is_empty());

        opt_in.scip_sensitivity = Some(Sensitivity::LocalOnly);
        opt_in.write_to_workspace_nofollow(&ws).unwrap();
        let soc_after = backend_arc
            .exec_socratic(
                &ws,
                "ws:test",
                "cloud_llm",
                &SocraticRequest {
                    concept: "ok".to_string(),
                    scip_symbol_opt: Some("rust-analyzer cargo demo 0.1.0 lib/ok().".to_string()),
                    namespace: None,
                },
            )
            .expect("socratic after revoke");
        assert!(soc_after.code_anchors.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
