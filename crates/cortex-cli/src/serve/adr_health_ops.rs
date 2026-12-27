//! Daemon `IpcRequest::AdrHealth` execution with lock-free `SqlitePool::db_file_path`
//! resolution, fail-closed `policy.lock.json`/egress verification, zero-sidecar read-only SQLite
//! (`allow_shm_create: false`), and `cloud_llm` host-path sanitization (`ADR-20261223-98F827`).

#![forbid(unsafe_code)]

use super::{CortexCoreBackend, monotonic_iso8601_utc};
use crate::ipc::{AdrHealthRequest, AdrHealthResponse, current_euid};
use crate::mcp_stdio::adr_health_args::{
    HostPathSanitizeCtx, finalize_adr_health_response, sanitize_host_paths_for_cloud_llm,
    validate_exact_workspace_namespace,
};
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::db::SqlitePool;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Resolve the on-disk file path of `main` from an open `SqlitePool` without acquiring a SQLite
/// connection or taking any lock (returns `Ok(None)` for `:memory:` pools and honors custom
/// `--db`/`--code-db` daemon overrides without risking pool-starvation stalls during busy writes).
pub(crate) fn resolve_pool_main_file_path(
    pool: &SqlitePool,
) -> rusqlite::Result<Option<PathBuf>> {
    Ok(pool.db_file_path().map(Path::to_path_buf))
}

impl CortexCoreBackend {
    /// Execute read-only ADR reality-drift audit on behalf of an authenticated UDS session.
    ///
    /// Never calls `sync_external_sqlite_wal()` (zero RCU lock contention) and passes
    /// `allow_shm_create: false` so read-only health RPCs create strictly `0` files or sidecars.
    pub(crate) fn exec_adr_health(
        &self,
        workspace_root: &Path,
        bound_namespace: &str,
        egress_mode: &'static str,
        req: &AdrHealthRequest,
    ) -> Result<AdrHealthResponse, String> {
        let started = Instant::now();
        let is_cloud_llm = egress_mode != "strictly_local";
        let cortex_home = self.resolve_effective_cortex_home();
        let home_override = self.home_dir_override.as_deref();
        let base_sanitize_ctx = HostPathSanitizeCtx {
            cortex_home: Some(&cortex_home),
            workspace: Some(workspace_root),
            home_override,
            db_path: None,
            code_db_path: None,
        };
        let sanitize_with = |msg: String, ctx: HostPathSanitizeCtx<'_>| -> String {
            if is_cloud_llm {
                sanitize_host_paths_for_cloud_llm(&msg, ctx)
            } else {
                msg
            }
        };

        if let Err((code, msg)) =
            validate_exact_workspace_namespace(bound_namespace, req.namespace.as_deref())
        {
            let clean = sanitize_with(msg, base_sanitize_ctx);
            let out = if clean.starts_with(code) {
                clean
            } else {
                format!("{code}: {clean}")
            };
            return Err(out);
        }

        // Fail-closed O_NOFOLLOW `policy.lock.json`, egress lock, and required-axiom gate.
        self.load_verified_workspace_bundle_full(workspace_root, Some(egress_mode), false)
            .map_err(|e| sanitize_with(e, base_sanitize_ctx))?;

        let db_path = resolve_pool_main_file_path(self.engine.cortex_pool()).map_err(|e| {
            format!(
                "ADR_HEALTH_BACKEND_ERROR: {}",
                sanitize_with(format!("failed to resolve cortex db path: {e}"), base_sanitize_ctx)
            )
        })?;
        let code_db_path = match self.engine.code_pool() {
            Some(cp) => resolve_pool_main_file_path(cp).map_err(|e| {
                format!(
                    "ADR_HEALTH_BACKEND_ERROR: {}",
                    sanitize_with(
                        format!("failed to resolve cortex code db path: {e}"),
                        base_sanitize_ctx,
                    )
                )
            })?,
            None => None,
        };
        let sanitize_ctx = HostPathSanitizeCtx {
            cortex_home: Some(&cortex_home),
            workspace: Some(workspace_root),
            home_override,
            db_path: db_path.as_deref(),
            code_db_path: code_db_path.as_deref(),
        };
        let now_iso = self
            .now_iso_override
            .clone()
            .unwrap_or_else(monotonic_iso8601_utc);

        let cfg = AdrHealthConfig {
            workspace: workspace_root.to_path_buf(),
            namespace: bound_namespace.to_string(),
            db_path: db_path.clone(),
            code_db_path: code_db_path.clone(),
            cortex_home: Some(cortex_home.clone()),
            effective_egress: egress_mode.to_string(),
            now_iso,
            expected_euid: current_euid(),
            strict: req.strict,
            allow_shm_create: false,
            churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
            churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
            max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
            vanilla: false,
            adr_dir_override: None,
        };

        let report = match evaluate_adr_health(&cfg) {
            Ok(r) => r,
            Err(AdrHealthError::Tamper(msg)) => {
                let clean = sanitize_with(msg, sanitize_ctx);
                let out = if clean.starts_with("POLICY_TAMPER_DETECTED") {
                    clean
                } else {
                    format!("POLICY_TAMPER_DETECTED: {clean}")
                };
                return Err(out);
            }
            Err(AdrHealthError::UsageOrLimit(msg)) => {
                let clean = sanitize_with(msg, sanitize_ctx);
                let out = if clean.starts_with("CLI_USAGE_ERROR") {
                    clean
                } else {
                    format!("CLI_USAGE_ERROR: {clean}")
                };
                return Err(out);
            }
        };

        let resp = AdrHealthResponse {
            report,
            effective_egress_mode: egress_mode.to_string(),
            bound_namespace: bound_namespace.to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: started.elapsed().as_micros() as u64,
        };

        Ok(finalize_adr_health_response(resp, is_cloud_llm, sanitize_ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::stamp_markdown_document;
    use crate::commands::common::resolve_workspace_namespace;
    use cortex_core::adr_health::{
        CODE_ADR_ACTIVE_CONFLICT, CODE_ADR_LIFECYCLE_INVALID, CODE_ADR_LIFECYCLE_UNPINNED,
        DbSyncStatus, ScipHealthStatus,
    };
    use cortex_core::adr_lifecycle::{
        ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleEntry,
        AdrLifecycleLedger, AdrLifecycleStatus, serialize_adr_lifecycle_ledger,
        write_solo_lifecycle_pin,
    };
    use cortex_core::conflicts_ops::upsert_conflict_edge_active_in_tx;
    use cortex_core::md_sync::parse_markdown_adr;
    use cortex_core::{
        ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeRecord, NodeType,
        PolicyControls, PolicyTemplateKind, Reversibility, Sensitivity, StageStatus,
        build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::process::Command;
    use std::sync::Arc;

    fn fresh_dir(label: &str) -> PathBuf {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-ah-ops-{label}-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn git_ok(ws: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(ws)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn seed_verified_adr(
        eng: &CortexEngine,
        ns: &str,
        uid: &str,
        title: &str,
        body: &str,
        sensitivity: Sensitivity,
        ts: &str,
    ) -> NodeRecord {
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "adr-health-ops-test".into(),
        };
        eng.insert_node_attested(
            &NewNode {
                namespace: ns.to_string(),
                uid: uid.to_string(),
                node_type: NodeType::Decision,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(sensitivity),
                model_id: None,
                valid_from: ts.to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: ts.to_string(),
            },
            &att,
        )
        .expect("seed verified ADR")
    }

    #[test]
    fn resolve_pool_main_file_path_handles_custom_file_paths_and_in_memory_pools() {
        let mem = CortexEngine::open_in_memory().expect("in-memory engine");
        assert!(resolve_pool_main_file_path(mem.cortex_pool()).unwrap().is_none());
        if let Some(cp) = mem.code_pool() {
            assert!(resolve_pool_main_file_path(cp).unwrap().is_none());
        }

        let root = fresh_dir("pool-paths");
        let custom_db = root.join("custom-dir/alt_cortex.sqlite");
        let custom_code_db = root.join("custom-dir/alt_code.sqlite");
        fs::create_dir_all(custom_db.parent().unwrap()).unwrap();
        let eng = CortexEngine::open(&custom_db, Some(&custom_code_db), None, None, 2)
            .expect("file-backed engine");
        assert_eq!(
            resolve_pool_main_file_path(eng.cortex_pool())
                .unwrap()
                .map(|p| fs::canonicalize(p).unwrap()),
            Some(fs::canonicalize(&custom_db).unwrap())
        );
        assert_eq!(
            resolve_pool_main_file_path(eng.code_pool().unwrap())
                .unwrap()
                .map(|p| fs::canonicalize(p).unwrap()),
            Some(fs::canonicalize(&custom_code_db).unwrap())
        );

        // Resolving file path must remain lock-free even when every pool permit is held.
        let one_slot_pool = SqlitePool::open_code(&custom_code_db, 1).expect("1-slot code pool");
        let _held = one_slot_pool.acquire().expect("hold sole permit");
        assert_eq!(
            resolve_pool_main_file_path(&one_slot_pool)
                .unwrap()
                .map(|p| fs::canonicalize(p).unwrap()),
            Some(fs::canonicalize(&custom_code_db).unwrap())
        );
        drop(_held);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exec_adr_health_enforces_h12_matrix_solo_pin_scip_conflicts_and_cloud_sanitization() {
        let root = fresh_dir("h12-matrix");
        let home = root.join("home");
        let cortex_home = home.join(".cortex");
        let ws = root.join("ws");
        fs::create_dir_all(&cortex_home).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_cortex")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), "pub fn public_entry() {}\n").unwrap();
        fs::write(ws.join("src/secret_mod.rs"), "pub fn hidden_fn() {}\n").unwrap();

        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ah-ops"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        let (md_a, _, _) = stamp_markdown_document(
            "---\nuid: ADR-OPS-A\ntitle: Public Gateway\nnode_type: DECISION\nreversibility: one_way_door\nsensitivity: shareable\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/main.rs\"\n---\n\n# Public Gateway\n\n## Decision\n\nKeep `src/main.rs::public_entry` and `src/main.rs::missing_symbol` checked.\n",
            "docs/adr/ADR-OPS-A.md",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        let (md_b, _, _) = stamp_markdown_document(
            "---\nuid: ADR-OPS-B\ntitle: Public Queue\nnode_type: DECISION\nreversibility: one_way_door\nsensitivity: shareable\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/main.rs\"\n---\n\n# Public Queue\n\n## Decision\n\nKeep queue depth bounded.\n",
            "docs/adr/ADR-OPS-B.md",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        let (md_local, _, _) = stamp_markdown_document(
            "---\nuid: ADR-OPS-SECRET\ntitle: TOPSECRET_LOCAL_ADR\nnode_type: DECISION\nreversibility: one_way_door\nsensitivity: local_only\nvalid_from: 2026-12-01\npath_globs:\n  - \"src/secret_mod.rs\"\n---\n\n# TOPSECRET\n\n## Decision\n\nPRIVATE_SECRET_PROSE_NEVER_LEAK.\n",
            "docs/adr/ADR-OPS-SECRET.md",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        fs::write(ws.join("docs/adr/ADR-OPS-A.md"), &md_a).unwrap();
        fs::write(ws.join("docs/adr/ADR-OPS-B.md"), &md_b).unwrap();
        fs::write(ws.join("docs/adr/ADR-OPS-SECRET.md"), &md_local).unwrap();

        // Write a real solo `_cortex/adr_lifecycle.json` AND verify host-local pin in `cortex_home`.
        let bound_a = parse_markdown_adr(&md_a)
            .unwrap()
            .frontmatter
            .cortex_bound_blake3
            .unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(
            "ADR-OPS-A".to_string(),
            AdrLifecycleEntry {
                revision: 1,
                status: AdrLifecycleStatus::Active,
                target_bound_digest: bound_a,
                last_reviewed_at: Some("2026-12-10T00:00:00Z".to_string()),
                contest_status: AdrContestStatus::None,
                contest_reason: None,
                revocation_kind: None,
                superseded_by: None,
                reason: Some("Solo pin online verify".to_string()),
                updated_at: "2026-12-10T00:00:00Z".to_string(),
                signatures: Vec::new(),
            },
        );
        let ledger = AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
            ledger_id: "22222222222222222222222222222222".to_string(),
            revision: 1,
            entries,
        };
        let ledger_json = serialize_adr_lifecycle_ledger(&ledger).unwrap();
        fs::write(ws.join("_cortex/adr_lifecycle.json"), &ledger_json).unwrap();

        git_ok(&ws, &["init", "-q"]);
        git_ok(&ws, &["config", "user.name", "Tester"]);
        git_ok(&ws, &["config", "user.email", "tester@example.com"]);
        git_ok(&ws, &["add", "."]);
        git_ok(&ws, &["commit", "-m", "seed"]);
        let head_sha = git_ok(&ws, &["rev-parse", "HEAD"]);
        let canon_ws = fs::canonicalize(&ws).unwrap();
        let pin_path =
            write_solo_lifecycle_pin(&cortex_home, &canon_ws, &ledger_json, 1).unwrap();

        let db_path = root.join("custom_dbs/main.sqlite");
        let code_db_path = root.join("custom_dbs/code.sqlite");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let eng = Arc::new(
            CortexEngine::open(&db_path, Some(&code_db_path), None, None, 2).expect("open engine"),
        );
        let ns = resolve_workspace_namespace(&canon_ws, None);

        let n_a = seed_verified_adr(
            &eng,
            &ns,
            "ADR-OPS-A",
            "Public Gateway",
            "## Decision\n\nKeep public entry checked.\n",
            Sensitivity::Shareable,
            "2026-12-01T00:00:00Z",
        );
        let n_b = seed_verified_adr(
            &eng,
            &ns,
            "ADR-OPS-B",
            "Public Queue",
            "## Decision\n\nKeep queue depth bounded.\n",
            Sensitivity::Shareable,
            "2026-12-02T00:00:00Z",
        );
        let n_loc = seed_verified_adr(
            &eng,
            &ns,
            "ADR-OPS-SECRET",
            "TOPSECRET_LOCAL_ADR",
            "## Decision\n\nPRIVATE_SECRET_PROSE_NEVER_LEAK.\n",
            Sensitivity::LocalOnly,
            "2026-12-03T00:00:00Z",
        );
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let _ = upsert_conflict_edge_active_in_tx(
                &conn,
                &ns,
                &n_a,
                &n_b,
                "2026-12-04T00:00:00Z",
                "public conflict",
            )
            .unwrap();
            let _ = upsert_conflict_edge_active_in_tx(
                &conn,
                &ns,
                &n_a,
                &n_loc,
                "2026-12-05T00:00:00Z",
                "secret local conflict",
            )
            .unwrap();
        }

        // Seed mixed shareable + local_only SCIP at HEAD -> PartialLocalOnlySkipped under cloud_llm.
        let shareable_scip = r#"{"documents":[{"relative_path":"src/main.rs","language":"rust","symbols":[{"symbol":"rust-analyzer cargo app 0.1.0 main/public_entry().","kind":"Function","display_name":"public_entry"}],"relationships":[]}]}"#;
        let local_scip = r#"{"documents":[{"relative_path":"src/secret_mod.rs","language":"rust","symbols":[{"symbol":"rust-analyzer cargo app 0.1.0 secret_mod/hidden_fn().","kind":"Function","display_name":"hidden_fn"}],"relationships":[]}]}"#;
        eng.ingest_scip_json_for_namespace(
            &ns,
            Sensitivity::Shareable,
            shareable_scip,
            &head_sha,
            "2026-12-10T00:00:00Z",
        )
        .unwrap();
        eng.ingest_scip_json_for_namespace(
            &ns,
            Sensitivity::LocalOnly,
            local_scip,
            &head_sha,
            "2026-12-10T00:00:00Z",
        )
        .unwrap();

        let backend = CortexCoreBackend::with_now_iso(Arc::clone(&eng), "2026-12-15T00:00:00Z")
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home);

        // 1. Online `cloud_llm`: solo pin verified (no ADR_LIFECYCLE_UNPINNED/INVALID), DB checked,
        //    only shareable-shareable ADR_ACTIVE_CONFLICT visible, local_only ADR + conflict
        //    hidden, SCIP reports PartialLocalOnlySkipped (no per-symbol oracle).
        let cloud_resp = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .expect("cloud_llm adr_health ok");
        assert_eq!(cloud_resp.report.summary.db_sync_status, DbSyncStatus::Checked);
        assert_eq!(
            cloud_resp.report.summary.scip_status,
            ScipHealthStatus::PartialLocalOnlySkipped
        );
        assert_eq!(cloud_resp.report.summary.local_only_skipped_adrs, 1);
        assert!(!cloud_resp.offline_stateless);
        assert!(cloud_resp.offline_advisory.is_none());
        assert!(
            !cloud_resp.report.findings.iter().any(|f| {
                f.code == CODE_ADR_LIFECYCLE_UNPINNED || f.code == CODE_ADR_LIFECYCLE_INVALID
            }),
            "verified solo pin online must not emit UNPINNED/INVALID: {:?}",
            cloud_resp.report.findings
        );
        let conflicts: Vec<_> = cloud_resp
            .report
            .findings
            .iter()
            .filter(|f| f.code == CODE_ADR_ACTIVE_CONFLICT)
            .collect();
        assert_eq!(conflicts.len(), 1, "only shareable conflict visible: {conflicts:?}");
        assert_eq!(conflicts[0].uid.as_deref(), Some("ADR-OPS-A"));
        assert_eq!(conflicts[0].related_uid.as_deref(), Some("ADR-OPS-B"));
        let serialized_cloud = serde_json::to_string(&cloud_resp).unwrap();
        assert!(!serialized_cloud.contains("ADR-OPS-SECRET"));
        assert!(!serialized_cloud.contains("TOPSECRET_LOCAL_ADR"));
        assert!(!serialized_cloud.contains("PRIVATE_SECRET_PROSE_NEVER_LEAK"));
        assert!(!serialized_cloud.contains(&home.display().to_string()));
        assert!(!serialized_cloud.contains(&canon_ws.display().to_string()));

        // 2. Online `strictly_local`: sees local_only ADR + both conflicts + Fresh SCIP.
        let local_resp = backend
            .exec_adr_health(&canon_ws, &ns, "strictly_local", &AdrHealthRequest::default())
            .expect("strictly_local adr_health ok");
        assert_eq!(local_resp.report.summary.scip_status, ScipHealthStatus::Fresh);
        assert_eq!(local_resp.report.summary.local_only_skipped_adrs, 0);
        assert_eq!(
            local_resp
                .report
                .findings
                .iter()
                .filter(|f| f.code == CODE_ADR_ACTIVE_CONFLICT)
                .count(),
            2
        );

        // 3. Exact namespace guards: foreign -> NAMESPACE_BOLA_DENIED, `<ns>::sub` -> CLI_USAGE_ERROR.
        let sub_err = backend
            .exec_adr_health(
                &canon_ws,
                &ns,
                "cloud_llm",
                &AdrHealthRequest {
                    strict: false,
                    namespace: Some(format!("{ns}::payments")),
                },
            )
            .unwrap_err();
        assert!(sub_err.contains("CLI_USAGE_ERROR"), "{sub_err}");

        let bola_err = backend
            .exec_adr_health(
                &canon_ws,
                &ns,
                "cloud_llm",
                &AdrHealthRequest {
                    strict: false,
                    namespace: Some("ws:other-tenant".to_string()),
                },
            )
            .unwrap_err();
        assert!(
            bola_err.contains("NAMESPACE_BOLA_DENIED") || bola_err.contains("BOLA"),
            "{bola_err}"
        );

        // 4. Non-vacuous path-bearing `SoloPinOutcome::Tamper`: relax permissions on `pin_path`
        //    to `0o644` so `verify_solo_lifecycle_pin` embeds `pin_path` inside `cortex_home`, and
        //    assert `cloud_llm` replaces it with `$CORTEX_HOME` without leaking raw host paths.
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pin_path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let tamper_pin_resp = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .expect("tampered pin produces finding");
        let pin_finding = tamper_pin_resp
            .report
            .findings
            .iter()
            .find(|f| f.code == CODE_ADR_LIFECYCLE_INVALID)
            .expect("expected ADR_LIFECYCLE_INVALID on world-readable solo pin");
        assert!(
            pin_finding.message.contains("$CORTEX_HOME"),
            "expected non-vacuous $CORTEX_HOME substitution in pin finding: {}",
            pin_finding.message
        );
        assert!(
            !pin_finding.message.contains(&home.display().to_string()),
            "raw home path leaked in tampered pin finding: {}",
            pin_finding.message
        );
        assert!(
            !pin_finding.message.contains(&cortex_home.display().to_string()),
            "raw cortex_home leaked in tampered pin finding: {}",
            pin_finding.message
        );

        // 5. Non-vacuous path-bearing `AdrHealthError::Tamper`: symlink inside `docs/adr/` must
        //    start with `POLICY_TAMPER_DETECTED`, replace workspace prefix with `$WORKSPACE`, and
        //    never leak raw `canon_ws`.
        let outside_file = root.join("outside.md");
        fs::write(&outside_file, "# outside\n").unwrap();
        let evil_sym = canon_ws.join("docs/adr/evil_sym.md");
        std::os::unix::fs::symlink(&outside_file, &evil_sym).unwrap();
        let sym_err = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .unwrap_err();
        assert!(sym_err.starts_with("POLICY_TAMPER_DETECTED"), "{sym_err}");
        assert!(
            sym_err.contains("$WORKSPACE/docs/adr/evil_sym.md"),
            "expected non-vacuous $WORKSPACE redaction in AdrHealthError::Tamper: {sym_err}"
        );
        assert!(
            !sym_err.contains(&canon_ws.display().to_string()),
            "raw workspace path leaked in symlink tamper error: {sym_err}"
        );
        let _ = fs::remove_file(&evil_sym);

        // 6. `policy.lock.json` `parent_controls_floor` locking `strictly_local` denies `cloud_llm`
        //    even when `effective_controls.egress_mode` is `cloud_llm`, and tampering
        //    `_genesis/constitution.yaml` fails with `POLICY_TAMPER_DETECTED`.
        let mut child_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        child_controls.egress_mode = "cloud_llm".to_string();
        let mut parent_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        parent_floor.egress_mode = "strictly_local".to_string();
        let floor_lock = cortex_core::policy_ratchet::compute_policy_lock_with_parent_floor(
            &canon_ws,
            &child_controls,
            &[],
            Some(&parent_floor),
        )
        .unwrap();
        write_policy_lock_nofollow(&canon_ws, &floor_lock).unwrap();
        let floor_err = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .unwrap_err();
        assert!(
            floor_err.starts_with("POLICY_EGRESS_DENIED") || floor_err.contains("POLICY_EGRESS_DENIED"),
            "parent_controls_floor must deny cloud_llm: {floor_err}"
        );

        let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        strict_controls.egress_mode = "strictly_local".to_string();
        let lock = compute_policy_lock(&canon_ws, &strict_controls, &[]).unwrap();
        write_policy_lock_nofollow(&canon_ws, &lock).unwrap();
        let egress_err = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .unwrap_err();
        assert!(egress_err.contains("POLICY_EGRESS_DENIED"), "{egress_err}");

        fs::write(
            canon_ws.join("_genesis/constitution.yaml"),
            format!("{}\n# tampered\n", c.to_yaml_string()),
        )
        .unwrap();
        let tamper_err = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .unwrap_err();
        assert!(tamper_err.starts_with("POLICY_TAMPER_DETECTED"), "{tamper_err}");
        assert!(
            !tamper_err.contains(&canon_ws.display().to_string()),
            "raw workspace path leaked in tamper error: {tamper_err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exec_adr_health_sanitizes_custom_db_paths_outside_home_and_workspace_under_cloud_llm() {
        let root = fresh_dir("custom-db-redact");
        let home = root.join("home");
        let cortex_home = home.join(".cortex");
        let ws = root.join("ws");
        let external_db_dir = root.join("ext_custom_storage_98f827");
        fs::create_dir_all(&cortex_home).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(&external_db_dir).unwrap();
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("cust-db"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        let custom_db = external_db_dir.join("alt_main.sqlite");
        let eng = Arc::new(CortexEngine::open(&custom_db, None, None, None, 2).unwrap());
        let canon_ws = fs::canonicalize(&ws).unwrap();
        let ns = resolve_workspace_namespace(&canon_ws, None);
        let backend = CortexCoreBackend::with_now_iso(eng, "2026-12-15T00:00:00Z")
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home);

        // 1. Path-bearing `AdrHealthError::Tamper`: replace `-wal` sidecar with a symlink so
        //    `open_sqlite_readonly_wal_safe` embeds `custom_db`'s host path in `Tamper`.
        let decoy = root.join("decoy.txt");
        fs::write(&decoy, "x").unwrap();
        let wal_path = PathBuf::from(format!("{}-wal", custom_db.display()));
        let _ = fs::remove_file(&wal_path);
        std::os::unix::fs::symlink(&decoy, &wal_path).unwrap();

        let err = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .unwrap_err();
        assert!(err.starts_with("POLICY_TAMPER_DETECTED"), "{err}");
        assert!(
            !err.contains("ext_custom_storage_98f827"),
            "custom DB directory leaked in Tamper error under cloud_llm: {err}"
        );
        assert!(
            err.contains("$CORTEX_DB") || err.contains("$CORTEX_DB_DIR"),
            "expected $CORTEX_DB or $CORTEX_DB_DIR placeholder in sanitized error: {err}"
        );

        // 2. Path-bearing `summary.db_detail`: remove symlinked `-wal`, keep `-wal` absent,
        //    and revoke read permissions on `custom_db` (`0o000`) so the open pool still serves
        //    `PRAGMA database_list;` while `evaluate_adr_health`'s RO open returns `Unreadable`
        //    with `custom_db` in `db_detail`, redacted under `cloud_llm`.
        let _ = fs::remove_file(&wal_path);
        let shm_path = PathBuf::from(format!("{}-shm", custom_db.display()));
        let _ = fs::remove_file(&shm_path);
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&custom_db, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let unreadable = backend
            .exec_adr_health(&canon_ws, &ns, "cloud_llm", &AdrHealthRequest::default())
            .expect("unreadable custom DB degrades to Unreadable summary");
        assert_eq!(
            unreadable.report.summary.db_sync_status,
            DbSyncStatus::Unreadable
        );
        let detail = unreadable
            .report
            .summary
            .db_detail
            .as_deref()
            .expect("expected db_detail on Unreadable");
        assert!(
            !detail.contains("ext_custom_storage_98f827"),
            "custom DB directory leaked in db_detail under cloud_llm: {detail}"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&custom_db, fs::Permissions::from_mode(0o600));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exec_adr_health_creates_zero_sidecars_including_wal_without_shm() {
        let root = fresh_dir("zero-sidecar");
        let home = root.join("home");
        let cortex_home = home.join(".cortex");
        let ws = root.join("ws");
        fs::create_dir_all(&cortex_home).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("zero-sc"));
        c.write_to_workspace_nofollow(&ws).unwrap();

        // Create a real WAL-mode SQLite DB, then simulate WAL-without-SHM by closing cleanly and
        // placing a stale `-wal` with no `-shm`. `allow_shm_create: false` must NOT create `-shm`
        // and must degrade cleanly to `Unreadable` instead of crashing or mutating disk.
        let ro_db = root.join("wal_no_shm.sqlite");
        {
            let conn = rusqlite::Connection::open(&ro_db).unwrap();
            let _: String = conn
                .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
                .unwrap();
            conn.execute_batch("CREATE TABLE t(x INT); INSERT INTO t VALUES (1);")
                .unwrap();
        }
        let wal_file = PathBuf::from(format!("{}-wal", ro_db.display()));
        let shm_file = PathBuf::from(format!("{}-shm", ro_db.display()));
        let _ = fs::remove_file(&shm_file);
        fs::write(&wal_file, vec![0u8; 64]).unwrap();
        assert!(!shm_file.exists());

        let canon_ws = fs::canonicalize(&ws).unwrap();
        let ns = resolve_workspace_namespace(&canon_ws, None);
        let cfg = AdrHealthConfig {
            workspace: canon_ws,
            namespace: ns,
            db_path: Some(ro_db.clone()),
            code_db_path: None,
            cortex_home: Some(cortex_home),
            effective_egress: "cloud_llm".to_string(),
            now_iso: "2026-12-15T00:00:00Z".to_string(),
            expected_euid: current_euid(),
            strict: false,
            allow_shm_create: false,
            churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
            churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
            max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
            vanilla: false,
            adr_dir_override: None,
        };
        let report = evaluate_adr_health(&cfg).expect("degrades cleanly without creating shm");
        assert!(
            !shm_file.exists(),
            "allow_shm_create: false MUST NOT create -shm sidecar"
        );
        assert_eq!(report.summary.db_sync_status, DbSyncStatus::Unreadable);

        let _ = fs::remove_dir_all(&root);
    }
}
