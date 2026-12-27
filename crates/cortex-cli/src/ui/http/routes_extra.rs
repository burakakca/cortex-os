//! Extended read-only authenticated API handlers for `cortex ui` (`/api/grants`, `/api/shadow`,
//! `/api/adr-health`, `/api/policy`, `/api/webauthn/credentials`), enforcing fail-closed `H12`
//! `local_only` browser isolation (`local_endpoint_verified: false` by default) and zero-secret
//! DTO sanitization.

#![forbid(unsafe_code)]

use super::UiSharedState;
use super::parser::{write_http_response, write_json_err};
use crate::commands::common::try_resolve_cortex_home_dir;
use crate::ipc::current_euid;
use crate::serve::monotonic_iso8601_utc;
use crate::tui::data::{load_tui_grants_readonly, resolve_tui_grants_dir, tui_now_unix_secs};
use crate::ui::webauthn::load_webauthn_credentials_nofollow;
use cortex_admin::AdminReadStore;
use cortex_admin::queries::REDACTED_LOCAL_ONLY_BODY;
use cortex_core::MaintainersRegistry;
use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use serde::Serialize;
use serde_json::json;
use std::path::Path;
use tokio::net::TcpStream;

#[derive(Serialize)]
struct UiWebAuthnCredentialSummary {
    credential_id_b64u: String,
    maintainer_id: String,
    rp_id: String,
    label: String,
}

#[derive(Serialize)]
struct UiMaintainerSummary {
    id: String,
    name: String,
    role: String,
    active: bool,
}

/// Fail-closed allowlist for browser-visible grant targets under `H12` (`!local_endpoint_verified`).
/// Permits ONLY explicit workspace-relative Tier-2A paths (no absolute paths, `~`, `$`, `..`,
/// drive prefixes, or control chars); Tier-2B, Tier-3, host paths, and unknown labels are redacted.
fn is_safe_workspace_relative_tier2a(tier: &str, target: &str) -> bool {
    let tier_ok = matches!(
        tier.to_ascii_lowercase().as_str(),
        "tier2a" | "tier2_workspace" | "tier2_workspace_config"
    );
    if !tier_ok {
        return false;
    }
    let t = target.trim();
    !(t.is_empty()
        || t.starts_with('/')
        || t.starts_with('\\')
        || t.starts_with('~')
        || t.starts_with('$')
        || t.contains(':')
        || t.contains("..")
        || t.chars().any(|c| c.is_control()))
}

/// `GET /api/grants` — Strictly read-only grants audit (zero writes, zero `session_id`/`mac_hex`/
/// `store_mac_hex`/`grants.key`). Under default `H12` browser isolation (`!local_endpoint_verified`),
/// fails closed by redacting ALL grant `reason` strings, ALL non-workspace / Tier-2B / unknown-tier
/// `target` values, and any host filesystem paths in status details or tamper errors.
pub(crate) async fn handle_get_grants(stream: &mut TcpStream, shared: &UiSharedState) {
    let grants_dir = resolve_tui_grants_dir(Some(&shared.config.cortex_db_path));
    let ns = shared.authorized_namespace.clone();
    let redact_local = !shared.config.local_endpoint_verified;

    match load_tui_grants_readonly(grants_dir.as_deref(), Some(&ns), tui_now_unix_secs()) {
        Ok(mut snap) => {
            if redact_local {
                for req in &mut snap.pending {
                    req.reason = REDACTED_LOCAL_ONLY_BODY.to_string();
                    if !is_safe_workspace_relative_tier2a(&req.tier, &req.target) {
                        req.target = REDACTED_LOCAL_ONLY_BODY.to_string();
                    }
                }
                for act in &mut snap.active {
                    act.reason = REDACTED_LOCAL_ONLY_BODY.to_string();
                    if !is_safe_workspace_relative_tier2a(&act.tier, &act.target) {
                        act.target = REDACTED_LOCAL_ONLY_BODY.to_string();
                    }
                }
                if snap.detail.is_some() {
                    snap.detail = Some(
                        "Grant store status restricted in browser view; inspect via `cortex inbox` on /dev/tty."
                            .to_string(),
                    );
                }
            }
            let payload = json!({
                "status": snap.status,
                "detail": snap.detail,
                "redacted_h12": redact_local,
                "redacted_tier2b": redact_local,
                "pending": snap.pending,
                "active": snap.active,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Err(msg) => {
            let safe_msg = if redact_local {
                "POLICY_TAMPER_DETECTED: grant store integrity check failed; inspect via `cortex inbox` or `cortex doctor --only governance` on /dev/tty."
            } else {
                &msg
            };
            write_json_err(stream, 403, "Forbidden", "POLICY_TAMPER_DETECTED", safe_msg).await;
        }
    }
}

/// `GET /api/shadow` — Strictly read-only shadow buffer view (zero `first_session_id`,
/// `last_session_id`, `embedding_q8`). Redacts raw transcript `excerpt` to `[REDACTED: local_only]`
/// when `!local_endpoint_verified`.
pub(crate) async fn handle_get_shadow(
    stream: &mut TcpStream,
    store: &AdminReadStore,
    shared: &UiSharedState,
) {
    let redact_local = !shared.config.local_endpoint_verified;
    let now_iso = monotonic_iso8601_utc();
    match store.list_shadow_candidates_for_namespace(
        Some(&shared.authorized_namespace),
        &now_iso,
        redact_local,
        SHADOW_MAX_ROWS_PER_NAMESPACE,
    ) {
        Ok(candidates) => {
            let corroborated_count = candidates.iter().filter(|c| c.hit_count >= 2).count();
            let single_hit_count = candidates.len().saturating_sub(corroborated_count);
            let payload = json!({
                "redacted": redact_local,
                "corroborated_count": corroborated_count,
                "single_hit_count": single_hit_count,
                "candidates": candidates,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Err(_) => {
            write_json_err(
                stream,
                500,
                "Internal Server Error",
                "QUERY_ERROR",
                "failed to query shadow candidates",
            )
            .await;
        }
    }
}

/// `GET /api/adr-health` — Read-only zero-sidecar ADR health evaluation offloaded to a blocking
/// thread with fail-closed `cloud_llm` redaction when `!local_endpoint_verified`.
pub(crate) async fn handle_get_adr_health(stream: &mut TcpStream, shared: &UiSharedState) {
    let db_path = shared.config.cortex_db_path.clone();
    let code_db_path = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("cortex_code.sqlite"));
    let effective_egress = if shared.config.local_endpoint_verified {
        "strictly_local".to_string()
    } else {
        "cloud_llm".to_string()
    };
    let cfg = AdrHealthConfig {
        workspace: shared.config.workspace_root.clone(),
        namespace: shared.authorized_namespace.clone(),
        db_path: Some(db_path),
        code_db_path,
        cortex_home: try_resolve_cortex_home_dir().ok(),
        effective_egress,
        now_iso: monotonic_iso8601_utc(),
        expected_euid: current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };

    let joined = tokio::task::spawn_blocking(move || evaluate_adr_health(&cfg)).await;
    match joined {
        Ok(Ok(report)) => {
            let bytes = serde_json::to_vec(&report).unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Ok(Err(AdrHealthError::Tamper(msg))) => {
            write_json_err(stream, 403, "Forbidden", "POLICY_TAMPER_DETECTED", &msg).await;
        }
        Ok(Err(AdrHealthError::UsageOrLimit(msg))) => {
            write_json_err(stream, 400, "Bad Request", "ADR_HEALTH_ERROR", &msg).await;
        }
        Err(e) => {
            write_json_err(
                stream,
                500,
                "Internal Server Error",
                "INTERNAL_ERROR",
                &format!("adr health task failed: {e}"),
            )
            .await;
        }
    }
}

/// `GET /api/policy` — Read-only `policy.lock.json` verification and non-secret team governance
/// posture (omits raw SSH public keys).
pub(crate) async fn handle_get_policy(stream: &mut TcpStream, shared: &UiSharedState) {
    let ws = &shared.config.workspace_root;
    let trust_utc = monotonic_iso8601_utc();

    let (lock_json, lock_verified, lock_q2, lock_q1) =
        match cortex_core::verify_policy_lock_nofollow(ws) {
            Ok(Some(lock)) => {
                let q2 = cortex_core::effective_quorum_floor(&lock.effective_controls, false);
                let q1 = cortex_core::effective_quorum_floor(&lock.effective_controls, true);
                (
                    json!({
                        "present": true,
                        "verified": true,
                        "error": serde_json::Value::Null,
                        "schema_version": lock.schema_version,
                        "lock_blake3": lock.lock_blake3,
                        "constitution_blake3": lock.constitution_blake3,
                        "hierarchy": lock.hierarchy,
                        "effective_controls": lock.effective_controls,
                        "parent_controls_floor": lock.parent_controls_floor,
                    }),
                    true,
                    q2,
                    q1,
                )
            }
            Ok(None) => (
                json!({
                    "present": false,
                    "verified": true,
                    "error": serde_json::Value::Null,
                }),
                true,
                1,
                1,
            ),
            Err(msg) => (
                json!({
                    "present": true,
                    "verified": false,
                    "error": msg,
                }),
                false,
                0,
                0,
            ),
        };

    let (team_mode, maintainers_error, reg_q2, reg_q1, policies_count, maintainers) =
        match MaintainersRegistry::load_from_workspace_nofollow(ws) {
            Ok(Some(reg)) => {
                let items: Vec<UiMaintainerSummary> = reg
                    .maintainers
                    .iter()
                    .map(|m| UiMaintainerSummary {
                        id: m.id.clone(),
                        name: m.name.clone(),
                        role: m.role.clone(),
                        active: m.is_active_at(&trust_utc),
                    })
                    .collect();
                (
                    true,
                    None,
                    reg.quorum_two_way_door.unwrap_or(1),
                    reg.quorum_one_way_door.unwrap_or(1),
                    reg.approval_policies.len(),
                    items,
                )
            }
            Ok(None) => (false, None, 1, 1, 0, Vec::new()),
            Err(e) => (true, Some(format!("MAINTAINERS_TAMPERED: {e}")), 0, 0, 0, Vec::new()),
        };

    let active_maintainers_count = maintainers.iter().filter(|m| m.active).count();
    let unsatisfiable = !lock_verified
        || maintainers_error.is_some()
        || (team_mode && active_maintainers_count == 0);
    let (quorum_two, quorum_one) = if unsatisfiable {
        (None, None)
    } else {
        (Some(reg_q2.max(lock_q2)), Some(reg_q1.max(lock_q1)))
    };
    let payload = json!({
        "authorized_namespace": shared.authorized_namespace,
        "local_endpoint_verified": shared.config.local_endpoint_verified,
        "has_controlling_tty": shared.has_controlling_tty,
        "policy_lock": lock_json,
        "team_mode": team_mode,
        "maintainers_error": maintainers_error,
        "maintainers_count": maintainers.len(),
        "active_maintainers_count": active_maintainers_count,
        "quorum_two_way_door": quorum_two,
        "quorum_one_way_door": quorum_one,
        "approval_policies_count": policies_count,
        "maintainers": maintainers,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    write_http_response(stream, 200, "OK", "application/json", &bytes).await;
}

/// `GET /api/webauthn/credentials` — Non-secret passkey selector metadata (`credential_id_b64u`,
/// `maintainer_id`, `rp_id`, `label`; strictly omits `public_key` PEM and `sign_count`).
pub(crate) async fn handle_get_webauthn_credentials(
    stream: &mut TcpStream,
    shared: &UiSharedState,
) {
    let Some(store_path) = shared.config.webauthn_store_path.as_deref() else {
        let bytes = serde_json::to_vec(&json!({ "available": false, "credentials": [] }))
            .unwrap_or_default();
        write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        return;
    };
    match load_webauthn_credentials_nofollow(Path::new(store_path)) {
        Ok(creds) => {
            let sanitized: Vec<UiWebAuthnCredentialSummary> = creds
                .into_iter()
                .map(|c| UiWebAuthnCredentialSummary {
                    credential_id_b64u: c.credential_id_b64u,
                    maintainer_id: c.maintainer_id,
                    rp_id: c.rp_id,
                    label: c.label,
                })
                .collect();
            let bytes = serde_json::to_vec(&json!({
                "available": !sanitized.is_empty(),
                "credentials": sanitized,
            }))
            .unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Err(e) => {
            write_json_err(
                stream,
                403,
                "Forbidden",
                "WEBAUTHN_STORE_ERROR",
                &format!("failed loading WebAuthn credential store: {e}"),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::store::stage_pending_request;
    use cortex_core::CortexEngine;
    use cortex_core::grants::{GrantCapability, GrantTarget, GrantTier, PendingGrantRequest};
    use std::fs;

    #[test]
    fn grants_and_shadow_helpers_redact_tier2b_and_raw_transcripts_and_omit_secrets() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-ui-extra-{}", &nonce[..12]));
        let ws = root.join("repo");
        fs::create_dir_all(&ws).unwrap();
        let db = root.join("cortex.sqlite");
        let ns = "ws:ui-extra-test";

        let eng = CortexEngine::open(&db, None, None, None, 2).expect("open engine");
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates
                 (candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                  first_session_id, last_session_id, hit_count, promoted_mutation_id,
                  created_at, updated_at, expires_at)
                 VALUES ('SHD-UI-1', ?1, 'h1', 'SECRET_USER_TRANSCRIPT_TEXT', 0.94,
                         X'CAFEBABE', 'sess-secret-a', 'sess-secret-b', 2, NULL,
                         '2026-12-25T00:00:00Z', '2026-12-26T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![ns],
            )
            .unwrap();
        }

        let store = AdminReadStore::open_wal_safe(&db, None, Some(&ws), current_euid(), false)
            .expect("open wal safe");
        let redacted_shadow = store
            .list_shadow_candidates_for_namespace(Some(ns), "2026-12-26T12:00:00Z", true, 32)
            .expect("list shadow");
        assert_eq!(redacted_shadow.len(), 1);
        assert_eq!(redacted_shadow[0].excerpt, REDACTED_LOCAL_ONLY_BODY);
        let sh_json = serde_json::to_string(&redacted_shadow).unwrap();
        assert!(!sh_json.contains("SECRET_USER_TRANSCRIPT_TEXT"));
        assert!(!sh_json.contains("sess-secret-a"));
        assert!(!sh_json.contains("CAFEBABE"));

        let grants_dir = root.join("grants");
        let now_unix = tui_now_unix_secs();
        stage_pending_request(
            &grants_dir,
            PendingGrantRequest {
                request_id: "GRQ-UI-2B".into(),
                workspace_ns: ns.into(),
                tier: GrantTier::Tier2SensitiveBreakGlass,
                capability: GrantCapability::FsRead,
                target: GrantTarget::Path {
                    canonical_path: "/secret/prod.env".into(),
                    recursive: false,
                    anchor_ancestor: None,
                    rel_tail: None,
                },
                reason: "SECRET_ENV_REASON".into(),
                suggested_duration: "ttl:10m".into(),
                request_subagent_read: false,
                session_id: Some("grant-secret-session".into()),
                created_at: "2026-12-26T08:00:00Z".into(),
                expires_at: "2099-01-01T00:00:00Z".into(),
                created_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
            },
            now_unix,
        )
        .expect("stage tier2b");

        let mut snap =
            load_tui_grants_readonly(Some(&grants_dir), Some(ns), now_unix).expect("load grants");
        assert_eq!(snap.pending.len(), 1);
        assert!(!is_safe_workspace_relative_tier2a(
            &snap.pending[0].tier,
            &snap.pending[0].target
        ));
        assert!(is_safe_workspace_relative_tier2a(
            "tier2_workspace",
            ".github/workflows/ci.yml"
        ));
        assert!(!is_safe_workspace_relative_tier2a(
            "tier2_workspace",
            "/etc/passwd"
        ));
        assert!(!is_safe_workspace_relative_tier2a(
            "tier2_workspace",
            "../secret.env"
        ));
        assert!(!is_safe_workspace_relative_tier2a(
            "unknown_tier",
            ".github/workflows/ci.yml"
        ));
        for req in &mut snap.pending {
            req.reason = REDACTED_LOCAL_ONLY_BODY.to_string();
            if !is_safe_workspace_relative_tier2a(&req.tier, &req.target) {
                req.target = REDACTED_LOCAL_ONLY_BODY.to_string();
            }
        }
        let g_json = serde_json::to_string(&snap).unwrap();
        assert!(!g_json.contains("/secret/prod.env"));
        assert!(!g_json.contains("SECRET_ENV_REASON"));
        assert!(!g_json.contains("grant-secret-session"));
        assert!(g_json.contains(REDACTED_LOCAL_ONLY_BODY));

        let _ = fs::remove_dir_all(&root);
    }
}
