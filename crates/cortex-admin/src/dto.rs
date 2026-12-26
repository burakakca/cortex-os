//! Typed administrative DTOs and `O_NOFOLLOW` workspace rule/ADR readers for `cortex-admin`.

#![forbid(unsafe_code)]

use cortex_core::fs_safe::verify_dir_chain_nofollow;
use cortex_core::yaml_rule_severity::scan_workspace_rule_inventory_nofollow_current_euid;
use cortex_core::{TokenStatsSummary, TokenSurfaceBreakdown, verify_policy_lock_nofollow};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminOverviewSnapshot {
    pub schema_version: String,
    pub model_id: String,
    pub next_wal_seq: u64,
    pub snapshot_epoch: u64,
    pub active_nodes: usize,
    pub provisional_nodes: usize,
    pub deprecated_nodes: usize,
    pub pending_hitl_count: usize,
    pub applied_migrations: usize,
    pub rules_count: usize,
    pub adr_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPendingHitlItem {
    pub mutation_id: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub target_title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_body: String,
    pub target_reversibility: String,
    pub requested_action: String,
    pub status: String,
    pub actor: String,
    pub reason: String,
    pub approvals_count: usize,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_candidates_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminNodeItem {
    pub uid: String,
    pub namespace: String,
    pub node_type: String,
    pub title: String,
    pub body: String,
    pub epistemic_status: String,
    pub stage_status: String,
    pub reversibility: String,
    pub sensitivity: String,
    pub rev_seq: i64,
    pub wal_seq: i64,
    pub valid_from: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_horizon_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRuleItem {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub source_path: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGovernanceEventItem {
    pub event_id: String,
    pub namespace: String,
    pub harness: String,
    pub event_kind: String,
    pub decision: String,
    pub exit_code: i32,
    pub rule_or_uid: Option<String>,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminViolationHeatmapRow {
    pub rule_or_uid: String,
    pub harness: String,
    pub denials: u64,
    pub total_events: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminFinOpsReport {
    pub token_stats: TokenStatsSummary,
    pub estimated_usd_saved_at_3_per_m: f64,
    pub top_surfaces: Vec<TokenSurfaceBreakdown>,
    /// Total allocated `budget_tokens` summed across `token_usage_events` (`DC-6`).
    #[serde(default)]
    pub total_budget_tokens: u64,
    /// `100.0 * total_estimated_tokens / total_budget_tokens` when `total_budget_tokens > 0`, else `0.0` (`DC-6`).
    #[serde(default)]
    pub budget_utilization_pct: f64,
}

/// Read-only archived revision record queried from `node_revisions` or `edge_revisions` (`DC-6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEntityRevisionItem {
    /// `"node"` (`node_revisions`) or `"edge"` (`edge_revisions`).
    pub entity_kind: String,
    /// `node_uid` or `edge_id`.
    pub entity_id: String,
    pub namespace: String,
    pub rev_seq: i64,
    /// Archived node `title` or edge `relation`.
    pub title_or_relation: String,
    /// Archived node `body` (redacted when `local_only` and redaction is enabled) or edge `weight`.
    pub body_or_weight: String,
    pub epistemic_status: Option<String>,
    pub stage_status: String,
    pub sensitivity: Option<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub wal_seq: i64,
    pub change_reason: String,
    pub archived_at: String,
}

/// Strictly sanitized read-only shadow buffer candidate record (omits `first_session_id`,
/// `last_session_id`, and `embedding_q8`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminShadowCandidateItem {
    pub candidate_id: String,
    pub hit_count: i64,
    pub verified: bool,
    pub decision_score: f64,
    pub expires_at: String,
    pub updated_at: String,
    pub excerpt: String,
}

pub(crate) fn list_rules_nofollow(
    ws: &Path,
    include_local_and_provisional: bool,
) -> anyhow::Result<Vec<AdminRuleItem>> {
    let policy_lock = verify_policy_lock_nofollow(ws).map_err(|msg| {
        if msg.contains("POLICY_TAMPER_DETECTED") {
            anyhow::anyhow!("{msg}")
        } else {
            anyhow::anyhow!("POLICY_TAMPER_DETECTED: {msg}")
        }
    })?;
    let items = scan_workspace_rule_inventory_nofollow_current_euid(
        ws,
        include_local_and_provisional,
        policy_lock.as_ref(),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(items
        .into_iter()
        .map(|r| AdminRuleItem {
            id: r.id,
            kind: r.kind,
            severity: r.severity,
            source_path: r.source_path,
            summary: r.summary,
            enforces: r.enforces,
        })
        .collect())
}

pub(crate) fn count_workspace_adrs(ws: &Path) -> usize {
    let mut count = 0usize;
    for segs in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        let Ok(Some(dir)) = verify_dir_chain_nofollow(ws, segs) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if (ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
                && fs::symlink_metadata(&p)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::yaml_rule_severity::{
        MAX_RULE_INVENTORY_FILES_CAP as MAX_RULES_FILES_CAP,
        MAX_RULE_INVENTORY_WALK_DEPTH as MAX_RULES_WALK_DEPTH,
    };
    use std::os::unix::fs::symlink;

    #[test]
    fn list_rules_and_count_adrs_reject_symlinked_parent_directories_and_scope_egress() {
        let base = std::env::temp_dir().join(format!("cx_admin_dto_t2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside");
        fs::create_dir_all(outside.join("rules")).unwrap();
        fs::create_dir_all(outside.join("adr")).unwrap();
        fs::write(
            outside.join("rules/secret.yml"),
            "id: OUTSIDE-RULE\nseverity: error\nmessage: EXFIL\n",
        )
        .unwrap();
        fs::write(outside.join("adr/001.md"), "# Outside\n").unwrap();

        let ws_sym = base.join("ws_sym");
        fs::create_dir_all(&ws_sym).unwrap();
        symlink(&outside, ws_sym.join(".cortex")).unwrap();
        symlink(&outside, ws_sym.join("docs")).unwrap();

        let err = list_rules_nofollow(&ws_sym, true).expect_err("symlinked .cortex must fail");
        assert!(err.to_string().contains("POLICY_TAMPER_DETECTED"));
        assert_eq!(count_workspace_adrs(&ws_sym), 0);

        let ws_ok = base.join("ws_ok");
        fs::create_dir_all(ws_ok.join(".cortex/rules")).unwrap();
        fs::write(
            ws_ok.join(".cortex/rules/public_verified.yml"),
            "id: PUBLIC-VERIFIED\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: ok\n",
        )
        .unwrap();
        fs::write(
            ws_ok.join(".cortex/rules/local_prov.yml"),
            "id: LOCAL-PROV\nsensitivity: local_only\nstatus: PROVISIONAL\nmessage: secret\n",
        )
        .unwrap();
        fs::write(
            ws_ok.join(".cortex/rules/omitted.yml"),
            "id: OMITTED-META\nmessage: implicit_local\n",
        )
        .unwrap();
        fs::write(
            ws_ok.join(".cortex/rules/wrapped_local.yml"),
            "sensitivity: local_only\nepistemic_status: PROVISIONAL\nrules:\n  - id: WRAPPED-LOCAL\n    message: secret\n",
        )
        .unwrap();

        let all_local = list_rules_nofollow(&ws_ok, true).expect("strictly_local");
        assert_eq!(all_local.len(), 4);

        let cloud_only = list_rules_nofollow(&ws_ok, false).expect("cloud_llm");
        assert_eq!(cloud_only.len(), 1);
        assert_eq!(cloud_only[0].id, "PUBLIC-VERIFIED");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn list_rules_nofollow_scans_nested_subdirs_and_enforces_symlink_depth_and_cap() {
        let base = std::env::temp_dir().join(format!("cx_admin_dto_rec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".cortex/rules/backend")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules/security")).unwrap();
        fs::write(
            ws.join(".cortex/rules/root.yml"),
            "id: ROOT-RULE\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nmessage: root\n",
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/backend/sql.yaml"),
            "id: BACKEND-SQL\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: no raw sql\n",
        )
        .unwrap();
        fs::write(
            ws.join(".cortex/rules/security/auth.yml"),
            "id: SECURITY-AUTH\nsensitivity: local_only\nepistemic_status: PROVISIONAL\nmessage: draft\n",
        )
        .unwrap();

        let all = list_rules_nofollow(&ws, true).expect("recursive strictly_local");
        let ids: Vec<&str> = all.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["BACKEND-SQL", "ROOT-RULE", "SECURITY-AUTH"]);
        assert_eq!(all[0].source_path, ".cortex/rules/backend/sql.yaml");

        let cloud = list_rules_nofollow(&ws, false).expect("recursive cloud_llm");
        let cloud_ids: Vec<&str> = cloud.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(cloud_ids, vec!["BACKEND-SQL", "ROOT-RULE"]);

        // Symlinked nested rule fails closed with POLICY_TAMPER_DETECTED
        let outside = base.join("outside.yaml");
        fs::write(&outside, "id: EXFIL\nmessage: bad\n").unwrap();
        symlink(&outside, ws.join(".cortex/rules/security/link.yaml")).unwrap();
        let sym_err = list_rules_nofollow(&ws, true).expect_err("nested symlink must fail");
        assert!(sym_err.to_string().contains("POLICY_TAMPER_DETECTED"));
        fs::remove_file(ws.join(".cortex/rules/security/link.yaml")).unwrap();

        // Depth > 8 rejected
        let ws_deep = base.join("ws_deep");
        let mut deep = ws_deep.join(".cortex/rules");
        for i in 0..=MAX_RULES_WALK_DEPTH {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let deep_err = list_rules_nofollow(&ws_deep, true).expect_err("depth > 8 must fail");
        assert!(deep_err.to_string().contains("recursion depth exceeds"));

        // File cap > 512 rejected
        let ws_cap = base.join("ws_cap");
        let bulk = ws_cap.join(".cortex/rules/bulk");
        fs::create_dir_all(&bulk).unwrap();
        for i in 0..=MAX_RULES_FILES_CAP {
            fs::write(
                bulk.join(format!("r{i:04}.yaml")),
                format!("id: R-{i}\nmessage: ok\n"),
            )
            .unwrap();
        }
        let cap_err = list_rules_nofollow(&ws_cap, true).expect_err("file cap > 512 must fail");
        assert!(cap_err.to_string().contains("file count exceeds"));

        let _ = fs::remove_dir_all(&base);
    }
}
