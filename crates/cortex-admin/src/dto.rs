//! Typed administrative DTOs and `O_NOFOLLOW` workspace rule/ADR readers for `cortex-admin`.

#![forbid(unsafe_code)]

use cortex_core::fs_safe::{read_to_string_nofollow, verify_dir_chain_nofollow};
use cortex_core::{TokenStatsSummary, TokenSurfaceBreakdown};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_RULE_FILE_BYTES: usize = 256 * 1024;
const MAX_RULES_WALK_DEPTH: usize = 8;
const MAX_RULES_FILES_CAP: usize = 512;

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

pub(crate) fn read_regular_nofollow(path: &Path, max_bytes: usize) -> anyhow::Result<String> {
    read_to_string_nofollow(path, max_bytes).map_err(Into::into)
}

fn yaml_str_field<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Result<Option<&'a str>, ()> {
    let Some(val) = map.get(serde_yaml::Value::String(key.to_string())) else {
        return Ok(None);
    };
    let Some(s) = val.as_str() else {
        return Err(());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed))
    }
}

fn is_egress_visible_sensitivity(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "public" | "shareable")
}

fn is_egress_visible_epistemic(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_uppercase().as_str(),
        "HUMAN_VERIFIED" | "CONSTITUTIONAL"
    )
}

fn mapping_egress_allowed(
    map: &serde_yaml::Mapping,
    inherited_sens: Option<&str>,
    inherited_epistemic: Option<&str>,
) -> bool {
    let Ok(own_sens) = yaml_str_field(map, "sensitivity") else {
        return false;
    };
    let Ok(own_epistemic) = yaml_str_field(map, "epistemic_status") else {
        return false;
    };
    let Ok(own_status) = yaml_str_field(map, "status") else {
        return false;
    };
    let eff_sens = own_sens.or(inherited_sens);
    let eff_epistemic = own_epistemic.or(own_status).or(inherited_epistemic);
    eff_sens.is_some_and(is_egress_visible_sensitivity)
        && eff_epistemic.is_some_and(is_egress_visible_epistemic)
}

fn collect_rule_yaml_paths_recursive(
    cur_dir: &Path,
    depth: usize,
    paths: &mut Vec<PathBuf>,
) -> anyhow::Result<()> {
    let mut children = Vec::new();
    for entry in fs::read_dir(cur_dir)? {
        children.push(entry?.path());
    }
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "POLICY_TAMPER_DETECTED: refusing symlinked rule path: {}",
                path.display()
            );
        }
        if meta.is_dir() {
            if depth >= MAX_RULES_WALK_DEPTH {
                anyhow::bail!(
                    "POLICY_TAMPER_DETECTED: `.cortex/rules` recursion depth exceeds {MAX_RULES_WALK_DEPTH} at {}",
                    path.display()
                );
            }
            collect_rule_yaml_paths_recursive(&path, depth + 1, paths)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        if paths.len() >= MAX_RULES_FILES_CAP {
            anyhow::bail!(
                "POLICY_TAMPER_DETECTED: `.cortex/rules` file count exceeds {MAX_RULES_FILES_CAP} cap at {}",
                path.display()
            );
        }
        paths.push(path);
    }
    Ok(())
}

pub(crate) fn list_rules_nofollow(
    ws: &Path,
    include_local_and_provisional: bool,
) -> anyhow::Result<Vec<AdminRuleItem>> {
    let Some(rules_dir) = verify_dir_chain_nofollow(ws, &[".cortex", "rules"])? else {
        return Ok(Vec::new());
    };

    let mut paths = Vec::new();
    collect_rule_yaml_paths_recursive(&rules_dir, 0, &mut paths)?;
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let raw = read_regular_nofollow(&path, MAX_RULE_FILE_BYTES)?;
        let rel = path
            .strip_prefix(ws)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        for doc in serde_yaml::Deserializer::from_str(&raw) {
            let Ok(val) = serde::Deserialize::deserialize(doc) else {
                continue;
            };
            let Some(map) = serde_yaml::Value::as_mapping(&val) else {
                continue;
            };
            if let Some(seq) = map
                .get(serde_yaml::Value::String("rules".to_string()))
                .and_then(serde_yaml::Value::as_sequence)
            {
                let (doc_sens, doc_epistemic) = if include_local_and_provisional {
                    (None, None)
                } else {
                    let Ok(s_opt) = yaml_str_field(map, "sensitivity") else {
                        continue;
                    };
                    let Ok(e_opt) = yaml_str_field(map, "epistemic_status") else {
                        continue;
                    };
                    let Ok(st_opt) = yaml_str_field(map, "status") else {
                        continue;
                    };
                    let ep_opt = e_opt.or(st_opt);
                    if s_opt.is_some_and(|s| !is_egress_visible_sensitivity(s)) {
                        continue;
                    }
                    if ep_opt.is_some_and(|e| !is_egress_visible_epistemic(e)) {
                        continue;
                    }
                    (s_opt, ep_opt)
                };
                for item in seq {
                    if let Some(m) = item.as_mapping() {
                        if !include_local_and_provisional
                            && !mapping_egress_allowed(m, doc_sens, doc_epistemic)
                        {
                            continue;
                        }
                        push_rule_mapping(m, &rel, &mut items);
                    }
                }
            } else {
                if !include_local_and_provisional && !mapping_egress_allowed(map, None, None) {
                    continue;
                }
                push_rule_mapping(map, &rel, &mut items);
            }
        }
    }
    Ok(items)
}

fn push_rule_mapping(map: &serde_yaml::Mapping, rel_path: &str, out: &mut Vec<AdminRuleItem>) {
    let str_key = |k: &str| {
        map.get(serde_yaml::Value::String(k.to_string()))
            .and_then(serde_yaml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };
    let Some(id) = str_key("id") else {
        return;
    };
    let kind = str_key("type").unwrap_or_else(|| "ast_grep".to_string());
    let severity = str_key("severity").unwrap_or_else(|| "warning".to_string());
    let summary = str_key("message")
        .or_else(|| str_key("description"))
        .unwrap_or_else(|| format!("{kind} rule {id}"));
    out.push(AdminRuleItem {
        id,
        kind,
        severity,
        source_path: rel_path.to_string(),
        summary,
    });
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
