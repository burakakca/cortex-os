//! Typed administrative DTOs and `O_NOFOLLOW` workspace rule/ADR readers for `cortex-admin`.

#![forbid(unsafe_code)]

use cortex_core::{TokenStatsSummary, TokenSurfaceBreakdown};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_RULE_FILE_BYTES: usize = 256 * 1024;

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
    pub target_reversibility: String,
    pub requested_action: String,
    pub status: String,
    pub actor: String,
    pub reason: String,
    pub approvals_count: usize,
    pub created_at: String,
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
}

pub(crate) fn read_regular_nofollow(path: &Path, max_bytes: usize) -> anyhow::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        anyhow::bail!("non-regular file rejected: {}", path.display());
    }
    if meta.len() > max_bytes as u64 {
        anyhow::bail!("file exceeds {max_bytes} bytes: {}", path.display());
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file).take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        anyhow::bail!("file read exceeded {max_bytes} bytes: {}", path.display());
    }
    Ok(String::from_utf8(buf)?)
}

pub(crate) fn list_rules_nofollow(ws: &Path) -> anyhow::Result<Vec<AdminRuleItem>> {
    let rules_dir = ws.join(".cortex").join("rules");
    match fs::symlink_metadata(&rules_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            anyhow::bail!("refusing symlinked or non-dir rules path: {}", rules_dir.display());
        }
        Ok(_) => {}
    }

    let mut paths = Vec::new();
    for entry in fs::read_dir(&rules_dir)? {
        let path = entry?.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
            paths.push(path);
        }
    }
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let raw = read_regular_nofollow(&path, MAX_RULE_FILE_BYTES)?;
        let rel = path.strip_prefix(ws).unwrap_or(&path).to_string_lossy().into_owned();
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
                for item in seq {
                    if let Some(m) = item.as_mapping() {
                        push_rule_mapping(m, &rel, &mut items);
                    }
                }
            } else {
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
    for rel in ["docs/adr", "_cortex/decisions"] {
        let dir = ws.join(rel);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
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
