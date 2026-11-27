//! Zero-dependency 4-tab TUI view models and ANSI-free `--snapshot` / `--json` renderers (`#48`).

#![forbid(unsafe_code)]

use super::sanitize::sanitize_terminal_text;
use cortex_admin::{
    AdminFinOpsReport, AdminGovernanceEventItem, AdminOverviewSnapshot, AdminPendingHitlItem,
    AdminReadStore, AdminRuleItem, AdminViolationHeatmapRow,
};
use cortex_core::RelatedRuleCandidate;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

fn format_hitl_related_summary(related_candidates_json: Option<&str>) -> Option<String> {
    let raw = related_candidates_json
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match serde_json::from_str::<Vec<RelatedRuleCandidate>>(raw) {
        Ok(candidates) if !candidates.is_empty() => {
            let parts: Vec<String> = candidates
                .into_iter()
                .map(|c| {
                    format!(
                        "{} ({:.2}: {})",
                        sanitize_terminal_text(&c.uid),
                        c.cosine,
                        sanitize_terminal_text(&c.title),
                    )
                })
                .collect();
            Some(parts.join(", "))
        }
        Ok(_) => None,
        Err(_) => Some(sanitize_terminal_text(raw)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Overview,
    HitlQueue,
    RulesAdrs,
    ViolationsFinOps,
}

impl TuiTab {
    pub fn all() -> [Self; 4] {
        [
            Self::Overview,
            Self::HitlQueue,
            Self::RulesAdrs,
            Self::ViolationsFinOps,
        ]
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::HitlQueue => "2:HITL Queue",
            Self::RulesAdrs => "3:Rules & ADRs",
            Self::ViolationsFinOps => "4:Violations & FinOps",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Overview => Self::HitlQueue,
            Self::HitlQueue => Self::RulesAdrs,
            Self::RulesAdrs => Self::ViolationsFinOps,
            Self::ViolationsFinOps => Self::Overview,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TuiSnapshotPayload {
    pub overview: AdminOverviewSnapshot,
    pub pending_hitl: Vec<AdminPendingHitlItem>,
    pub rules: Vec<AdminRuleItem>,
    pub events: Vec<AdminGovernanceEventItem>,
    pub heatmap: Vec<AdminViolationHeatmapRow>,
    pub finops: AdminFinOpsReport,
}

pub fn build_snapshot_payload_for_namespace(
    store: &AdminReadStore,
    namespace: Option<&str>,
    days: u32,
) -> anyhow::Result<TuiSnapshotPayload> {
    Ok(TuiSnapshotPayload {
        overview: store.overview_for_namespace(namespace)?,
        pending_hitl: store.list_pending_hitl_for_namespace(namespace, 100)?,
        rules: store.list_rules()?,
        events: store.list_governance_events_for_namespace(namespace, 50)?,
        heatmap: store.violation_heatmap_for_namespace(namespace, days, 25)?,
        finops: store.finops_report_for_namespace(namespace, days)?,
    })
}

/// Deterministic ANSI-free plain ASCII snapshot across all 4 admin tabs (`#48`).
pub fn render_snapshot_ascii(payload: &TuiSnapshotPayload) -> String {
    let mut out = String::new();
    let ov = &payload.overview;
    let _ = writeln!(out, "=== CORTEX-OS TUI SNAPSHOT ===");
    let _ = writeln!(
        out,
        "[1] Overview | schema={} model={} wal={} epoch={} active={} provisional={} deprecated={} pending_hitl={} migrations={} rules={} adrs={}",
        sanitize_terminal_text(&ov.schema_version),
        sanitize_terminal_text(&ov.model_id),
        ov.next_wal_seq,
        ov.snapshot_epoch,
        ov.active_nodes,
        ov.provisional_nodes,
        ov.deprecated_nodes,
        ov.pending_hitl_count,
        ov.applied_migrations,
        ov.rules_count,
        ov.adr_count,
    );

    let _ = writeln!(out, "\n[2] HITL Queue ({} pending)", payload.pending_hitl.len());
    if payload.pending_hitl.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for item in &payload.pending_hitl {
            let sup_suffix = item
                .supersedes_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!(" | supersedes={}", sanitize_terminal_text(s)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  - {} | uid={} (rev {}) | action={} | risk={} | approvals={} | actor={}{} | reason={}",
                sanitize_terminal_text(&item.mutation_id),
                sanitize_terminal_text(&item.target_uid),
                item.target_rev_seq,
                sanitize_terminal_text(&item.requested_action),
                sanitize_terminal_text(&item.target_reversibility),
                item.approvals_count,
                sanitize_terminal_text(&item.actor),
                sup_suffix,
                sanitize_terminal_text(&item.reason),
            );
            if let Some(rel) = format_hitl_related_summary(item.related_candidates_json.as_deref()) {
                let _ = writeln!(out, "      related: {rel}");
            }
        }
    }

    let _ = writeln!(
        out,
        "\n[3] Rules & ADRs (rules={}, adrs={})",
        payload.rules.len(),
        ov.adr_count
    );
    if payload.rules.is_empty() {
        let _ = writeln!(out, "  (no .cortex/rules/*.yml found)");
    } else {
        for r in &payload.rules {
            let _ = writeln!(
                out,
                "  - {} [{} / {}] ({}) {}",
                sanitize_terminal_text(&r.id),
                sanitize_terminal_text(&r.kind),
                sanitize_terminal_text(&r.severity),
                sanitize_terminal_text(&r.source_path),
                sanitize_terminal_text(&r.summary),
            );
        }
    }

    let st = &payload.finops.token_stats;
    let _ = writeln!(
        out,
        "\n[4] Violations & FinOps ({}d): invocations={} est_tokens={} saved_dedup={} est_usd_saved=${:.4} denials={}",
        st.days,
        st.total_invocations,
        st.total_estimated_tokens,
        st.total_saved_tokens_dedup,
        payload.finops.estimated_usd_saved_at_3_per_m,
        st.governance_denials,
    );
    if !payload.heatmap.is_empty() {
        for row in &payload.heatmap {
            let _ = writeln!(
                out,
                "  heatmap: target={} harness={} denials={}/{}",
                sanitize_terminal_text(&row.rule_or_uid),
                sanitize_terminal_text(&row.harness),
                row.denials,
                row.total_events
            );
        }
    }
    out
}

pub fn render_snapshot_json(payload: &TuiSnapshotPayload) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(payload)?)
}

pub struct TuiAppState {
    pub active_tab: TuiTab,
    pub selected_hitl_idx: usize,
    pub status_banner: String,
    pub payload: TuiSnapshotPayload,
}

pub fn render_interactive_frame(state: &TuiAppState, cols: u16, _rows: u16) -> String {
    let mut out = String::new();
    let _ = write!(out, "\x1b[2J\x1b[H");
    let width = (cols as usize).clamp(40, 120);
    let bar = "=".repeat(width);

    let _ = write!(out, "\x1b[1;36mCORTEX-OS Admin TUI\x1b[0m  ");
    for tab in TuiTab::all() {
        if tab == state.active_tab {
            let _ = write!(out, "\x1b[7m {} \x1b[0m ", tab.title());
        } else {
            let _ = write!(out, "[{}] ", tab.title());
        }
    }
    let _ = write!(out, "\r\n{bar}\r\n");

    match state.active_tab {
        TuiTab::Overview => {
            let ov = &state.payload.overview;
            let _ = write!(
                out,
                "Schema: {}  Model: {}\r\nWAL Seq: {}  Snapshot Epoch: {}  Migrations: {}\r\n\
                 Active Nodes: {}  Provisional: {}  Deprecated: {}\r\n\
                 Pending HITL: {}  Rules: {}  ADRs: {}\r\n",
                sanitize_terminal_text(&ov.schema_version),
                sanitize_terminal_text(&ov.model_id),
                ov.next_wal_seq,
                ov.snapshot_epoch,
                ov.applied_migrations,
                ov.active_nodes,
                ov.provisional_nodes,
                ov.deprecated_nodes,
                ov.pending_hitl_count,
                ov.rules_count,
                ov.adr_count,
            );
        }
        TuiTab::HitlQueue => {
            if state.payload.pending_hitl.is_empty() {
                let _ = write!(out, "No PENDING HITL mutations.\r\n");
            } else {
                for (idx, item) in state.payload.pending_hitl.iter().enumerate() {
                    let mark = if idx == state.selected_hitl_idx { ">" } else { " " };
                    let sup_suffix = item
                        .supersedes_uid
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!(" | supersedes={}", sanitize_terminal_text(s)))
                        .unwrap_or_default();
                    let _ = write!(
                        out,
                        "{mark} {} | {} (rev {}) | {} | {} | approvals={}{} | {}\r\n",
                        sanitize_terminal_text(&item.mutation_id),
                        sanitize_terminal_text(&item.target_uid),
                        item.target_rev_seq,
                        sanitize_terminal_text(&item.requested_action),
                        sanitize_terminal_text(&item.target_reversibility),
                        item.approvals_count,
                        sup_suffix,
                        sanitize_terminal_text(&item.reason),
                    );
                    if let Some(rel) =
                        format_hitl_related_summary(item.related_candidates_json.as_deref())
                    {
                        let _ = write!(out, "    related: {rel}\r\n");
                    }
                }
            }
        }
        TuiTab::RulesAdrs => {
            let _ = write!(
                out,
                "ADRs on disk: {} | Policy rules: {}\r\n",
                state.payload.overview.adr_count,
                state.payload.rules.len()
            );
            for r in &state.payload.rules {
                let _ = write!(
                    out,
                    " - {} [{} / {}] ({}): {}\r\n",
                    sanitize_terminal_text(&r.id),
                    sanitize_terminal_text(&r.kind),
                    sanitize_terminal_text(&r.severity),
                    sanitize_terminal_text(&r.source_path),
                    sanitize_terminal_text(&r.summary),
                );
            }
        }
        TuiTab::ViolationsFinOps => {
            let st = &state.payload.finops.token_stats;
            let _ = write!(
                out,
                "Window: {}d | Invocations: {} | Tokens: {} | Saved(dedup): {} (${:.4}) | Denials: {}\r\n",
                st.days,
                st.total_invocations,
                st.total_estimated_tokens,
                st.total_saved_tokens_dedup,
                state.payload.finops.estimated_usd_saved_at_3_per_m,
                st.governance_denials
            );
            for h in &state.payload.heatmap {
                let _ = write!(
                    out,
                    "  heatmap: {} [{}] denials={}/{}\r\n",
                    sanitize_terminal_text(&h.rule_or_uid),
                    sanitize_terminal_text(&h.harness),
                    h.denials,
                    h.total_events
                );
            }
        }
    }

    let _ = write!(out, "{bar}\r\n");
    if !state.status_banner.is_empty() {
        let _ = write!(out, "Status: {}\r\n", sanitize_terminal_text(&state.status_banner));
    }
    let _ = write!(
        out,
        "Keys: [1-4/Tab] Tabs  [j/k] Select  [a] Approve (/dev/tty PIN)  [r] Reject  [R] Refresh  [q] Quit\r\n"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::TokenStatsSummary;

    #[test]
    fn tui_views_render_supersedes_and_sanitized_related_candidates() {
        let payload = TuiSnapshotPayload {
            overview: AdminOverviewSnapshot {
                schema_version: "3.5.0-FINAL".into(),
                model_id: "deterministic-fnv1a-v1".into(),
                next_wal_seq: 3,
                snapshot_epoch: 1,
                active_nodes: 2,
                provisional_nodes: 1,
                deprecated_nodes: 0,
                pending_hitl_count: 1,
                applied_migrations: 2,
                rules_count: 0,
                adr_count: 0,
            },
            pending_hitl: vec![AdminPendingHitlItem {
                mutation_id: "HITL-TUI-1".into(),
                target_uid: "RULE-NEW".into(),
                target_rev_seq: 1,
                target_title: "New 30s timeout".into(),
                target_reversibility: "two_way_door".into(),
                requested_action: "PROMOTE_TEACH_RULE".into(),
                status: "PENDING".into(),
                actor: "mcp-agent".into(),
                reason: "awaiting review".into(),
                approvals_count: 0,
                created_at: "2026-11-27T00:00:00Z".into(),
                supersedes_uid: Some("RULE-OLD".into()),
                related_candidates_json: Some(
                    r#"[{"uid":"RULE-OLD","title":"Legacy \u001b[31m5s\u001b[0m timeout","cosine":0.94}]"#
                        .into(),
                ),
            }],
            rules: Vec::new(),
            events: Vec::new(),
            heatmap: Vec::new(),
            finops: AdminFinOpsReport {
                token_stats: TokenStatsSummary {
                    days: 30,
                    total_invocations: 0,
                    total_estimated_tokens: 0,
                    total_saved_tokens_dedup: 0,
                    truncated_invocations: 0,
                    governance_denials: 0,
                    by_surface: Vec::new(),
                },
                estimated_usd_saved_at_3_per_m: 0.0,
                top_surfaces: Vec::new(),
                total_budget_tokens: 0,
                budget_utilization_pct: 0.0,
            },
        };

        let ascii = render_snapshot_ascii(&payload);
        assert!(ascii.contains("supersedes=RULE-OLD"), "{ascii}");
        assert!(ascii.contains("RULE-OLD (0.94: Legacy 5s timeout)"), "{ascii}");
        assert!(!ascii.contains('\x1b'), "ascii snapshot must be ANSI-free");

        let frame = render_interactive_frame(
            &TuiAppState {
                active_tab: TuiTab::HitlQueue,
                selected_hitl_idx: 0,
                status_banner: String::new(),
                payload,
            },
            100,
            30,
        );
        assert!(frame.contains("supersedes=RULE-OLD"), "{frame}");
        assert!(frame.contains("RULE-OLD (0.94: Legacy 5s timeout)"), "{frame}");
        assert!(!frame.contains("\x1b[31m"), "untrusted title ANSI escape must be stripped");
    }
}
