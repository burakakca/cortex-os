//! Zero-dependency 4-tab TUI view models and ANSI-free `--snapshot` / `--json` renderers.

#![forbid(unsafe_code)]

use cortex_admin::{
    AdminFinOpsReport, AdminGovernanceEventItem, AdminOverviewSnapshot, AdminPendingHitlItem,
    AdminReadStore, AdminRuleItem, AdminViolationHeatmapRow,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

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

pub fn build_snapshot_payload(
    store: &AdminReadStore,
    days: u32,
) -> anyhow::Result<TuiSnapshotPayload> {
    Ok(TuiSnapshotPayload {
        overview: store.overview()?,
        pending_hitl: store.list_pending_hitl(100)?,
        rules: store.list_rules()?,
        events: store.list_governance_events(50)?,
        heatmap: store.violation_heatmap(days, 25)?,
        finops: store.finops_report(days)?,
    })
}

/// Deterministic ANSI-free plain ASCII snapshot across all 4 admin tabs.
pub fn render_snapshot_ascii(payload: &TuiSnapshotPayload) -> String {
    let mut out = String::new();
    let ov = &payload.overview;
    let _ = writeln!(out, "=== CORTEX-OS TUI SNAPSHOT ===");
    let _ = writeln!(
        out,
        "[1] Overview | schema={} model={} wal={} epoch={} active={} provisional={} deprecated={} pending_hitl={} migrations={} rules={} adrs={}",
        ov.schema_version,
        ov.model_id,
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
            let _ = writeln!(
                out,
                "  - {} | uid={} (rev {}) | action={} | risk={} | approvals={} | actor={} | reason={}",
                item.mutation_id,
                item.target_uid,
                item.target_rev_seq,
                item.requested_action,
                item.target_reversibility,
                item.approvals_count,
                item.actor,
                item.reason,
            );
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
                r.id, r.kind, r.severity, r.source_path, r.summary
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
                row.rule_or_uid, row.harness, row.denials, row.total_events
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
                ov.schema_version,
                ov.model_id,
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
                    let _ = write!(
                        out,
                        "{mark} {} | {} (rev {}) | {} | {} | approvals={} | {}\r\n",
                        item.mutation_id,
                        item.target_uid,
                        item.target_rev_seq,
                        item.requested_action,
                        item.target_reversibility,
                        item.approvals_count,
                        item.reason
                    );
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
                    r.id, r.kind, r.severity, r.source_path, r.summary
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
                    h.rule_or_uid, h.harness, h.denials, h.total_events
                );
            }
        }
    }

    let _ = write!(out, "{bar}\r\n");
    if !state.status_banner.is_empty() {
        let _ = write!(out, "Status: {}\r\n", state.status_banner);
    }
    let _ = write!(
        out,
        "Keys: [1-4/Tab] Tabs  [j/k] Select  [a] Approve (/dev/tty PIN)  [r] Reject  [R] Refresh  [q] Quit\r\n"
    );
    out
}
