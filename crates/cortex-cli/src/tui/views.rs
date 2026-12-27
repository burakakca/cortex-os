//! Zero-dependency 6-tab TUI view models and ANSI-free `--snapshot` / `--json` renderers.

#![forbid(unsafe_code)]

use super::data::{
    TuiGrantsSnapshot, TuiShadowSnapshot, load_tui_grants_readonly, load_tui_shadow_readonly,
    tui_now_unix_secs,
};
use super::render::render_interactive_frame_with_view;
use super::sanitize::{escape_for_terminal_review, sanitize_terminal_text};
use cortex_admin::{
    AdminFinOpsReport, AdminGovernanceEventItem, AdminOverviewSnapshot, AdminPendingHitlItem,
    AdminReadStore, AdminRuleItem, AdminViolationHeatmapRow,
};
use cortex_core::Sensitivity;
use cortex_core::util::truncate_utf8_word_boundary;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::Path;

pub(crate) const TUI_BODY_PREVIEW_MAX_CHARS: usize = 240;
pub(crate) const TUI_REASON_MAX_CHARS: usize = 300;
const TUI_ACTOR_MAX_CHARS: usize = 120;
pub(crate) const TUI_ID_MAX_CHARS: usize = 160;
const TUI_RELATED_MAX: usize = 8;
const TUI_RELATED_KIND_MAX_CHARS: usize = 40;
pub(crate) const TUI_RELATED_TITLE_MAX_CHARS: usize = 160;
const TUI_RELATED_RAW_FALLBACK_MAX_CHARS: usize = 300;

#[derive(Deserialize)]
struct DisplayRelatedEntry {
    uid: String,
    title: String,
    cosine: f32,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    mutation_id: Option<String>,
}

pub(crate) fn sanitize_for_queue(raw: &str, max_chars: usize) -> String {
    let (escaped, _) = escape_for_terminal_review(raw);
    truncate_utf8_word_boundary(&escaped, max_chars)
}

pub(crate) fn format_rule_enforces_tag(enforces: &[String]) -> String {
    let items: Vec<String> = enforces
        .iter()
        .map(|u| sanitize_terminal_text(u))
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    if items.is_empty() {
        String::new()
    } else {
        format!(" enforces=[{}]", items.join(", "))
    }
}

pub(crate) fn format_hitl_related_summary(related_candidates_json: Option<&str>) -> Option<String> {
    let raw = related_candidates_json
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    match serde_json::from_str::<Vec<DisplayRelatedEntry>>(raw) {
        Ok(candidates) if !candidates.is_empty() => {
            let total = candidates.len();
            let mut parts: Vec<String> = candidates
                .into_iter()
                .take(TUI_RELATED_MAX)
                .map(|c| {
                    let uid = sanitize_for_queue(&c.uid, TUI_RELATED_TITLE_MAX_CHARS);
                    let title = sanitize_for_queue(&c.title, TUI_RELATED_TITLE_MAX_CHARS);
                    let mut_prefix = c
                        .mutation_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .map(|m| format!("mutation={}, ", sanitize_for_queue(m, TUI_ID_MAX_CHARS)))
                        .unwrap_or_default();
                    match c
                        .kind
                        .as_deref()
                        .map(str::trim)
                        .filter(|k| !k.is_empty() && !k.eq_ignore_ascii_case("verified"))
                    {
                        Some(kind) => format!(
                            "[{}] {} ({mut_prefix}{:.2}: {})",
                            sanitize_for_queue(kind, TUI_RELATED_KIND_MAX_CHARS),
                            uid,
                            c.cosine,
                            title
                        ),
                        None => format!("{uid} ({mut_prefix}{:.2}: {title})", c.cosine),
                    }
                })
                .collect();
            if total > TUI_RELATED_MAX {
                parts.push(format!("(+{} more)", total - TUI_RELATED_MAX));
            }
            Some(parts.join(", "))
        }
        Ok(_) => None,
        Err(_) => Some(sanitize_for_queue(raw, TUI_RELATED_RAW_FALLBACK_MAX_CHARS)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Overview,
    HitlQueue,
    RulesAdrs,
    ViolationsFinOps,
    Grants,
    ShadowBuffer,
}

impl TuiTab {
    pub fn all() -> [Self; 6] {
        [
            Self::Overview,
            Self::HitlQueue,
            Self::RulesAdrs,
            Self::ViolationsFinOps,
            Self::Grants,
            Self::ShadowBuffer,
        ]
    }

    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::HitlQueue => 1,
            Self::RulesAdrs => 2,
            Self::ViolationsFinOps => 3,
            Self::Grants => 4,
            Self::ShadowBuffer => 5,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::HitlQueue => "2:HITL Queue",
            Self::RulesAdrs => "3:Rules & ADRs",
            Self::ViolationsFinOps => "4:Violations & FinOps",
            Self::Grants => "5:Grants",
            Self::ShadowBuffer => "6:Shadow",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Overview => Self::HitlQueue,
            Self::HitlQueue => Self::RulesAdrs,
            Self::RulesAdrs => Self::ViolationsFinOps,
            Self::ViolationsFinOps => Self::Grants,
            Self::Grants => Self::ShadowBuffer,
            Self::ShadowBuffer => Self::Overview,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Overview => Self::ShadowBuffer,
            Self::HitlQueue => Self::Overview,
            Self::RulesAdrs => Self::HitlQueue,
            Self::ViolationsFinOps => Self::RulesAdrs,
            Self::Grants => Self::ViolationsFinOps,
            Self::ShadowBuffer => Self::Grants,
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
    #[serde(default)]
    pub grants: TuiGrantsSnapshot,
    #[serde(default)]
    pub shadow_buffer: TuiShadowSnapshot,
}

pub fn build_snapshot_payload_for_namespace(
    store: &AdminReadStore,
    namespace: Option<&str>,
    days: u32,
) -> anyhow::Result<TuiSnapshotPayload> {
    build_snapshot_payload_with_grants_dir(store, namespace, days, None)
}

pub fn build_snapshot_payload_with_grants_dir(
    store: &AdminReadStore,
    namespace: Option<&str>,
    days: u32,
    grants_dir: Option<&Path>,
) -> anyhow::Result<TuiSnapshotPayload> {
    let grants = match grants_dir {
        Some(dir) => load_tui_grants_readonly(Some(dir), namespace, tui_now_unix_secs())
            .map_err(|msg| anyhow::anyhow!("{msg}"))?,
        None => TuiGrantsSnapshot {
            status: "unavailable".to_string(),
            ..TuiGrantsSnapshot::default()
        },
    };
    Ok(TuiSnapshotPayload {
        overview: store.overview_for_namespace(namespace)?,
        pending_hitl: store.list_pending_hitl_for_namespace(namespace, 100)?,
        rules: store.list_rules()?,
        events: store.list_governance_events_for_namespace(namespace, 50)?,
        heatmap: store.violation_heatmap_for_namespace(namespace, days, 25)?,
        finops: store.finops_report_for_namespace(namespace, days)?,
        grants,
        shadow_buffer: load_tui_shadow_readonly(store, namespace)?,
    })
}

fn append_ascii_grants_and_shadow(out: &mut String, payload: &TuiSnapshotPayload) {
    let g = &payload.grants;
    let _ = writeln!(
        out,
        "\n[5] Grants (status={}, pending={}, active={})",
        escape_for_terminal_review(&g.status).0,
        g.pending.len(),
        g.active.len()
    );
    if let Some(ref detail) = g.detail {
        let _ = writeln!(out, "  note: {}", escape_for_terminal_review(detail).0);
    }
    if g.pending.is_empty() && g.active.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for req in &g.pending {
            let _ = writeln!(
                out,
                "  - [PENDING] {} | tier={} | cap={} | target={} | dur={} | exp={}",
                escape_for_terminal_review(&req.request_id).0,
                escape_for_terminal_review(&req.tier).0,
                escape_for_terminal_review(&req.capability).0,
                escape_for_terminal_review(&req.target).0,
                escape_for_terminal_review(&req.suggested_duration).0,
                escape_for_terminal_review(&req.expires_at).0,
            );
        }
        for act in &g.active {
            let _ = writeln!(
                out,
                "  - [{}] {} | tier={} | cap={} | target={} | dur={} | due={}",
                escape_for_terminal_review(&act.status.to_ascii_uppercase()).0,
                escape_for_terminal_review(&act.grant_id).0,
                escape_for_terminal_review(&act.tier).0,
                escape_for_terminal_review(&act.capability).0,
                escape_for_terminal_review(&act.target).0,
                escape_for_terminal_review(&act.duration_label).0,
                escape_for_terminal_review(&act.expires_or_review_at).0,
            );
        }
    }

    let sh = &payload.shadow_buffer;
    let _ = writeln!(
        out,
        "\n[6] Shadow Buffer (total={}, corroborated={}, single_hit={})",
        sh.candidates.len(),
        sh.corroborated_count,
        sh.single_hit_count
    );
    if sh.candidates.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for c in &sh.candidates {
            let trust = if c.verified { "verified" } else { "unverified" };
            let _ = writeln!(
                out,
                "  - {} | hits={} | {} | score={:.2} | exp={} | {}",
                escape_for_terminal_review(&c.candidate_id).0,
                c.hit_count,
                trust,
                c.decision_score,
                escape_for_terminal_review(&c.expires_at).0,
                escape_for_terminal_review(&c.excerpt).0,
            );
        }
    }
}

/// Deterministic ANSI-free plain ASCII snapshot across all 6 admin tabs.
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
                .map(|s| format!(" | supersedes={}", sanitize_for_queue(s, TUI_ID_MAX_CHARS)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  - {} | uid={} (rev {}) | title={} | action={} | risk={} | approvals={} | actor={}{} | reason={}",
                sanitize_for_queue(&item.mutation_id, TUI_ID_MAX_CHARS),
                sanitize_for_queue(&item.target_uid, TUI_ID_MAX_CHARS),
                item.target_rev_seq,
                sanitize_for_queue(&item.target_title, TUI_RELATED_TITLE_MAX_CHARS),
                sanitize_for_queue(&item.requested_action, TUI_ID_MAX_CHARS),
                sanitize_for_queue(&item.target_reversibility, TUI_ID_MAX_CHARS),
                item.approvals_count,
                sanitize_for_queue(&item.actor, TUI_ACTOR_MAX_CHARS),
                sup_suffix,
                sanitize_for_queue(&item.reason, TUI_REASON_MAX_CHARS),
            );
            if !item.target_body.trim().is_empty() {
                let _ = writeln!(
                    out,
                    "      body: {}",
                    sanitize_for_queue(&item.target_body, TUI_BODY_PREVIEW_MAX_CHARS)
                );
            }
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
            let enforces_tag = format_rule_enforces_tag(&r.enforces);
            let _ = writeln!(
                out,
                "  - {} [{} / {}] ({}){} {}",
                sanitize_terminal_text(&r.id),
                sanitize_terminal_text(&r.kind),
                sanitize_terminal_text(&r.severity),
                sanitize_terminal_text(&r.source_path),
                enforces_tag,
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

    append_ascii_grants_and_shadow(&mut out, payload);
    out
}

pub fn render_snapshot_json(payload: &TuiSnapshotPayload) -> anyhow::Result<String> {
    Ok(crate::fmt::format_json_stdout(payload)?)
}

pub struct TuiAppState {
    pub active_tab: TuiTab,
    pub selected_hitl_idx: usize,
    pub status_banner: String,
    pub payload: TuiSnapshotPayload,
}

/// Interactive viewport, selection, expandable detail pane, and sensitivity toggle state paired
/// with [`TuiAppState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiViewState {
    pub selected_indices: [usize; 6],
    pub scroll_offsets: [usize; 6],
    pub detail_expanded: bool,
    pub detail_scroll: usize,
    pub approve_sensitivity: Sensitivity,
}

impl Default for TuiViewState {
    fn default() -> Self {
        Self {
            selected_indices: [0; 6],
            scroll_offsets: [0; 6],
            detail_expanded: false,
            detail_scroll: 0,
            approve_sensitivity: Sensitivity::LocalOnly,
        }
    }
}

impl TuiViewState {
    pub fn selected_for(&self, tab: TuiTab) -> usize {
        self.selected_indices[tab.index()]
    }

    pub fn scroll_for(&self, tab: TuiTab) -> usize {
        self.scroll_offsets[tab.index()]
    }

    pub fn toggle_approve_sensitivity(&mut self) -> Sensitivity {
        self.approve_sensitivity = match self.approve_sensitivity {
            Sensitivity::LocalOnly => Sensitivity::Shareable,
            Sensitivity::Shareable | Sensitivity::Public => Sensitivity::LocalOnly,
        };
        self.approve_sensitivity
    }
}

pub fn render_interactive_frame(state: &TuiAppState, cols: u16, rows: u16) -> String {
    render_interactive_frame_with_view(state, &TuiViewState::default(), cols, rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_admin::AdminShadowCandidateItem;
    use cortex_core::TokenStatsSummary;

    fn sample_payload() -> TuiSnapshotPayload {
        TuiSnapshotPayload {
            overview: AdminOverviewSnapshot {
                schema_version: "3.6.0".into(),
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
                target_title: "New 30s \u{1b}[31mtimeout".into(),
                target_body: "Always enforce a 30s timeout\u{200B} on RPC.\x1b_HiddenTail".into(),
                target_reversibility: "two_way_door".into(),
                requested_action: "PROMOTE_TEACH_RULE".into(),
                status: "PENDING".into(),
                actor: "mcp-agent".into(),
                reason: "awaiting review\x1b_HiddenReason".into(),
                approvals_count: 0,
                created_at: "2026-11-27T00:00:00Z".into(),
                supersedes_uid: Some("RULE-OLD".into()),
                related_candidates_json: Some(
                    r#"[{"uid":"RULE-OLD","title":"Legacy \u001b[31m5s\u001b[0m timeout","cosine":0.94},{"uid":"SHADOW-VARIANT:SHAD-1:abcd","title":"Never enforce 30s timeout","cosine":0.98,"kind":"shadow_variant"}]"#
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
            grants: TuiGrantsSnapshot {
                status: "ok".into(),
                detail: None,
                pending: Vec::new(),
                active: Vec::new(),
            },
            shadow_buffer: TuiShadowSnapshot {
                candidates: vec![AdminShadowCandidateItem {
                    candidate_id: "SHD-1".into(),
                    hit_count: 2,
                    verified: true,
                    decision_score: 0.92,
                    expires_at: "2027-01-10T00:00:00Z".into(),
                    updated_at: "2026-12-26T00:00:00Z".into(),
                    excerpt: "Always run clippy\x1b[31m".into(),
                }],
                corroborated_count: 1,
                single_hit_count: 0,
            },
        }
    }

    #[test]
    fn tui_views_render_supersedes_and_sanitized_related_candidates() {
        let payload = sample_payload();
        let ascii = render_snapshot_ascii(&payload);
        assert!(ascii.contains("title=New 30s <U+001B>[31mtimeout"), "{ascii}");
        assert!(
            ascii.contains("reason=awaiting review<U+001B>_HiddenReason"),
            "{ascii}"
        );
        assert!(
            ascii.contains("body: Always enforce a 30s timeout<U+200B> on RPC.<U+001B>_HiddenTail"),
            "{ascii}"
        );
        assert!(ascii.contains("supersedes=RULE-OLD"), "{ascii}");
        assert!(
            ascii.contains("RULE-OLD (0.94: Legacy <U+001B>[31m5s<U+001B>[0m timeout)"),
            "{ascii}"
        );
        assert!(
            ascii.contains(
                "[shadow_variant] SHADOW-VARIANT:SHAD-1:abcd (0.98: Never enforce 30s timeout)"
            ),
            "{ascii}"
        );
        assert!(ascii.contains("[5] Grants"), "{ascii}");
        assert!(ascii.contains("[6] Shadow Buffer"), "{ascii}");
        assert!(
            ascii.contains("SHD-1 | hits=2 | verified | score=0.92 | exp=2027-01-10T00:00:00Z | Always run clippy<U+001B>[31m"),
            "{ascii}"
        );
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
        assert!(!frame.contains("\x1b[2J"), "must not use full-screen clear flicker");
        assert!(frame.starts_with("\x1b[H"), "must home cursor for flicker-free redraw");
        assert!(frame.contains("| New 30s <U+001B>[31mtimeout |"), "{frame}");
        assert!(frame.contains("| awaiting review<U+001B>_HiddenReason"), "{frame}");
        assert!(
            frame.contains("body: Always enforce a 30s timeout<U+200B> on RPC.<U+001B>_HiddenTail"),
            "{frame}"
        );
        assert!(frame.contains("supersedes=RULE-OLD"), "{frame}");
        assert!(
            frame.contains("RULE-OLD (0.94: Legacy <U+001B>[31m5s<U+001B>[0m timeout)"),
            "{frame}"
        );
        assert!(
            frame.contains(
                "[shadow_variant] SHADOW-VARIANT:SHAD-1:abcd (0.98: Never enforce 30s timeout)"
            ),
            "{frame}"
        );
        assert!(
            !frame.contains("\x1b[31m"),
            "untrusted title ANSI escape must be neutralized"
        );
    }

    #[test]
    fn tui_views_and_rules_tab_render_sanitized_enforces_links() {
        let mut payload = sample_payload();
        payload.overview.rules_count = 2;
        payload.rules = vec![
            AdminRuleItem {
                id: "NO-RAW-SQL".into(),
                kind: "ast".into(),
                severity: "error".into(),
                source_path: ".cortex/rules/sql.yml".into(),
                summary: "Use parameterized SQL.".into(),
                enforces: vec!["ADR-0003".into(), "ADR-20261223-80D037\x1b[31m".into()],
            },
            AdminRuleItem {
                id: "PLAIN-HINT".into(),
                kind: "ast".into(),
                severity: "hint".into(),
                source_path: ".cortex/rules/plain.yml".into(),
                summary: "Advisory only.".into(),
                enforces: Vec::new(),
            },
        ];

        let ascii = render_snapshot_ascii(&payload);
        assert!(
            ascii.contains(
                "  - NO-RAW-SQL [ast / error] (.cortex/rules/sql.yml) enforces=[ADR-0003, ADR-20261223-80D037] Use parameterized SQL."
            ),
            "{ascii}"
        );
        assert!(
            ascii.contains(
                "  - PLAIN-HINT [ast / hint] (.cortex/rules/plain.yml) Advisory only."
            ),
            "{ascii}"
        );
        assert!(!ascii.contains('\x1b'), "ascii snapshot must remain ANSI-free");

        let state = TuiAppState {
            active_tab: TuiTab::RulesAdrs,
            selected_hitl_idx: 0,
            status_banner: String::new(),
            payload,
        };
        let view = TuiViewState {
            detail_expanded: true,
            ..TuiViewState::default()
        };
        let frame = render_interactive_frame_with_view(&state, &view, 120, 30);
        assert!(
            frame.contains("enforces=[ADR-0003, ADR-20261223-80D037]: Use parameterized SQL."),
            "{frame}"
        );
        assert!(
            frame.contains("Enforces [WARNING: 1 control/invisible char(s) escaped]:"),
            "{frame}"
        );
        assert!(
            frame.contains("| ADR-0003, ADR-20261223-80D037<U+001B>[31m"),
            "{frame}"
        );
        assert!(
            !frame.contains("\x1b[31m"),
            "enforces ANSI escape must be neutralized in both list and detail pane"
        );
    }
}
