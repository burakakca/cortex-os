//! Flicker-free interactive terminal renderer for `cortex tui` with viewport vertical scrolling
//! against terminal `rows` and an expandable detail pane using lossless
//! `escape_multiline_for_terminal_review`.

#![forbid(unsafe_code)]

use super::sanitize::{
    escape_for_terminal_review, escape_multiline_for_terminal_review, sanitize_terminal_text,
};
use super::views::{
    TUI_BODY_PREVIEW_MAX_CHARS, TUI_ID_MAX_CHARS, TUI_REASON_MAX_CHARS,
    TUI_RELATED_TITLE_MAX_CHARS, TuiAppState, TuiTab, TuiViewState, format_hitl_related_summary,
    format_rule_enforces_tag, sanitize_for_queue,
};
use crate::commands::inbox_scan::shell_safe_arg;
use std::fmt::Write as _;

struct RenderedTabBody {
    lines: Vec<String>,
    selected_line_range: Option<(usize, usize)>,
}

fn clamp_single_line(raw: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let count = raw.chars().count();
    if count <= max_cols {
        return raw.to_string();
    }
    if max_cols <= 3 {
        return raw.chars().take(max_cols).collect();
    }
    let mut out: String = raw.chars().take(max_cols - 3).collect();
    out.push_str("...");
    out
}

fn push_wrapped_line(out: &mut Vec<String>, raw: &str, max_cols: usize) {
    let width = max_cols.max(8);
    if raw.is_empty() {
        out.push(String::new());
        return;
    }
    let mut cur = String::new();
    let mut len = 0usize;
    for ch in raw.chars() {
        if len >= width {
            out.push(std::mem::take(&mut cur));
            len = 0;
        }
        cur.push(ch);
        len += 1;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
}

fn physical_rows_for_line(line: &str, width: usize) -> usize {
    let w = width.max(1);
    line.chars().count().max(1).div_ceil(w)
}

fn push_escaped_multiline_block(
    out: &mut Vec<String>,
    label: &str,
    raw: &str,
    content_width: usize,
) {
    let (wrapped, hidden) = escape_multiline_for_terminal_review(raw, content_width);
    if hidden > 0 {
        out.push(format!(
            "  {label} [WARNING: {hidden} control/invisible char(s) escaped]:"
        ));
    } else {
        out.push(format!("  {label}:"));
    }
    for line in wrapped {
        out.push(format!("    | {line}"));
    }
}

fn build_overview_lines(state: &TuiAppState) -> RenderedTabBody {
    let ov = &state.payload.overview;
    let lines = vec![
        format!(
            "Schema: {}  Model: {}",
            sanitize_terminal_text(&ov.schema_version),
            sanitize_terminal_text(&ov.model_id),
        ),
        format!(
            "WAL Seq: {}  Snapshot Epoch: {}  Migrations: {}",
            ov.next_wal_seq, ov.snapshot_epoch, ov.applied_migrations,
        ),
        format!(
            "Active Nodes: {}  Provisional: {}  Deprecated: {}",
            ov.active_nodes, ov.provisional_nodes, ov.deprecated_nodes,
        ),
        format!(
            "Pending HITL: {}  Rules: {}  ADRs: {}",
            ov.pending_hitl_count, ov.rules_count, ov.adr_count,
        ),
        format!(
            "Grants: {} pending / {} active ({})  Shadow Buffer: {} corroborated / {} single-hit",
            state.payload.grants.pending.len(),
            state.payload.grants.active.len(),
            sanitize_terminal_text(&state.payload.grants.status),
            state.payload.shadow_buffer.corroborated_count,
            state.payload.shadow_buffer.single_hit_count,
        ),
    ];
    RenderedTabBody {
        lines,
        selected_line_range: None,
    }
}

fn build_hitl_lines(state: &TuiAppState) -> RenderedTabBody {
    let mut lines = Vec::new();
    if state.payload.pending_hitl.is_empty() {
        lines.push("No PENDING HITL mutations.".to_string());
        return RenderedTabBody {
            lines,
            selected_line_range: None,
        };
    }

    let mut selected_range = None;
    for (idx, item) in state.payload.pending_hitl.iter().enumerate() {
        let start = lines.len();
        let mark = if idx == state.selected_hitl_idx { ">" } else { " " };
        let sup_suffix = item
            .supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" | supersedes={}", sanitize_for_queue(s, TUI_ID_MAX_CHARS)))
            .unwrap_or_default();
        lines.push(format!(
            "{mark} {} | {} (rev {}) | {} | {} | {} | approvals={}{} | {}",
            sanitize_for_queue(&item.mutation_id, TUI_ID_MAX_CHARS),
            sanitize_for_queue(&item.target_uid, TUI_ID_MAX_CHARS),
            item.target_rev_seq,
            sanitize_for_queue(&item.target_title, TUI_RELATED_TITLE_MAX_CHARS),
            sanitize_for_queue(&item.requested_action, TUI_ID_MAX_CHARS),
            sanitize_for_queue(&item.target_reversibility, TUI_ID_MAX_CHARS),
            item.approvals_count,
            sup_suffix,
            sanitize_for_queue(&item.reason, TUI_REASON_MAX_CHARS),
        ));
        if !item.target_body.trim().is_empty() {
            lines.push(format!(
                "    body: {}",
                sanitize_for_queue(&item.target_body, TUI_BODY_PREVIEW_MAX_CHARS)
            ));
        }
        if let Some(rel) = format_hitl_related_summary(item.related_candidates_json.as_deref()) {
            lines.push(format!("    related: {rel}"));
        }
        if idx == state.selected_hitl_idx {
            selected_range = Some((start, lines.len()));
        }
    }
    RenderedTabBody {
        lines,
        selected_line_range: selected_range,
    }
}

fn build_rules_lines(state: &TuiAppState, selected_idx: usize) -> RenderedTabBody {
    let mut lines = vec![format!(
        "ADRs on disk: {} | Policy rules: {}",
        state.payload.overview.adr_count,
        state.payload.rules.len()
    )];
    let mut selected_range = None;
    if state.payload.rules.is_empty() {
        lines.push("No .cortex/rules/*.yml found.".to_string());
    } else {
        for (idx, r) in state.payload.rules.iter().enumerate() {
            let start = lines.len();
            let mark = if idx == selected_idx { ">" } else { " " };
            let enforces_tag = format_rule_enforces_tag(&r.enforces);
            lines.push(format!(
                "{mark} - {} [{} / {}] ({}){}: {}",
                sanitize_terminal_text(&r.id),
                sanitize_terminal_text(&r.kind),
                sanitize_terminal_text(&r.severity),
                sanitize_terminal_text(&r.source_path),
                enforces_tag,
                sanitize_terminal_text(&r.summary),
            ));
            if idx == selected_idx {
                selected_range = Some((start, lines.len()));
            }
        }
    }
    RenderedTabBody {
        lines,
        selected_line_range: selected_range,
    }
}

fn build_finops_lines(state: &TuiAppState) -> RenderedTabBody {
    let st = &state.payload.finops.token_stats;
    let mut lines = vec![format!(
        "Window: {}d | Invocations: {} | Tokens: {} | Saved(dedup): {} (${:.4}) | Denials: {}",
        st.days,
        st.total_invocations,
        st.total_estimated_tokens,
        st.total_saved_tokens_dedup,
        state.payload.finops.estimated_usd_saved_at_3_per_m,
        st.governance_denials
    )];
    for h in &state.payload.heatmap {
        lines.push(format!(
            "  heatmap: {} [{}] denials={}/{}",
            sanitize_terminal_text(&h.rule_or_uid),
            sanitize_terminal_text(&h.harness),
            h.denials,
            h.total_events
        ));
    }
    if !state.payload.events.is_empty() {
        lines.push(format!(
            "Recent Governance Events ({}):",
            state.payload.events.len()
        ));
        for ev in &state.payload.events {
            lines.push(format!(
                "  {} [{}] {} decision={} exit={} target={}",
                sanitize_terminal_text(&ev.created_at),
                sanitize_terminal_text(&ev.harness),
                sanitize_terminal_text(&ev.event_kind),
                sanitize_terminal_text(&ev.decision),
                ev.exit_code,
                sanitize_terminal_text(ev.rule_or_uid.as_deref().unwrap_or("-")),
            ));
        }
    }
    RenderedTabBody {
        lines,
        selected_line_range: None,
    }
}

fn build_grants_lines(state: &TuiAppState, selected_idx: usize) -> RenderedTabBody {
    let g = &state.payload.grants;
    let mut lines = vec![format!(
        "Grants Store: status={} | pending={} | active={}",
        escape_for_terminal_review(&g.status).0,
        g.pending.len(),
        g.active.len()
    )];
    if let Some(ref detail) = g.detail {
        lines.push(format!("  note: {}", escape_for_terminal_review(detail).0));
    }
    let mut selected_range = None;
    let mut flat_idx = 0usize;
    if g.pending.is_empty() && g.active.is_empty() {
        lines.push("No pending or active Tier-2 grants.".to_string());
    } else {
        for req in &g.pending {
            let start = lines.len();
            let mark = if flat_idx == selected_idx { ">" } else { " " };
            lines.push(format!(
                "{mark} [PENDING] {} | {} | {} | {} | dur={} | exp={}",
                escape_for_terminal_review(&req.request_id).0,
                escape_for_terminal_review(&req.tier).0,
                escape_for_terminal_review(&req.capability).0,
                escape_for_terminal_review(&req.target).0,
                escape_for_terminal_review(&req.suggested_duration).0,
                escape_for_terminal_review(&req.expires_at).0,
            ));
            if flat_idx == selected_idx {
                selected_range = Some((start, lines.len()));
            }
            flat_idx += 1;
        }
        for act in &g.active {
            let start = lines.len();
            let mark = if flat_idx == selected_idx { ">" } else { " " };
            let tag = if act.overdue { "OVERDUE" } else { "ACTIVE" };
            lines.push(format!(
                "{mark} [{tag}] {} | {} | {} | {} | {} | due={}",
                escape_for_terminal_review(&act.grant_id).0,
                escape_for_terminal_review(&act.tier).0,
                escape_for_terminal_review(&act.capability).0,
                escape_for_terminal_review(&act.target).0,
                escape_for_terminal_review(&act.duration_label).0,
                escape_for_terminal_review(&act.expires_or_review_at).0,
            ));
            if flat_idx == selected_idx {
                selected_range = Some((start, lines.len()));
            }
            flat_idx += 1;
        }
    }
    RenderedTabBody {
        lines,
        selected_line_range: selected_range,
    }
}

fn build_shadow_lines(state: &TuiAppState, selected_idx: usize) -> RenderedTabBody {
    let sh = &state.payload.shadow_buffer;
    let mut lines = vec![format!(
        "Shadow Buffer: total={} (corroborated hits>=2: {}, single-hit: {})",
        sh.candidates.len(),
        sh.corroborated_count,
        sh.single_hit_count
    )];
    let mut selected_range = None;
    if sh.candidates.is_empty() {
        lines.push("No active unpromoted shadow candidates.".to_string());
    } else {
        for (idx, c) in sh.candidates.iter().enumerate() {
            let start = lines.len();
            let mark = if idx == selected_idx { ">" } else { " " };
            let trust = if c.verified { "verified" } else { "unverified" };
            lines.push(format!(
                "{mark} {} | hits={} | {} | score={:.2} | exp={} | {}",
                escape_for_terminal_review(&c.candidate_id).0,
                c.hit_count,
                trust,
                c.decision_score,
                escape_for_terminal_review(&c.expires_at).0,
                escape_for_terminal_review(&c.excerpt).0,
            ));
            if idx == selected_idx {
                selected_range = Some((start, lines.len()));
            }
        }
    }
    RenderedTabBody {
        lines,
        selected_line_range: selected_range,
    }
}

fn build_grants_detail_lines(
    state: &TuiAppState,
    sel: usize,
    width: usize,
    content_width: usize,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let pending_len = state.payload.grants.pending.len();
    if let Some(req) = state.payload.grants.pending.get(sel) {
        push_wrapped_line(
            &mut out,
            &format!(
                "Pending Grant Request: {}  Tier: {}  Capability: {}",
                escape_for_terminal_review(&req.request_id).0,
                escape_for_terminal_review(&req.tier).0,
                escape_for_terminal_review(&req.capability).0,
            ),
            width,
        );
        push_wrapped_line(
            &mut out,
            &format!(
                "Suggested: {}  Expires: {}",
                escape_for_terminal_review(&req.suggested_duration).0,
                escape_for_terminal_review(&req.expires_at).0,
            ),
            width,
        );
        push_escaped_multiline_block(&mut out, "Target", &req.target, content_width);
        push_escaped_multiline_block(&mut out, "Reason", &req.reason, content_width);
        let ack = if req.tier.to_ascii_lowercase().contains("sensitive")
            || req.tier.to_ascii_lowercase().contains("2b")
        {
            " --ack-secret-risk"
        } else {
            ""
        };
        let quoted_id = shell_safe_arg(&escape_for_terminal_review(&req.request_id).0);
        push_wrapped_line(
            &mut out,
            &format!("Approve on /dev/tty: cortex grant approve {quoted_id}{ack}"),
            width,
        );
        return Some(out);
    }
    let act = state
        .payload
        .grants
        .active
        .get(sel.saturating_sub(pending_len))?;
    push_wrapped_line(
        &mut out,
        &format!(
            "Grant: {}  Status: {}  Tier: {}  Capability: {}",
            escape_for_terminal_review(&act.grant_id).0,
            escape_for_terminal_review(&act.status).0,
            escape_for_terminal_review(&act.tier).0,
            escape_for_terminal_review(&act.capability).0,
        ),
        width,
    );
    push_wrapped_line(
        &mut out,
        &format!(
            "Duration: {}  Expires/Review: {}",
            escape_for_terminal_review(&act.duration_label).0,
            escape_for_terminal_review(&act.expires_or_review_at).0,
        ),
        width,
    );
    push_escaped_multiline_block(&mut out, "Target", &act.target, content_width);
    push_escaped_multiline_block(&mut out, "Reason", &act.reason, content_width);
    Some(out)
}

fn build_detail_pane_lines(
    state: &TuiAppState,
    view: &TuiViewState,
    width: usize,
) -> Option<Vec<String>> {
    let content_width = width.saturating_sub(6).max(16);
    let mut out = Vec::new();
    match state.active_tab {
        TuiTab::HitlQueue => {
            let item = state.payload.pending_hitl.get(state.selected_hitl_idx)?;
            push_wrapped_line(
                &mut out,
                &format!(
                    "Mutation: {}  Target: {} (rev {})  Action: {}  Risk: {}",
                    escape_for_terminal_review(&item.mutation_id).0,
                    escape_for_terminal_review(&item.target_uid).0,
                    item.target_rev_seq,
                    escape_for_terminal_review(&item.requested_action).0,
                    escape_for_terminal_review(&item.target_reversibility).0,
                ),
                width,
            );
            push_wrapped_line(
                &mut out,
                &format!(
                    "Actor: {}  Approvals: {}  Created: {}  Approve sensitivity: {}",
                    escape_for_terminal_review(&item.actor).0,
                    item.approvals_count,
                    escape_for_terminal_review(&item.created_at).0,
                    view.approve_sensitivity.as_str(),
                ),
                width,
            );
            if let Some(ref sup) = item.supersedes_uid {
                push_wrapped_line(
                    &mut out,
                    &format!("Supersedes: {}", escape_for_terminal_review(sup).0),
                    width,
                );
            }
            push_escaped_multiline_block(&mut out, "Title", &item.target_title, content_width);
            push_escaped_multiline_block(&mut out, "Reason", &item.reason, content_width);
            push_escaped_multiline_block(&mut out, "Body", &item.target_body, content_width);
            if let Some(rel) = format_hitl_related_summary(item.related_candidates_json.as_deref()) {
                push_escaped_multiline_block(&mut out, "Related", &rel, content_width);
            }
            Some(out)
        }
        TuiTab::RulesAdrs => {
            let r = state
                .payload
                .rules
                .get(view.selected_for(TuiTab::RulesAdrs))?;
            push_wrapped_line(
                &mut out,
                &format!(
                    "Rule: {}  Kind: {}  Severity: {}",
                    escape_for_terminal_review(&r.id).0,
                    escape_for_terminal_review(&r.kind).0,
                    escape_for_terminal_review(&r.severity).0,
                ),
                width,
            );
            if !r.enforces.is_empty() {
                push_escaped_multiline_block(
                    &mut out,
                    "Enforces",
                    &r.enforces.join(", "),
                    content_width,
                );
            }
            push_escaped_multiline_block(&mut out, "Source", &r.source_path, content_width);
            push_escaped_multiline_block(&mut out, "Summary", &r.summary, content_width);
            Some(out)
        }
        TuiTab::Grants => {
            build_grants_detail_lines(state, view.selected_for(TuiTab::Grants), width, content_width)
        }
        TuiTab::ShadowBuffer => {
            let c = state
                .payload
                .shadow_buffer
                .candidates
                .get(view.selected_for(TuiTab::ShadowBuffer))?;
            push_wrapped_line(
                &mut out,
                &format!(
                    "Shadow Candidate: {}  Hits: {}  Verified: {}  Score: {:.4}",
                    escape_for_terminal_review(&c.candidate_id).0,
                    c.hit_count,
                    c.verified,
                    c.decision_score,
                ),
                width,
            );
            push_wrapped_line(
                &mut out,
                &format!(
                    "Updated: {}  Expires: {}",
                    escape_for_terminal_review(&c.updated_at).0,
                    escape_for_terminal_review(&c.expires_at).0,
                ),
                width,
            );
            push_escaped_multiline_block(&mut out, "Excerpt", &c.excerpt, content_width);
            let quoted_id = shell_safe_arg(&escape_for_terminal_review(&c.candidate_id).0);
            push_wrapped_line(
                &mut out,
                &format!(
                    "CLI: cortex consolidate --show-shadow {quoted_id} | --stage-shadow {quoted_id} | --dismiss-shadow {quoted_id}"
                ),
                width,
            );
            Some(out)
        }
        TuiTab::Overview | TuiTab::ViolationsFinOps => None,
    }
}

fn resolve_physical_viewport_window(
    lines: &[String],
    width: usize,
    viewport_rows: usize,
    requested_offset: usize,
    selected_range: Option<(usize, usize)>,
) -> (usize, usize, usize) {
    if lines.is_empty() || viewport_rows == 0 {
        return (0, 0, 0);
    }
    let heights: Vec<usize> = lines
        .iter()
        .map(|l| physical_rows_for_line(l, width))
        .collect();

    // Compute largest starting offset whose remaining tail fits in `viewport_rows` physical rows.
    let mut tail_rows = 0usize;
    let mut max_offset = lines.len().saturating_sub(1);
    for idx in (0..lines.len()).rev() {
        let next_rows = tail_rows.saturating_add(heights[idx]);
        if next_rows > viewport_rows && idx < lines.len() - 1 {
            break;
        }
        tail_rows = next_rows;
        max_offset = idx;
    }

    let mut offset = requested_offset.min(max_offset);
    if let Some((sel_start, sel_end)) = selected_range {
        let clamped_start = sel_start.min(lines.len() - 1);
        let clamped_end = sel_end.min(lines.len()).max(clamped_start + 1);
        if clamped_start < offset {
            offset = clamped_start;
        } else {
            while offset < clamped_start {
                let span_rows: usize = heights[offset..clamped_end].iter().sum();
                if span_rows <= viewport_rows {
                    break;
                }
                offset += 1;
            }
        }
    }

    let mut used = 0usize;
    let mut visible_end = offset;
    while visible_end < lines.len() {
        let h = heights[visible_end];
        if visible_end > offset && used.saturating_add(h) > viewport_rows {
            break;
        }
        used = used.saturating_add(h);
        visible_end += 1;
    }
    (offset, visible_end, max_offset)
}

fn write_header_bar(out: &mut String, active_tab: TuiTab, width: usize) {
    // Always preserve the canonical `CORTEX-OS Admin TUI` header title (fits with all 6 compact
    // tabs in 77 visible columns on an 80-col terminal).
    let brand = "CORTEX-OS Admin TUI";
    let mut used = brand.len() + 2;
    let _ = write!(out, "\x1b[1;36m{brand}\x1b[0m  ");
    for tab in TuiTab::all() {
        let label = if width < 115 {
            match tab {
                TuiTab::Overview => "1:Ov",
                TuiTab::HitlQueue => "2:HITL",
                TuiTab::RulesAdrs => "3:Rules",
                TuiTab::ViolationsFinOps => "4:Fin",
                TuiTab::Grants => "5:Grants",
                TuiTab::ShadowBuffer => "6:Shadow",
            }
        } else {
            tab.title()
        };
        let chunk_len = label.len() + 3;
        if used + chunk_len > width {
            break;
        }
        used += chunk_len;
        if tab == active_tab {
            let _ = write!(out, "\x1b[7m {label} \x1b[0m ");
        } else {
            let _ = write!(out, "[{label}] ");
        }
    }
    let bar = "=".repeat(width);
    let _ = write!(out, "\x1b[K\r\n{bar}\x1b[K\r\n");
}

/// Flicker-free interactive TUI frame renderer that also clamps mutable scroll counters in
/// [`TuiViewState`] to the rendered viewport bounds (preventing scroll overshoot).
pub fn render_interactive_frame_mut(
    state: &TuiAppState,
    view: &mut TuiViewState,
    cols: u16,
    rows: u16,
) -> String {
    let mut out = String::new();
    let _ = write!(out, "\x1b[H");
    let width = (cols as usize).clamp(40, 140);
    let total_rows = (rows as usize).max(10);
    let bar = "=".repeat(width);

    write_header_bar(&mut out, state.active_tab, width);

    let sub_header_rows = if state.active_tab == TuiTab::HitlQueue {
        let sens_line = clamp_single_line(
            &format!(
                "Approve sensitivity: [{}]  (press [s] to toggle local_only / shareable)",
                view.approve_sensitivity.as_str()
            ),
            width,
        );
        let _ = write!(out, "{sens_line}\x1b[K\r\n");
        1usize
    } else {
        0usize
    };

    let header_rows = 2usize + sub_header_rows;
    let footer_rows = if state.status_banner.is_empty() { 2 } else { 3 };
    let body_budget = total_rows.saturating_sub(header_rows + footer_rows).max(3);

    let body = match state.active_tab {
        TuiTab::Overview => build_overview_lines(state),
        TuiTab::HitlQueue => build_hitl_lines(state),
        TuiTab::RulesAdrs => build_rules_lines(state, view.selected_for(TuiTab::RulesAdrs)),
        TuiTab::ViolationsFinOps => build_finops_lines(state),
        TuiTab::Grants => build_grants_lines(state, view.selected_for(TuiTab::Grants)),
        TuiTab::ShadowBuffer => build_shadow_lines(state, view.selected_for(TuiTab::ShadowBuffer)),
    };

    let detail_lines_opt = if view.detail_expanded {
        build_detail_pane_lines(state, view, width)
    } else {
        None
    };

    let (list_rows, detail_rows) = if detail_lines_opt.is_some() && body_budget >= 7 {
        let d_rows = (body_budget / 2).max(3);
        let l_rows = body_budget.saturating_sub(d_rows + 1).max(3);
        (l_rows, d_rows)
    } else {
        (body_budget, 0)
    };

    let (list_offset, visible_end, _max_offset) = resolve_physical_viewport_window(
        &body.lines,
        width,
        list_rows,
        view.scroll_for(state.active_tab),
        body.selected_line_range,
    );
    view.scroll_offsets[state.active_tab.index()] = list_offset;

    for line in &body.lines[list_offset..visible_end] {
        let _ = write!(out, "{line}\x1b[K\r\n");
    }

    if let Some(detail_lines) = detail_lines_opt
        && detail_rows > 0
    {
        let sep_label = if width < 54 {
            " Detail ([Enter/d/Esc]) "
        } else {
            " Detail Pane ([Enter/d/Esc] close, [[/]] scroll) "
        };
        let sep = clamp_single_line(
            &format!(
                "--{sep_label}{}",
                "-".repeat(width.saturating_sub(sep_label.len() + 2))
            ),
            width,
        );
        let _ = write!(out, "\x1b[2m{sep}\x1b[0m\x1b[K\r\n");
        let d_max = detail_lines.len().saturating_sub(detail_rows);
        let d_off = view.detail_scroll.min(d_max);
        view.detail_scroll = d_off;
        let d_end = (d_off + detail_rows).min(detail_lines.len());
        for dline in &detail_lines[d_off..d_end] {
            let _ = write!(out, "{dline}\x1b[K\r\n");
        }
    }

    let scroll_tag = if visible_end < body.lines.len() || list_offset > 0 {
        format!(
            "  [lines {}-{}/{}]",
            list_offset + 1,
            visible_end,
            body.lines.len()
        )
    } else {
        String::new()
    };

    let _ = write!(out, "{bar}\x1b[K\r\n");
    if !state.status_banner.is_empty() {
        let status_line = clamp_single_line(
            &format!("Status: {}", sanitize_terminal_text(&state.status_banner)),
            width,
        );
        let _ = write!(out, "{status_line}\x1b[K\r\n");
    }
    let keys_base = if width < 126 {
        "Keys: [1-6/Tab] [j/k/Pg/Home/End] [Enter/d/Esc] [s]Sens [a]App [r]Rej [R]Ref [q]Quit"
    } else {
        "Keys: [1-6/Tab] Tabs  [j/k/PgUp/PgDn/Home/End] Scroll  [Enter/d/Esc] Detail  [s] Sensitivity  [a] Approve  [r] Reject  [R] Refresh  [q] Quit"
    };
    let tag_len = scroll_tag.chars().count();
    let footer = if tag_len < width {
        format!(
            "{}{scroll_tag}",
            clamp_single_line(keys_base, width - tag_len)
        )
    } else {
        clamp_single_line(&scroll_tag, width)
    };
    let _ = write!(out, "{footer}\x1b[K\x1b[J");
    out
}

/// Flicker-free interactive TUI frame renderer using cursor-home (`\x1b[H`), per-line erase
/// (`\x1b[K`), and trailing clear (`\x1b[J`) — never full-screen `\x1b[2J` clear.
pub fn render_interactive_frame_with_view(
    state: &TuiAppState,
    view: &TuiViewState,
    cols: u16,
    rows: u16,
) -> String {
    let mut view_copy = view.clone();
    render_interactive_frame_mut(state, &mut view_copy, cols, rows)
}
