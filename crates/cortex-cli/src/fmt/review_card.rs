//! Hardened gutter-quoted `/dev/tty` review cards shared across human approval flows.
//!
//! Security invariants:
//! - Zero raw ANSI escape bytes (`\x1b`) are ever emitted into review cards (cards render strictly
//!   on `/dev/tty` and tests enforce `!tty.contains('\x1b')`).
//! - The `  │ ` gutter prefix is reserved exclusively for untrusted quoted body lines escaped via
//!   [`crate::tui::escape_multiline_for_terminal_review`] and hard-wrapped to `(cols - gutter)`.
//! - Every quoted untrusted block terminates with an explicit closing fence
//!   (`  └── end untrusted content ──`) before the PIN prompt.
//! - Truncated full-body views render strictly in-process on `/dev/tty` (never spawning `$PAGER`).

#![forbid(unsafe_code)]

use crate::tui::{escape_for_terminal_review, escape_multiline_for_terminal_review};
use std::os::unix::io::RawFd;

pub const REVIEW_GUTTER: &str = "  │ ";
pub const REVIEW_CLOSING_FENCE: &str = "  └── end untrusted content ──";
pub const REVIEW_DEFAULT_TERMINAL_COLS: usize = 80;
pub const REVIEW_MAX_FULL_VIEW_LINES: usize = 4096;
const REVIEW_GUTTER_WIDTH: usize = 4;
const REVIEW_MIN_TERMINAL_COLS: usize = 40;
const REVIEW_MAX_TERMINAL_COLS: usize = 120;

/// Compute safe quoted-content line width `(clamped_cols - gutter_width)` so untrusted text never
/// soft-wraps to column 0 without `  │ `.
pub fn review_content_width(terminal_cols: usize) -> usize {
    let cols = if terminal_cols == 0 {
        REVIEW_DEFAULT_TERMINAL_COLS
    } else {
        terminal_cols.clamp(REVIEW_MIN_TERMINAL_COLS, REVIEW_MAX_TERMINAL_COLS)
    };
    cols.saturating_sub(REVIEW_GUTTER_WIDTH).max(16)
}

/// Query `/dev/tty` column width and return the safe quoted-content width.
pub fn query_tty_review_width(tty_fd: RawFd) -> usize {
    let (cols, _) = crate::tui::term::query_terminal_size(tty_fd);
    review_content_width(usize::from(cols))
}

#[derive(Debug, Clone)]
struct QuotedReviewBlock {
    label: String,
    preview_lines: Vec<String>,
    omitted_lines: usize,
    full_lines: Vec<String>,
}

#[derive(Debug, Clone)]
enum ReviewItem {
    Meta(String),
    Quoted(QuotedReviewBlock),
}

/// Structured `/dev/tty` review card combining ordered metadata/warning lines and gutter-quoted
/// untrusted multi-line blocks, an explicit untrusted-content closing fence, and optional
/// in-process full content for `[f]` expansion.
#[derive(Debug, Clone)]
pub struct ReviewCard {
    header: String,
    items: Vec<ReviewItem>,
    footer_rule: String,
}

impl ReviewCard {
    pub fn new(header: impl Into<String>) -> Self {
        let header_str = header.into();
        let rule_len = header_str.chars().count().clamp(33, 78);
        Self {
            header: header_str,
            items: Vec::new(),
            footer_rule: "-".repeat(rule_len),
        }
    }

    pub fn push_meta(&mut self, line: impl Into<String>) {
        self.items.push(ReviewItem::Meta(line.into()));
    }

    pub fn extend_meta(&mut self, lines: impl IntoIterator<Item = String>) {
        self.items.extend(lines.into_iter().map(ReviewItem::Meta));
    }

    /// Add a gutter-quoted untrusted multi-line content block, escaping all control/bidi/invisible
    /// characters and hard-wrapping every line to `max_width`. Returns the count of escaped
    /// control/invisible characters detected in `raw`.
    pub fn push_quoted_multiline(
        &mut self,
        label: impl Into<String>,
        raw: &str,
        max_preview_lines: usize,
        max_width: usize,
    ) -> usize {
        let (all_lines, hidden) = escape_multiline_for_terminal_review(raw, max_width);
        let cap = max_preview_lines.max(1);
        let omitted_lines = all_lines.len().saturating_sub(cap);
        let preview_lines = all_lines.iter().take(cap).cloned().collect();
        self.items.push(ReviewItem::Quoted(QuotedReviewBlock {
            label: label.into(),
            preview_lines,
            omitted_lines,
            full_lines: all_lines,
        }));
        hidden
    }

    /// Render card lines in exact insertion order for `/dev/tty` display prior to the PIN prompt.
    pub fn render_lines(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.items.len() + 16);
        out.push(self.header.clone());
        let mut saw_quoted = false;

        for item in &self.items {
            match item {
                ReviewItem::Meta(line) => out.push(line.clone()),
                ReviewItem::Quoted(block) => {
                    saw_quoted = true;
                    out.push(format!("  {}:", block.label));
                    for line in &block.preview_lines {
                        out.push(format!("{REVIEW_GUTTER}{line}"));
                    }
                    if block.omitted_lines > 0 {
                        out.push(format!(
                            "  └── end untrusted content (+{} more line(s) truncated) ──",
                            block.omitted_lines
                        ));
                    } else {
                        out.push(REVIEW_CLOSING_FENCE.to_string());
                    }
                }
            }
        }

        if !saw_quoted {
            out.push(REVIEW_CLOSING_FENCE.to_string());
        }
        out.push(self.footer_rule.clone());
        out
    }

    /// Return bounded in-process full-body lines for `[f]` expansion when at least one quoted
    /// block was truncated; returns an empty `Vec` when the full body was already displayed.
    pub fn full_content_lines(&self) -> Vec<String> {
        let has_truncated = self.items.iter().any(|it| {
            matches!(it, ReviewItem::Quoted(b) if b.omitted_lines > 0)
        });
        if !has_truncated {
            return Vec::new();
        }
        let mut out = vec!["---- Full Untrusted Content (in-process /dev/tty view) ----".to_string()];
        let mut emitted = 0usize;
        for item in &self.items {
            let ReviewItem::Quoted(block) = item else {
                continue;
            };
            out.push(format!("  {}:", block.label));
            let mut capped = false;
            for line in &block.full_lines {
                if emitted >= REVIEW_MAX_FULL_VIEW_LINES {
                    capped = true;
                    break;
                }
                out.push(format!("{REVIEW_GUTTER}{line}"));
                emitted += 1;
            }
            if capped {
                out.push(format!(
                    "  └── end untrusted content (bounded at {REVIEW_MAX_FULL_VIEW_LINES} lines) ──"
                ));
            } else {
                out.push(REVIEW_CLOSING_FENCE.to_string());
            }
        }
        out
    }
}

/// Build a lossless `<U+XXXX>`-escaped review card from `(label, untrusted_value)` rows,
/// emitting a hidden-character warning whenever any control/bidi/invisible character is present.
pub fn build_simple_review_card(header: &str, rows: &[(&str, &str)]) -> (ReviewCard, usize) {
    let mut card = ReviewCard::new(header);
    let mut hidden_total = 0usize;
    for (label, raw_val) in rows {
        let (esc, cnt) = escape_for_terminal_review(raw_val);
        hidden_total += cnt;
        card.push_meta(format!("  {label}: {esc}"));
    }
    if hidden_total > 0 {
        card.push_meta(format!(
            "  WARNING: {hidden_total} control/invisible character(s) found (shown as <U+XXXX>); verify no hidden instructions are present"
        ));
    }
    (card, hidden_total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_card_gutters_multiline_body_emits_closing_fence_and_supports_full_view() {
        let mut card = ReviewCard::new("---- Test Review Card ----");
        card.push_meta("  UID: ADR-20261226-ABC123");
        let body = (1..=10)
            .map(|i| format!("Line {i}: details\x1b_HIDDEN"))
            .collect::<Vec<_>>()
            .join("\n");
        let hidden = card.push_quoted_multiline("body", &body, 4, 60);
        assert_eq!(hidden, 10);

        let lines = card.render_lines();
        assert!(lines.iter().any(|l| l == "  body:"));
        assert!(lines.iter().any(|l| l.starts_with(REVIEW_GUTTER) && l.contains("Line 1:")));
        assert!(
            lines
                .iter()
                .any(|l| !l.starts_with(REVIEW_GUTTER) && l.contains("end untrusted content (+6 more line(s) truncated)"))
        );
        assert!(lines.iter().all(|l| !l.contains('\x1b')));

        // Multi-section ordering preserves each quoted block directly under its section metadata.
        let mut multi = ReviewCard::new("---- Multi ADR ----");
        multi.push_meta("  === ADR 1 ===");
        multi.push_quoted_multiline("body [ADR-1]", "first body", 4, 60);
        multi.push_meta("  === ADR 2 ===");
        multi.push_quoted_multiline("body [ADR-2]", "second body", 4, 60);
        let mtext = multi.render_lines().join("\n");
        let p1 = mtext.find("=== ADR 1 ===").unwrap();
        let b1 = mtext.find("first body").unwrap();
        let p2 = mtext.find("=== ADR 2 ===").unwrap();
        let b2 = mtext.find("second body").unwrap();
        assert!(p1 < b1 && b1 < p2 && p2 < b2, "bodies must stay attached to their sections:\n{mtext}");

        let full = card.full_content_lines();
        assert!(!full.is_empty());
        assert!(full.iter().any(|l| l.contains("Line 10:")));
        assert!(full.iter().any(|l| l == REVIEW_CLOSING_FENCE));
        assert!(full.iter().all(|l| !l.contains('\x1b')));
    }

    #[test]
    fn simple_review_card_escapes_controls_and_reports_hidden_count() {
        let (card, hidden) = build_simple_review_card(
            "---- Simple Card ----",
            &[
                ("target", "safe/path"),
                ("reason", "ok\x1b]0;spoof\x07\u{202E}rlo"),
            ],
        );
        assert_eq!(hidden, 3);
        let joined = card.render_lines().join("\n");
        assert!(joined.contains("<U+001B>]0;spoof<U+0007><U+202E>rlo"), "{joined}");
        assert!(joined.contains("WARNING: 3 control/invisible character(s) found"), "{joined}");
        assert!(joined.contains(REVIEW_CLOSING_FENCE), "{joined}");
        assert!(!joined.contains('\x1b'));
    }
}
