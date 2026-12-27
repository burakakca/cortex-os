//! Line-level structural block segmentation for bounded multi-clause active-recall splitting
//! (`#![forbid(unsafe_code)]`; `ADR-20261223-DC0E2E` zero static natural-language lexicons).

#![forbid(unsafe_code)]

use crate::ugate::prefilter_structural::{
    detect_yaml_frontmatter_end, is_colon_terminated_label, is_diagnostic_tag_id_dump_line,
    is_markdown_atx_heading, is_pipe_kv_telemetry_line, is_structural_banner_line,
    is_structured_metadata_line, strip_ordered_list_marker, strip_unordered_bullet,
};

#[derive(Clone, Copy)]
pub(super) struct LineSpan<'a> {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) raw: &'a str,
}

#[derive(Clone, Copy)]
pub(super) struct QueryBlock {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) is_code_or_log: bool,
    pub(super) starts_with_forward_lead: bool,
}

pub(super) fn collect_line_spans(text: &str) -> Vec<LineSpan<'_>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    for chunk in text.split_inclusive('\n') {
        let end_no_nl = chunk.trim_end_matches(['\r', '\n']).len();
        out.push(LineSpan {
            start: offset,
            end: offset + end_no_nl,
            raw: &chunk[..end_no_nl],
        });
        offset += chunk.len();
    }
    if out.is_empty() && !text.is_empty() {
        out.push(LineSpan {
            start: 0,
            end: text.len(),
            raw: text,
        });
    }
    out
}

/// CommonMark §4.5 fenced code opener (`0..=3` leading spaces, `>= 3` backticks or tildes;
/// backtick info strings may not contain another backtick).
fn parse_fence_opener(line: &str) -> Option<(char, usize)> {
    let spaces = line.bytes().take_while(|&b| b == b' ').count();
    if spaces > 3 {
        return None;
    }
    let rest = &line[spaces..];
    let first = rest.chars().next()?;
    if !matches!(first, '`' | '~') {
        return None;
    }
    let run = rest.chars().take_while(|&c| c == first).count();
    if run < 3 {
        return None;
    }
    let info = &rest[run..];
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, run))
}

fn is_fence_closer(line: &str, ch: char, min_len: usize) -> bool {
    let spaces = line.bytes().take_while(|&b| b == b' ').count();
    if spaces > 3 {
        return false;
    }
    let rest = &line[spaces..];
    let run = rest.chars().take_while(|&c| c == ch).count();
    run >= min_len && rest[run..].bytes().all(|b| matches!(b, b' ' | b'\t'))
}

fn is_indented_code_line(raw: &str) -> bool {
    raw.starts_with("    ") || raw.starts_with('\t')
}

fn is_hex_git_index_range(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("index ") else {
        return false;
    };
    let Some(tok) = rest.split_whitespace().next() else {
        return false;
    };
    tok.split_once("..").is_some_and(|(a, b)| {
        a.len() >= 7
            && b.len() >= 7
            && a.bytes().all(|c| c.is_ascii_hexdigit())
            && b.bytes().all(|c| c.is_ascii_hexdigit())
    })
}

fn is_diff_header_line(t: &str) -> bool {
    t.starts_with("diff --git ")
        || t.starts_with("@@ ")
        || t == "@@"
        || t.starts_with("+++ ")
        || (t.starts_with("--- ")
            && t[4..]
                .split_whitespace()
                .next()
                .is_some_and(|rhs| rhs.contains('/') || rhs.contains('.')))
        || is_hex_git_index_range(t)
}

fn is_diff_hunk_body_line(raw: &str) -> bool {
    raw.starts_with('+')
        || raw.starts_with('-')
        || raw.starts_with(' ')
        || raw.starts_with("\\ No newline")
}

fn has_colon_line_number(s: &str) -> bool {
    s.match_indices(':').any(|(idx, _)| {
        s.as_bytes()[idx + 1..]
            .first()
            .is_some_and(u8::is_ascii_digit)
    })
}

fn is_strict_stack_frame_line(t: &str) -> bool {
    if t.starts_with("Traceback (most recent call last):")
        || t.starts_with("stack backtrace:")
        || (t.starts_with("File \"") && t.contains(", line "))
        || (t.starts_with("thread '") && t.contains("panicked at"))
        || (t.starts_with("goroutine ") && t.contains("[running]:"))
    {
        return true;
    }
    if t.split_once(':').is_some_and(|(h, r)| {
        let rest = r.trim_start();
        let looks_like_rust_frame = rest
            .split_whitespace()
            .next()
            .is_some_and(|tok| tok.contains("::"))
            || (rest.starts_with('<') && rest.contains(">::"));
        !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()) && looks_like_rust_frame
    }) {
        return true;
    }
    if let Some(rest) = t.strip_prefix("at ") {
        let rest = rest.trim_start();
        if let Some(first_tok) = rest.split_whitespace().next()
            && has_colon_line_number(first_tok)
        {
            return true;
        }
        if let Some(open) = rest.find('(')
            && let Some(close) = rest[open + 1..].find(')')
        {
            let inside = &rest[open + 1..open + 1 + close];
            if has_colon_line_number(inside)
                || matches!(inside, "native" | "Native Method" | "Unknown Source")
            {
                return true;
            }
        }
    }
    false
}

fn is_gutter_or_caret_line(t: &str) -> bool {
    if t == "|" || t.starts_with("| ") {
        return true;
    }
    if let Some((lhs, _)) = t.split_once(" | ")
        && !lhs.is_empty()
        && lhs.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some(lhs) = t.strip_suffix(" |")
        && !lhs.is_empty()
        && lhs.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    let body = t.strip_prefix('|').unwrap_or(t).trim();
    let carets = body.chars().filter(|&c| matches!(c, '^' | '~')).count();
    carets >= 2
        && body
            .chars()
            .all(|c| matches!(c, '^' | '~' | '-' | ' ' | '\t'))
}

fn is_rustc_diag_opener(t: &str, next_t: Option<&str>) -> bool {
    t.starts_with("error[")
        || t.starts_with("warning[")
        || t.starts_with("--> ")
        || t.starts_with("Caused by:")
        || is_strict_stack_frame_line(t)
        || ((t.starts_with("error: ")
            || t.starts_with("warning: ")
            || t.starts_with("note: ")
            || t.starts_with("help: "))
            && next_t.is_some_and(|nt| {
                nt.starts_with("--> ") || is_gutter_or_caret_line(nt) || nt.starts_with("= ")
            }))
}

fn is_rustc_diag_continuation(raw: &str, t: &str, prev_was_indented_anchor: bool) -> bool {
    is_rustc_diag_opener(t, None)
        || is_gutter_or_caret_line(t)
        || t.starts_with("= note:")
        || t.starts_with("= help:")
        || t.starts_with("note: ")
        || t.starts_with("help: ")
        || t.starts_with("error: ")
        || t.starts_with("warning: ")
        || (prev_was_indented_anchor && (raw.starts_with("  ") || raw.starts_with('\t')))
}

fn is_json_or_structured_log_line(t: &str) -> bool {
    ((t.starts_with('{') || t.starts_with('['))
        && (t.ends_with(['}', ']', ',']) || t.contains("\":")))
        || matches!(t, "{" | "}" | "}," | "[" | "]" | "],")
        || is_structured_metadata_line(t)
        || is_structural_banner_line(t)
        || is_pipe_kv_telemetry_line(t)
        || is_diagnostic_tag_id_dump_line(t)
}

fn is_list_item_line(t: &str) -> bool {
    strip_unordered_bullet(t).is_some() || strip_ordered_list_marker(t).is_some()
}

pub(super) fn is_forward_lead_line(t: &str) -> bool {
    is_markdown_atx_heading(t) || is_colon_terminated_label(t)
}

fn next_non_blank_idx(lines: &[LineSpan<'_>], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&idx| !lines[idx].raw.trim().is_empty())
}

fn push_or_extend_block(
    blocks: &mut Vec<QueryBlock>,
    start: usize,
    end: usize,
    is_code_or_log: bool,
    starts_with_forward_lead: bool,
    force_new: bool,
) {
    if !force_new
        && let Some(last) = blocks.last_mut()
        && last.is_code_or_log == is_code_or_log
    {
        last.end = end;
        return;
    }
    blocks.push(QueryBlock {
        start,
        end,
        is_code_or_log,
        starts_with_forward_lead,
    });
}

struct BlockSegmenter {
    blocks: Vec<QueryBlock>,
    in_fence: Option<(char, usize)>,
    in_indented_code: bool,
    in_diff_hunk: bool,
    in_diag_block: bool,
    prev_was_diag_anchor: bool,
    prev_was_blank: bool,
    pending_forward_lead: bool,
}

impl BlockSegmenter {
    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            in_fence: None,
            in_indented_code: false,
            in_diff_hunk: false,
            in_diag_block: false,
            prev_was_diag_anchor: false,
            prev_was_blank: false,
            pending_forward_lead: false,
        }
    }

    fn push_code(&mut self, start: usize, end: usize, force_new: bool) {
        push_or_extend_block(&mut self.blocks, start, end, true, false, force_new);
        self.prev_was_blank = false;
        self.pending_forward_lead = false;
    }

    fn handle_code_or_log_line(
        &mut self,
        span: LineSpan<'_>,
        t: &str,
        next_t: Option<&str>,
        line_idx: usize,
    ) -> bool {
        if let Some((fch, flen)) = parse_fence_opener(span.raw) {
            self.in_fence = Some((fch, flen));
            self.in_indented_code = false;
            self.in_diff_hunk = false;
            self.in_diag_block = false;
            self.push_code(span.start, span.end, self.prev_was_blank);
            return true;
        }
        if self.in_diff_hunk {
            if is_diff_header_line(t) || is_diff_hunk_body_line(span.raw) {
                self.push_code(span.start, span.end, false);
                return true;
            }
            self.in_diff_hunk = false;
        }
        if is_diff_header_line(t) {
            self.in_diff_hunk = true;
            self.in_indented_code = false;
            self.in_diag_block = false;
            self.push_code(span.start, span.end, self.prev_was_blank);
            return true;
        }
        if self.in_diag_block {
            if is_rustc_diag_continuation(span.raw, t, self.prev_was_diag_anchor) {
                self.prev_was_diag_anchor = t.starts_with("= note:")
                    || t.starts_with("= help:")
                    || t.starts_with("--> ")
                    || is_gutter_or_caret_line(t);
                self.push_code(span.start, span.end, false);
                return true;
            }
            self.in_diag_block = false;
            self.prev_was_diag_anchor = false;
        }
        if is_rustc_diag_opener(t, next_t) {
            self.in_diag_block = true;
            self.in_indented_code = false;
            self.prev_was_diag_anchor = t.starts_with("--> ") || is_gutter_or_caret_line(t);
            self.push_code(span.start, span.end, self.prev_was_blank);
            return true;
        }
        if (self.prev_was_blank || self.in_indented_code)
            && line_idx > 0
            && is_indented_code_line(span.raw)
            && !is_list_item_line(t)
        {
            self.in_indented_code = true;
            let force_new =
                self.prev_was_blank && !self.blocks.last().is_some_and(|b| b.is_code_or_log);
            self.push_code(span.start, span.end, force_new);
            return true;
        }
        self.in_indented_code = false;
        if is_json_or_structured_log_line(t) {
            self.push_code(span.start, span.end, self.prev_was_blank);
            return true;
        }
        false
    }
}

pub(super) fn segment_query_blocks(trimmed: &str) -> Vec<QueryBlock> {
    let lines = collect_line_spans(trimmed);
    let raw_lines: Vec<&str> = lines.iter().map(|l| l.raw).collect();
    let mut seg = BlockSegmenter::new();
    let mut i = 0usize;

    while i < lines.len() {
        let span = lines[i];
        let t = span.raw.trim();

        if let Some((fch, flen)) = seg.in_fence {
            seg.push_code(span.start, span.end, false);
            if is_fence_closer(span.raw, fch, flen) {
                seg.in_fence = None;
            }
            i += 1;
            continue;
        }
        if t == "---"
            && let Some(end_idx) = detect_yaml_frontmatter_end(&raw_lines, i)
        {
            seg.in_indented_code = false;
            seg.in_diff_hunk = false;
            seg.in_diag_block = false;
            seg.push_code(span.start, lines[end_idx].end, true);
            i = end_idx + 1;
            continue;
        }
        if t.is_empty() {
            let next_idx = next_non_blank_idx(&lines, i + 1);
            let next_span = next_idx.map(|idx| lines[idx]);
            let next_t = next_span.map(|s| s.raw.trim());
            // Standard unified-diff blank context lines start with a single `' '` prefix.
            if seg.in_diff_hunk
                && span.raw.starts_with(' ')
                && next_span.is_some_and(|ns| {
                    is_diff_header_line(ns.raw.trim()) || is_diff_hunk_body_line(ns.raw)
                })
            {
                seg.push_code(span.start, span.end, false);
                i += 1;
                continue;
            }
            if seg.in_diff_hunk && !next_t.is_some_and(is_diff_header_line) {
                seg.in_diff_hunk = false;
            }
            let next_after_t = next_idx
                .and_then(|idx| lines.get(idx + 1))
                .map(|l| l.raw.trim());
            if seg.in_diag_block
                && !next_t.is_some_and(|nt| is_rustc_diag_opener(nt, next_after_t))
            {
                seg.in_diag_block = false;
            }
            seg.prev_was_diag_anchor = false;
            seg.prev_was_blank = true;
            i += 1;
            continue;
        }
        let next_t = lines.get(i + 1).map(|l| l.raw.trim());
        if seg.handle_code_or_log_line(span, t, next_t, i) {
            i += 1;
            continue;
        }

        let forward_lead = is_forward_lead_line(t);
        let list_item = is_list_item_line(t);
        let force_new = if seg.pending_forward_lead {
            false
        } else {
            seg.prev_was_blank || list_item || forward_lead
        };
        push_or_extend_block(
            &mut seg.blocks,
            span.start,
            span.end,
            false,
            forward_lead,
            force_new,
        );
        seg.pending_forward_lead = forward_lead;
        seg.prev_was_blank = false;
        i += 1;
    }
    seg.blocks
}
