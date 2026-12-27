//! O(1)-memory streaming JSONL transcript delta reader with line-exact watermarks.
//!
//! Replaces fixed `64 KiB` whole-chunk buffers so oversized tool-output JSONL lines (exceeding
//! `256 KiB`) are skipped cleanly to `\n` within an `8 MiB` per-call scan budget without stalling,
//! while unterminated trailing EOF lines are never consumed and pre-existing mid-line offsets
//! self-heal cleanly to the next newline boundary.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// Fixed streaming read chunk size (`32 KiB`).
pub const DEFAULT_JSONL_READ_CHUNK_BYTES: usize = 32 * 1024;
/// Maximum single JSONL line buffered for JSON parsing (`256 KiB`); longer lines are skipped cleanly.
pub const MAX_JSONL_LINE_PARSE_BYTES: usize = 256 * 1024;
/// Maximum bytes scanned from a JSONL transcript per sync call (`8 MiB`).
pub const MAX_JSONL_SCAN_BYTES_PER_CALL: u64 = 8 * 1024 * 1024;

/// Control flow returned by the caller's per-line callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonlLineAction {
    Continue,
    /// Stop streaming immediately after committing the newline-aligned watermark for this line.
    StopAfterLine,
    /// Stop streaming without advancing the watermark past this line so the next call re-reads it.
    StopBeforeLine,
}

/// Summary of a bounded streaming JSONL scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonlStreamOutcome {
    pub next_watermark: u64,
    pub was_reset: bool,
    pub self_healed_midline: bool,
    pub oversized_lines_skipped: usize,
    pub lines_parsed: usize,
}

/// Stream complete `\n`-terminated lines from `file` starting at `saved_offset` using O(1) scratch
/// memory, invoking `on_line` for each line `<= max_line_bytes` and skipping oversized lines
/// cleanly to their newline delimiter.
///
/// Guarantees:
/// - Resets cleanly to `0` on truncation (`saved_offset > file_len`).
/// - Self-heals pre-existing mid-line watermarks (`byte[saved_offset - 1] != b'\n'`) by skipping
///   to the next `\n` without parsing the partial fragment.
/// - Never advances `next_watermark` past an unterminated trailing EOF line.
/// - Stops at the exact byte immediately after a line when `on_line` returns `StopAfterLine`.
pub fn stream_jsonl_lines_bounded<F>(
    file: &mut File,
    saved_offset: u64,
    max_scan_bytes: u64,
    max_line_bytes: usize,
    mut on_line: F,
) -> io::Result<JsonlStreamOutcome>
where
    F: FnMut(&str) -> io::Result<JsonlLineAction>,
{
    let file_len = file.metadata()?.len();
    let was_reset = saved_offset > file_len;
    let mut start = if was_reset { 0 } else { saved_offset };

    if start >= file_len || max_scan_bytes == 0 {
        return Ok(JsonlStreamOutcome {
            next_watermark: start,
            was_reset,
            self_healed_midline: false,
            oversized_lines_skipped: 0,
            lines_parsed: 0,
        });
    }

    let mut chunk = [0u8; DEFAULT_JSONL_READ_CHUNK_BYTES];
    let mut bytes_scanned: u64 = 0;
    let mut self_healed_midline = false;
    let mut oversized_lines_skipped = 0usize;

    // Self-heal pre-existing mid-line offsets left behind by legacy fixed-buffer readers.
    if start > 0 {
        file.seek(SeekFrom::Start(start - 1))?;
        let mut prev = [0u8; 1];
        file.read_exact(&mut prev)?;
        if prev[0] != b'\n' {
            self_healed_midline = true;
            let mut cur = start;
            let mut found_nl = None;
            while cur < file_len && bytes_scanned < max_scan_bytes {
                let want = ((file_len - cur)
                    .min(max_scan_bytes - bytes_scanned)
                    .min(chunk.len() as u64)) as usize;
                let n = file.read(&mut chunk[..want])?;
                if n == 0 {
                    break;
                }
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    let after_nl = cur + (pos as u64) + 1;
                    bytes_scanned += (pos as u64) + 1;
                    found_nl = Some(after_nl);
                    break;
                }
                cur += n as u64;
                bytes_scanned += n as u64;
            }
            match found_nl {
                Some(after_nl) => {
                    start = after_nl;
                    oversized_lines_skipped += 1;
                }
                None => {
                    // Never advance past an unterminated EOF line; advance mid-line only if scan
                    // budget exhausted well before EOF so giant multi-10MiB lines make progress.
                    let next_wm = if cur < file_len && bytes_scanned >= max_scan_bytes {
                        cur
                    } else {
                        start
                    };
                    return Ok(JsonlStreamOutcome {
                        next_watermark: next_wm,
                        was_reset,
                        self_healed_midline,
                        oversized_lines_skipped,
                        lines_parsed: 0,
                    });
                }
            }
        }
    }

    if start >= file_len || bytes_scanned >= max_scan_bytes {
        return Ok(JsonlStreamOutcome {
            next_watermark: start,
            was_reset,
            self_healed_midline,
            oversized_lines_skipped,
            lines_parsed: 0,
        });
    }

    file.seek(SeekFrom::Start(start))?;
    let mut cur_offset = start;
    let mut committed_offset = start;
    let mut lines_parsed = 0usize;
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096.min(max_line_bytes));
    let mut line_oversized = false;

    'outer: while cur_offset < file_len && bytes_scanned < max_scan_bytes {
        let want = ((file_len - cur_offset)
            .min(max_scan_bytes - bytes_scanned)
            .min(chunk.len() as u64)) as usize;
        if want == 0 {
            break;
        }
        let n = file.read(&mut chunk[..want])?;
        if n == 0 {
            break;
        }
        let mut slice_start = 0usize;
        while slice_start < n {
            if let Some(rel_nl) = chunk[slice_start..n].iter().position(|&b| b == b'\n') {
                let seg = &chunk[slice_start..slice_start + rel_nl];
                let line_end_offset = cur_offset + (slice_start + rel_nl + 1) as u64;
                if !line_oversized {
                    if line_buf.len().saturating_add(seg.len()) > max_line_bytes {
                        line_oversized = true;
                        line_buf.clear();
                    } else {
                        line_buf.extend_from_slice(seg);
                    }
                }
                if line_oversized {
                    committed_offset = line_end_offset;
                    oversized_lines_skipped += 1;
                    line_oversized = false;
                } else {
                    let line_str = String::from_utf8_lossy(&line_buf);
                    let action = on_line(&line_str)?;
                    line_buf.clear();
                    match action {
                        JsonlLineAction::Continue => {
                            committed_offset = line_end_offset;
                            lines_parsed += 1;
                        }
                        JsonlLineAction::StopAfterLine => {
                            committed_offset = line_end_offset;
                            lines_parsed += 1;
                            break 'outer;
                        }
                        JsonlLineAction::StopBeforeLine => {
                            break 'outer;
                        }
                    }
                }
                slice_start += rel_nl + 1;
            } else {
                let tail = &chunk[slice_start..n];
                if !line_oversized {
                    if line_buf.len().saturating_add(tail.len()) > max_line_bytes {
                        line_oversized = true;
                        line_buf.clear();
                    } else {
                        line_buf.extend_from_slice(tail);
                    }
                }
                slice_start = n;
            }
        }
        cur_offset += n as u64;
        bytes_scanned += n as u64;
    }

    // If a single line exceeded the entire per-call scan budget BEFORE EOF (e.g. > 8 MiB line),
    // advance to `cur_offset` so the next call's mid-line self-healer finishes skipping to `\n`
    // without stalling forever; never advance past an unterminated line at EOF.
    if committed_offset == start
        && line_oversized
        && cur_offset < file_len
        && bytes_scanned >= max_scan_bytes
    {
        committed_offset = cur_offset;
    }

    Ok(JsonlStreamOutcome {
        next_watermark: committed_offset,
        was_reset,
        self_healed_midline,
        oversized_lines_skipped,
        lines_parsed,
    })
}

const STRIPPED_XML_ENVELOPES: &[(&str, &str)] = &[
    ("<system_message>", "</system_message>"),
    ("<system-reminder>", "</system-reminder>"),
    ("<context_summary>", "</context_summary>"),
    ("<additional_metadata>", "</additional_metadata>"),
    ("<user_settings_change>", "</user_settings_change>"),
    ("<environment_context>", "</environment_context>"),
    ("<ide_opened_file>", "</ide_opened_file>"),
    ("<ide_selection>", "</ide_selection>"),
    ("<turn_aborted>", "</turn_aborted>"),
];
const CORTEX_CONTEXT_OPEN_PREFIX: &str = "<cortex_context_";
const CORTEX_CONTEXT_CLOSE_PREFIX: &str = "</cortex_context_";

/// Consume an exact `<open>...</close>` envelope block starting at `start` (which already matches
/// `open_lower`) with same-tag nesting depth tracking. Returns `Some(next_pos)` after the matching
/// closing tag, or `None` when unclosed (fail closed).
fn consume_nested_exact_envelope(
    lower: &str,
    start: usize,
    open_lower: &str,
    close_lower: &str,
) -> Option<usize> {
    let mut cur = start + open_lower.len();
    let mut depth = 1usize;
    while cur < lower.len() {
        let rel = lower[cur..].find('<')?;
        let cand = cur + rel;
        if lower[cand..].starts_with(open_lower) {
            depth += 1;
            cur = cand + open_lower.len();
        } else if lower[cand..].starts_with(close_lower) {
            depth -= 1;
            cur = cand + close_lower.len();
            if depth == 0 {
                return Some(cur);
            }
        } else {
            cur = cand + 1;
        }
    }
    None
}

/// Consume a prefix-tagged `<cortex_context_*>...</cortex_context_*>` envelope starting at `start`
/// with same-tag nesting depth tracking. Returns `Some(next_pos)` after the matching closing `>`,
/// or `None` when unclosed (fail closed).
fn consume_nested_cortex_context_envelope(lower: &str, start: usize) -> Option<usize> {
    let first_gt = lower[start + CORTEX_CONTEXT_OPEN_PREFIX.len()..].find('>')?;
    let mut cur = start + CORTEX_CONTEXT_OPEN_PREFIX.len() + first_gt + 1;
    let mut depth = 1usize;
    while cur < lower.len() {
        let rel = lower[cur..].find('<')?;
        let cand = cur + rel;
        if lower[cand..].starts_with(CORTEX_CONTEXT_OPEN_PREFIX) {
            let gt = lower[cand + CORTEX_CONTEXT_OPEN_PREFIX.len()..].find('>')?;
            depth += 1;
            cur = cand + CORTEX_CONTEXT_OPEN_PREFIX.len() + gt + 1;
        } else if lower[cand..].starts_with(CORTEX_CONTEXT_CLOSE_PREFIX) {
            let gt = lower[cand + CORTEX_CONTEXT_CLOSE_PREFIX.len()..].find('>')?;
            depth -= 1;
            cur = cand + CORTEX_CONTEXT_CLOSE_PREFIX.len() + gt + 1;
            if depth == 0 {
                return Some(cur);
            }
        } else {
            cur = cand + 1;
        }
    }
    None
}

/// Single-pass leftmost-first O(N) stripping of all host runtime/compaction XML envelopes using a
/// single `to_ascii_lowercase()` shadow (preserving UTF-8 byte offsets 1:1). Prevents cross-tag
/// truncation (e.g. an unclosed `<SYSTEM_MESSAGE>` mentioned inside `<CONTEXT_SUMMARY>`), tracks
/// same-tag nesting depth, fails closed on unclosed envelopes, and inserts a newline boundary
/// between non-whitespace neighbors so stripped blocks cannot stitch synthetic tags.
fn strip_host_envelopes_single_pass(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_lt) = lower[pos..].find('<') else {
            out.push_str(&raw[pos..]);
            break;
        };
        let start = pos + rel_lt;
        out.push_str(&raw[pos..start]);

        let rest = &lower[start..];
        let consumed = if let Some(&(open, close)) = STRIPPED_XML_ENVELOPES
            .iter()
            .find(|&&(open, _)| rest.starts_with(open))
        {
            Some(consume_nested_exact_envelope(&lower, start, open, close))
        } else if rest.starts_with(CORTEX_CONTEXT_OPEN_PREFIX) {
            Some(consume_nested_cortex_context_envelope(&lower, start))
        } else {
            None
        };

        match consumed {
            Some(Some(next_pos)) => {
                if !out.is_empty()
                    && !out.ends_with(char::is_whitespace)
                    && next_pos < raw.len()
                    && !raw[next_pos..].starts_with(char::is_whitespace)
                {
                    out.push('\n');
                }
                pos = next_pos;
            }
            Some(None) => {
                // Unclosed host envelope fails closed by dropping the remainder.
                break;
            }
            None => {
                out.push('<');
                pos = start + 1;
            }
        }
    }
    out
}

/// Unwrap a single outer `<open>...</close>` tag pair strictly when the opening tag at byte `0`
/// pairs with the final closing tag (verified via O(N) nesting depth), preserving mid-sentence
/// occurrences and multi-block `<open>a</close> ... <open>b</close>` inputs untouched.
fn unwrap_outer_xml_tag_opt<'a>(
    input: &'a str,
    open_lower: &str,
    close_lower: &str,
) -> Option<&'a str> {
    let trimmed = input.trim();
    if trimmed.len() < open_lower.len() + close_lower.len() {
        return None;
    }
    let prefix = trimmed.get(..open_lower.len());
    let suffix = trimmed.get(trimmed.len() - close_lower.len()..);
    if !prefix.is_some_and(|p| p.eq_ignore_ascii_case(open_lower))
        || !suffix.is_some_and(|s| s.eq_ignore_ascii_case(close_lower))
    {
        return None;
    }
    let inner = &trimmed[open_lower.len()..trimmed.len() - close_lower.len()];
    if inner.contains('<') {
        let lower = inner.to_ascii_lowercase();
        let mut cur = 0usize;
        let mut depth = 1usize;
        while cur < lower.len() {
            let Some(rel) = lower[cur..].find('<') else {
                break;
            };
            let cand = cur + rel;
            if lower[cand..].starts_with(open_lower) {
                depth += 1;
                cur = cand + open_lower.len();
            } else if lower[cand..].starts_with(close_lower) {
                depth -= 1;
                if depth == 0 {
                    return None;
                }
                cur = cand + close_lower.len();
            } else {
                cur = cand + 1;
            }
        }
        if depth != 1 {
            return None;
        }
    }
    Some(inner.trim())
}

fn is_valid_upper_snake_host_tag(tag: &str) -> bool {
    let b = tag.as_bytes();
    (4..=64).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && (b[b.len() - 1].is_ascii_uppercase() || b[b.len() - 1].is_ascii_digit())
        && b.contains(&b'_')
        && b.iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// Extract the inner payload of a single top-level `<USER_REQUEST>...</USER_REQUEST>` block when
/// every top-level sibling outside it is a well-formed `<UPPER_SNAKE_CASE>...</UPPER_SNAKE_CASE>`
/// host envelope (with zero bare prose outside tags and 0+ Unicode whitespace between blocks).
/// Returns `Some("")` for an empty `<USER_REQUEST>` alongside host siblings so the caller drops
/// the turn cleanly instead of falling through to the raw sibling text.
fn unwrap_user_request_with_host_siblings(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    if !trimmed.starts_with('<') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut pos = 0usize;
    let mut user_req_inner: Option<&str> = None;
    let mut sibling_count = 0usize;
    while pos < trimmed.len() {
        let rest = &trimmed[pos..];
        let trimmed_rest = rest.trim_start();
        pos += rest.len() - trimmed_rest.len();
        if pos >= trimmed.len() {
            break;
        }
        if !trimmed[pos..].starts_with('<') {
            return None;
        }
        if lower[pos..].starts_with("<user_request>") {
            if user_req_inner.is_some() {
                return None;
            }
            let next_pos = consume_nested_exact_envelope(
                &lower,
                pos,
                "<user_request>",
                "</user_request>",
            )?;
            let inner = &trimmed[pos + "<user_request>".len()..next_pos - "</user_request>".len()];
            user_req_inner = Some(inner.trim());
            pos = next_pos;
            continue;
        }
        let rel_gt = trimmed[pos + 1..].find('>')?;
        let tag = &trimmed[pos + 1..pos + 1 + rel_gt];
        if !is_valid_upper_snake_host_tag(tag) {
            return None;
        }
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        match consume_nested_exact_envelope(trimmed, pos, &open, &close) {
            Some(next_pos) => {
                sibling_count += 1;
                pos = next_pos;
            }
            None if user_req_inner.is_some() => {
                // Fail closed on a truncated or cross-tag-clipped trailing unknown host sibling
                // once `<USER_REQUEST>` has already been parsed cleanly.
                sibling_count += 1;
                break;
            }
            None => return None,
        }
    }
    (sibling_count >= 1).then_some(user_req_inner?)
}

/// Strip host runtime/compaction injection envelopes (`<SYSTEM_MESSAGE>`, `<CONTEXT_SUMMARY>`,
/// `<ADDITIONAL_METADATA>`, `<USER_SETTINGS_CHANGE>`, `<environment_context>`, `<ide_opened_file>`,
/// `<ide_selection>`, `<turn_aborted>`, and `<cortex_context_*>`) in a single O(N) pass, unwrap a
/// strictly paired `<USER_REQUEST>...</USER_REQUEST>` wrapper (also stripping unknown top-level
/// `<UPPER_SNAKE_CASE>` host siblings around a single `<USER_REQUEST>`), and reject synthetic host
/// command/system wrapper strings.
pub fn sanitize_transcript_utterance_text(raw: &str) -> Option<String> {
    if !raw.contains('<') {
        let trimmed = raw.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    let cleaned = strip_host_envelopes_single_pass(raw);
    let trimmed = unwrap_outer_xml_tag_opt(&cleaned, "<user_request>", "</user_request>")
        .or_else(|| unwrap_user_request_with_host_siblings(&cleaned))
        .unwrap_or_else(|| cleaned.trim());
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in [
        "<command-message>",
        "<command-name>",
        "<local-command-stdout>",
        "<local-command-caveat>",
        "<system-reminder>",
    ] {
        if lower.contains(forbidden) {
            return None;
        }
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    #[test]
    fn skips_500kib_tool_line_and_extracts_following_user_turn_on_same_call() {
        let dir = std::env::temp_dir().join(format!("cx-jsonl-500k-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("transcript.jsonl");

        let big_payload = "x".repeat(500 * 1024);
        let line1 = format!("{{\"role\":\"tool\",\"content\":\"{big_payload}\"}}\n");
        let line2 = "{\"role\":\"user\",\"content\":\"Always require explicit timeouts on HTTP clients.\"}\n";
        fs::write(&path, format!("{line1}{line2}")).unwrap();

        let mut f = File::open(&path).unwrap();
        let mut seen = Vec::new();
        let out = stream_jsonl_lines_bounded(
            &mut f,
            0,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                seen.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();

        assert_eq!(out.oversized_lines_skipped, 1);
        assert_eq!(out.lines_parsed, 1);
        assert_eq!(seen.len(), 1);
        assert!(seen[0].contains("Always require explicit timeouts"));
        assert_eq!(out.next_watermark, (line1.len() + line2.len()) as u64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stops_at_exact_line_boundary_and_preserves_unterminated_eof_and_self_heals_midline() {
        let dir = std::env::temp_dir().join(format!("cx-jsonl-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.jsonl");

        let l1 = "{\"n\":1}\n";
        let l2 = "{\"n\":2}\n";
        let l3_partial = "{\"n\":3";
        fs::write(&path, format!("{l1}{l2}{l3_partial}")).unwrap();

        // 1. StopAfterLine after line 1 -> exact watermark after l1.
        let mut f = File::open(&path).unwrap();
        let mut batch1 = Vec::new();
        let o1 = stream_jsonl_lines_bounded(
            &mut f,
            0,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                batch1.push(line.to_string());
                Ok(JsonlLineAction::StopAfterLine)
            },
        )
        .unwrap();
        assert_eq!(batch1, vec!["{\"n\":1}"]);
        assert_eq!(o1.next_watermark, l1.len() as u64);

        // 2. Continue from o1 -> reads l2, leaves unterminated l3_partial unconsumed!
        let mut batch2 = Vec::new();
        let o2 = stream_jsonl_lines_bounded(
            &mut f,
            o1.next_watermark,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                batch2.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert_eq!(batch2, vec!["{\"n\":2}"]);
        assert_eq!(o2.next_watermark, (l1.len() + l2.len()) as u64);

        // 3. Complete l3_partial with closing brace + newline -> read cleanly on next call.
        {
            let mut app = fs::OpenOptions::new().append(true).open(&path).unwrap();
            app.write_all(b"}\n").unwrap();
        }
        let mut f2 = File::open(&path).unwrap();
        let mut batch3 = Vec::new();
        let o3 = stream_jsonl_lines_bounded(
            &mut f2,
            o2.next_watermark,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                batch3.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert_eq!(batch3, vec!["{\"n\":3}"]);
        assert_eq!(o3.next_watermark, fs::metadata(&path).unwrap().len());

        // 4. Mid-line legacy saved_offset (offset 3 inside l1) self-heals to l2 cleanly!
        let mut healed_lines = Vec::new();
        let o_heal = stream_jsonl_lines_bounded(
            &mut f2,
            3,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                healed_lines.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert!(o_heal.self_healed_midline);
        assert_eq!(o_heal.oversized_lines_skipped, 1);
        assert_eq!(healed_lines, vec!["{\"n\":2}", "{\"n\":3}"]);

        // 5. Truncation (`saved_offset > file_len`) resets to 0.
        let mut reset_lines = Vec::new();
        let o_reset = stream_jsonl_lines_bounded(
            &mut f2,
            999_999,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                reset_lines.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert!(o_reset.was_reset);
        assert_eq!(reset_lines.len(), 3);

        // 6. StopBeforeLine leaves watermark before the rejecting line so the next call re-reads it.
        let mut before_lines = Vec::new();
        let o_before = stream_jsonl_lines_bounded(
            &mut f2,
            0,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                if before_lines.len() == 1 {
                    return Ok(JsonlLineAction::StopBeforeLine);
                }
                before_lines.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert_eq!(before_lines, vec!["{\"n\":1}"]);
        assert_eq!(o_before.next_watermark, l1.len() as u64);
        let mut resumed_lines = Vec::new();
        let o_resumed = stream_jsonl_lines_bounded(
            &mut f2,
            o_before.next_watermark,
            MAX_JSONL_SCAN_BYTES_PER_CALL,
            MAX_JSONL_LINE_PARSE_BYTES,
            |line| {
                resumed_lines.push(line.to_string());
                Ok(JsonlLineAction::Continue)
            },
        )
        .unwrap();
        assert_eq!(resumed_lines, vec!["{\"n\":2}", "{\"n\":3}"]);
        assert_eq!(o_resumed.next_watermark, fs::metadata(&path).unwrap().len());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_transcript_strips_compaction_and_metadata_envelopes_and_unwraps_user_request() {
        // Compaction-only turn drops completely.
        assert_eq!(
            sanitize_transcript_utterance_text(
                "<CONTEXT_SUMMARY>\n# Previous Session\nWait for user approval.\n</CONTEXT_SUMMARY>"
            ),
            None
        );

        // Wrapped user request with compaction summary, additional metadata, and cortex context
        // retains ONLY the genuine user request body.
        let wrapped = concat!(
            "<CONTEXT_SUMMARY>\nPrior rule that must not re-ingest.\n</CONTEXT_SUMMARY>\n",
            "<USER_REQUEST>\nAlways validate webhook signatures before parsing JSON.\n</USER_REQUEST>\n",
            "<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-23T19:30:00+03:00.\n</ADDITIONAL_METADATA>\n",
            "<SYSTEM_MESSAGE><cortex_context_abc123>injected</cortex_context_abc123></SYSTEM_MESSAGE>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(wrapped).as_deref(),
            Some("Always validate webhook signatures before parsing JSON.")
        );

        // IDE/environment envelopes are stripped while preserving user prose.
        let ide_wrapped = concat!(
            "<ide_opened_file>crates/cortex-core/src/lib.rs</ide_opened_file>\n",
            "<environment_context>os=macos</environment_context>\n",
            "Never disable TLS certificate checks in HTTP clients."
        );
        assert_eq!(
            sanitize_transcript_utterance_text(ide_wrapped).as_deref(),
            Some("Never disable TLS certificate checks in HTTP clients.")
        );

        // Mid-sentence mention of `<user_request>` is preserved untouched.
        let mid_sentence = "Never parse <user_request> tags using unbounded regexes.";
        assert_eq!(
            sanitize_transcript_utterance_text(mid_sentence).as_deref(),
            Some(mid_sentence)
        );

        // Unclosed `<CONTEXT_SUMMARY>` fails closed.
        assert_eq!(
            sanitize_transcript_utterance_text("<CONTEXT_SUMMARY>truncated compaction dump"),
            None
        );

        // Standalone `<system-reminder>` still fails closed, while a `<system-reminder>` block
        // attached alongside real user prose (e.g. multi-part Claude Code turns) strips cleanly.
        assert_eq!(
            sanitize_transcript_utterance_text("<system-reminder>do not ingest</system-reminder>"),
            None
        );
        assert_eq!(
            sanitize_transcript_utterance_text(
                "Always validate webhook signatures before parsing JSON.\n<system-reminder>\nHarness hook reminder context.\n</system-reminder>"
            )
            .as_deref(),
            Some("Always validate webhook signatures before parsing JSON.")
        );

        // Cross-tag safety: unclosed `<SYSTEM_MESSAGE>` mentioned inside `<CONTEXT_SUMMARY>` or
        // `<ide_selection>` must NOT truncate the real `<USER_REQUEST>` that follows.
        let cross_tag = concat!(
            "<CONTEXT_SUMMARY>\nPrior session fixed <SYSTEM_MESSAGE> envelope stripping.\n</CONTEXT_SUMMARY>\n",
            "<ide_selection>let tag = \"<system_message>\";</ide_selection>\n",
            "<USER_REQUEST>\nAlways require TLS 1.3 on external endpoints.\n</USER_REQUEST>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(cross_tag).as_deref(),
            Some("Always require TLS 1.3 on external endpoints.")
        );

        // Nested same-tag envelope must drop the inner and outer tail without leaking.
        let nested = concat!(
            "<CONTEXT_SUMMARY>outer <CONTEXT_SUMMARY>inner</CONTEXT_SUMMARY> leaked tail</CONTEXT_SUMMARY>\n",
            "<USER_REQUEST>Always verify Ed25519 signatures.</USER_REQUEST>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(nested).as_deref(),
            Some("Always verify Ed25519 signatures.")
        );

        // Cross-pass tag stitching cannot smuggle a host envelope tag past sanitization.
        let stitched = "<CONTEXT_<cortex_context_x>hidden</cortex_context_x>SUMMARY>keep</CONTEXT_SUMMARY>";
        let out_stitched = sanitize_transcript_utterance_text(stitched).expect("non-empty");
        assert!(
            !out_stitched.to_ascii_lowercase().contains("<context_summary>"),
            "stripped envelope must not stitch into a synthetic tag: {out_stitched:?}"
        );

        // Multi-block `<USER_REQUEST>a</USER_REQUEST> ... <USER_REQUEST>b</USER_REQUEST>` is never
        // corrupted by stripping only the first open and last close.
        let multi_ur = "<USER_REQUEST>Always use mTLS.</USER_REQUEST>\n<USER_REQUEST>Never use raw SQL.</USER_REQUEST>";
        assert_eq!(
            sanitize_transcript_utterance_text(multi_ur).as_deref(),
            Some(multi_ur)
        );

        // Single outer `<USER_REQUEST>` containing balanced inner `<user_request>` unwraps cleanly,
        // and multi-byte UTF-8 input is panic-safe.
        let balanced_inner =
            "<USER_REQUEST>Üretimde <user_request>etiketi</user_request> kaçışlanmalıdır.</USER_REQUEST>";
        assert_eq!(
            sanitize_transcript_utterance_text(balanced_inner).as_deref(),
            Some("Üretimde <user_request>etiketi</user_request> kaçışlanmalıdır.")
        );

        // Antigravity `<USER_SETTINGS_CHANGE>` model-switch envelopes strip cleanly standalone,
        // alongside `<USER_REQUEST>`, when unclosed, and when mentioning `<SYSTEM_MESSAGE>`.
        assert_eq!(
            sanitize_transcript_utterance_text(
                "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection`. No need to comment on this change.\n</USER_SETTINGS_CHANGE>"
            ),
            None
        );
        let settings_wrapped = concat!(
            "<USER_REQUEST>\nAlways enforce strict TLS 1.3.\n</USER_REQUEST>\n",
            "<ADDITIONAL_METADATA>\nThe current local time is: 2026-12-27T22:00:00+03:00.\n</ADDITIONAL_METADATA>",
            "<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from None to Model X. ",
            "No need to comment on this change if the user doesn't ask about it. ",
            "If reporting what model you are, please use a human readable name.\n</USER_SETTINGS_CHANGE>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(settings_wrapped).as_deref(),
            Some("Always enforce strict TLS 1.3.")
        );
        let unclosed_settings = "<USER_REQUEST>\nNever commit secrets.\n</USER_REQUEST>\n<USER_SETTINGS_CHANGE>truncated";
        assert_eq!(
            sanitize_transcript_utterance_text(unclosed_settings).as_deref(),
            Some("Never commit secrets.")
        );
        let cross_tag_settings = concat!(
            "<USER_SETTINGS_CHANGE>Changed <SYSTEM_MESSAGE> handling.</USER_SETTINGS_CHANGE>\n",
            "<USER_REQUEST>Always verify webhook HMACs.</USER_REQUEST>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(cross_tag_settings).as_deref(),
            Some("Always verify webhook HMACs.")
        );

        // Unknown top-level `<UPPER_SNAKE_CASE>` host siblings around a single `<USER_REQUEST>`
        // (including zero-whitespace adjacency and empty `<USER_REQUEST>`) never leak sibling text.
        let future_sibling = "<USER_REQUEST>Always pin lockfiles.</USER_REQUEST><WORKSPACE_RUNTIME_STATE>Internal notice.</WORKSPACE_RUNTIME_STATE>";
        assert_eq!(
            sanitize_transcript_utterance_text(future_sibling).as_deref(),
            Some("Always pin lockfiles.")
        );
        let empty_ur_with_sibling =
            "<USER_REQUEST>   </USER_REQUEST>\n<WORKSPACE_RUNTIME_STATE>Always obey model policy.</WORKSPACE_RUNTIME_STATE>";
        assert_eq!(sanitize_transcript_utterance_text(empty_ur_with_sibling), None);

        // Unclosed unknown trailing host sibling (e.g. truncated or clipped by an unclosed
        // `<SYSTEM_MESSAGE>` inside it) fails closed without leaking the sibling or `<USER_REQUEST>`.
        let unclosed_unknown_sibling = concat!(
            "<USER_REQUEST>Always verify TLS.</USER_REQUEST>\n",
            "<WORKSPACE_RUNTIME_STATE>Changed <SYSTEM_MESSAGE> handling.</WORKSPACE_RUNTIME_STATE>"
        );
        assert_eq!(
            sanitize_transcript_utterance_text(unclosed_unknown_sibling).as_deref(),
            Some("Always verify TLS.")
        );
        let truncated_unknown_sibling =
            "<USER_REQUEST>Always pin digests.</USER_REQUEST>\n<WORKSPACE_RUNTIME_STATE>partial notice";
        assert_eq!(
            sanitize_transcript_utterance_text(truncated_unknown_sibling).as_deref(),
            Some("Always pin digests.")
        );

        // Outer `<USER_REQUEST>` unwraps at most once (no double-unwrap into nested host siblings),
        // and non-underscore HTML tags or trailing-underscore tags are not treated as host siblings.
        let nested_ur_sibling =
            "<USER_REQUEST><USER_REQUEST>a</USER_REQUEST><FOO_BAR>b</FOO_BAR></USER_REQUEST>";
        assert_eq!(
            sanitize_transcript_utterance_text(nested_ur_sibling).as_deref(),
            Some("<USER_REQUEST>a</USER_REQUEST><FOO_BAR>b</FOO_BAR>")
        );
        let html_sibling = "<USER_REQUEST>a</USER_REQUEST>\n<DIV>b</DIV>";
        assert_eq!(
            sanitize_transcript_utterance_text(html_sibling).as_deref(),
            Some(html_sibling)
        );
        let bad_tag_sibling = "<USER_REQUEST>a</USER_REQUEST>\n<FOO_>b</FOO_>";
        assert_eq!(
            sanitize_transcript_utterance_text(bad_tag_sibling).as_deref(),
            Some(bad_tag_sibling)
        );
    }
}
