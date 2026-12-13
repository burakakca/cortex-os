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

/// Linear-time O(N) stripping of exact `<open>...</close>` blocks using a single lowercase shadow
/// copy (`to_ascii_lowercase` preserves UTF-8 byte lengths 1:1). Unclosed blocks fail closed by
/// dropping the remainder.
fn strip_xml_envelope_blocks_linear(input: &str, open_lower: &str, close_lower: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_start) = lower[pos..].find(open_lower) else {
            out.push_str(&input[pos..]);
            break;
        };
        let start = pos + rel_start;
        out.push_str(&input[pos..start]);
        let after_open = start + open_lower.len();
        if let Some(close_rel) = lower[after_open..].find(close_lower) {
            pos = after_open + close_rel + close_lower.len();
        } else {
            break;
        }
    }
    out
}

/// Linear-time O(N) stripping of prefix-tagged blocks like `<cortex_context_<nonce>>...</cortex_context_<nonce>>`.
/// Unclosed blocks fail closed by dropping the remainder.
fn strip_prefix_tagged_blocks_linear(
    input: &str,
    open_prefix_lower: &str,
    close_prefix_lower: &str,
) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_start) = lower[pos..].find(open_prefix_lower) else {
            out.push_str(&input[pos..]);
            break;
        };
        let start = pos + rel_start;
        out.push_str(&input[pos..start]);
        let after_open = start + open_prefix_lower.len();
        if let Some(close_rel) = lower[after_open..].find(close_prefix_lower) {
            let after_close_prefix = after_open + close_rel + close_prefix_lower.len();
            if let Some(gt_rel) = input[after_close_prefix..].find('>') {
                pos = after_close_prefix + gt_rel + 1;
                continue;
            }
        }
        break;
    }
    out
}

/// Strip host `<SYSTEM_MESSAGE>` and `<cortex_context_*>` injection envelopes in linear O(N) time
/// and reject synthetic host command/system wrapper strings.
pub fn sanitize_transcript_utterance_text(raw: &str) -> Option<String> {
    let cleaned = strip_xml_envelope_blocks_linear(raw, "<system_message>", "</system_message>");
    let cleaned =
        strip_prefix_tagged_blocks_linear(&cleaned, "<cortex_context_", "</cortex_context_");
    let trimmed = cleaned.trim();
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
}
