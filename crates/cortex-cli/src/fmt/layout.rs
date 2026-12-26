//! ANSI-aware table alignment and prose word-wrapping helpers for CLI output.

#![forbid(unsafe_code)]

use super::OutputMode;
use std::fmt::Write as _;

/// Count visible characters in `s`, skipping ANSI CSI (`\x1b[...`) and OSC (`\x1b]...`) sequences.
pub fn visible_len(s: &str) -> usize {
    let mut count = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek() {
                Some(&'[') => {
                    let _ = chars.next();
                    for seq_ch in chars.by_ref() {
                        if ('@'..='~').contains(&seq_ch) {
                            break;
                        }
                    }
                    continue;
                }
                Some(&']') => {
                    let _ = chars.next();
                    while let Some(seq_ch) = chars.next() {
                        if seq_ch == '\x07' {
                            break;
                        }
                        if seq_ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }
        count += 1;
    }
    count
}

/// Render an aligned multi-column table with ANSI-aware column padding.
pub fn render_aligned_table(headers: &[&str], rows: &[Vec<String>], mode: &OutputMode) -> String {
    let col_count = headers
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if col_count == 0 {
        return String::new();
    }

    let mut widths = vec![0usize; col_count];
    for (idx, h) in headers.iter().enumerate() {
        widths[idx] = widths[idx].max(visible_len(h));
    }
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(visible_len(cell));
        }
    }

    let mut out = String::new();
    if !headers.is_empty() {
        for (idx, h) in headers.iter().enumerate() {
            let styled = mode.bold(h);
            if idx + 1 < headers.len() {
                let pad = widths[idx].saturating_sub(visible_len(h));
                let _ = write!(out, "{styled}{}  ", " ".repeat(pad));
            } else {
                out.push_str(&styled);
            }
        }
        out.push('\n');
    }

    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            out.push_str(cell);
            if idx + 1 < row.len() {
                let pad = widths[idx].saturating_sub(visible_len(cell));
                out.push_str(&" ".repeat(pad + 2));
            }
        }
        out.push('\n');
    }
    out
}

/// Word-wrap `text` into lines constrained to `width` columns with `indent` prepended to every line.
pub fn wrap_prose(text: &str, width: usize, indent: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let indent_len = visible_len(indent);
    let content_width = width.saturating_sub(indent_len).max(1);
    let mut lines = Vec::new();
    for para in text.split('\n') {
        if para.trim().is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut cur = String::new();
        let mut cur_len = 0usize;
        for word in para.split_whitespace() {
            let word_len = visible_len(word);
            if cur.is_empty() {
                cur.push_str(word);
                cur_len = word_len;
            } else if cur_len + 1 + word_len <= content_width {
                cur.push(' ');
                cur.push_str(word);
                cur_len += 1 + word_len;
            } else {
                lines.push(format!("{indent}{cur}"));
                cur.clear();
                cur.push_str(word);
                cur_len = word_len;
            }
        }
        if !cur.is_empty() {
            lines.push(format!("{indent}{cur}"));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_len_ignores_ansi_sgr_and_osc_sequences() {
        let mode = OutputMode::detect_from(true, 80, None, None, None, None);
        let colored = mode.green("PASS");
        assert_eq!(visible_len(&colored), 4);
        assert_eq!(visible_len("plain"), 5);
        assert_eq!(visible_len("\x1b]8;;https://example.com\x07link\x1b]8;;\x07"), 4);
        assert_eq!(visible_len("\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"), 4);
    }

    #[test]
    fn aligned_table_pads_ansi_cells_by_visible_width() {
        let mode = OutputMode::detect_from(true, 80, None, None, None, None);
        let rows = vec![
            vec!["DOC-01".to_string(), mode.green("ok"), "ready".to_string()],
            vec!["DOC-10".to_string(), mode.yellow("warn"), "drift".to_string()],
        ];
        let table = render_aligned_table(&["ID", "STATUS", "DETAIL"], &rows, &mode);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(visible_len(lines[1]), visible_len("DOC-01  ok      ready"));
        assert_eq!(visible_len(lines[2]), visible_len("DOC-10  warn    drift"));

        // Fewer headers than columns must not emit trailing spaces on the header line.
        let ragged = render_aligned_table(&["ID"], &rows, &OutputMode::plain());
        assert_eq!(ragged.lines().next(), Some("ID"));
    }

    #[test]
    fn wrap_prose_respects_width_indent_and_blank_paragraphs() {
        assert!(wrap_prose("", 40, "  ").is_empty());
        let wrapped = wrap_prose("one two three four five six", 20, "  ");
        assert!(wrapped.len() >= 2);
        for line in &wrapped {
            assert!(line.starts_with("  "));
            assert!(visible_len(line) <= 20);
        }
        let paras = wrap_prose("alpha\n\nbeta", 40, "  ");
        assert_eq!(paras, vec!["  alpha", "", "  beta"]);
    }
}
