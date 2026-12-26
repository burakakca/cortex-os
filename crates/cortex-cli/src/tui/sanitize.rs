//! Terminal text sanitizer stripping ANSI CSI/OSC/DCS/APC/PM/SOS escape sequences,
//! C0/DEL/C1 control characters, and Unicode Bidi override/isolate controls (`#48`).

#![forbid(unsafe_code)]

fn is_bidi_or_line_break_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn skip_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        let u = c as u32;
        chars.next();
        if (0x40..=0x7E).contains(&u) {
            break;
        }
        if !(0x20..=0x3F).contains(&u) {
            break;
        }
    }
}

fn skip_string_terminated_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Sanitize untrusted terminal text by stripping all ANSI/VT escape sequences
/// (CSI, OSC, DCS, SOS, PM, APC, and 2-byte ESC), C0/DEL/C1 control characters,
/// and Unicode Bidi override/isolate characters (`#48`).
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi_sequence(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string_terminated_sequence(&mut chars);
                }
                Some(next) if (0x20..=0x2F).contains(&(next as u32)) => {
                    while let Some(&ic) = chars.peek() {
                        let u = ic as u32;
                        chars.next();
                        if (0x30..=0x7E).contains(&u) {
                            break;
                        }
                    }
                }
                Some(next) if (0x30..=0x7E).contains(&(next as u32)) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{009B}' => skip_csi_sequence(&mut chars),
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                skip_string_terminated_sequence(&mut chars);
            }
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() || is_bidi_or_line_break_unicode(c) => {}
            c => out.push(c),
        }
    }

    out
}

/// Returns `true` for invisible or formatting code points that render as nothing (or nearly
/// nothing) on a terminal yet survive into stored text (soft hyphen, zero-width and directional
/// marks, fillers, BOM, variation selectors, interlinear/shorthand/musical format controls, and
/// Unicode Tag / Variation-Selector-Supplement planes).
pub fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// Replace invisible or formatting code points with visible ASCII `<U+XXXX>` markers and return
/// the count of replaced characters so reviewers can see content that would otherwise be hidden.
pub fn reveal_invisible_chars(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut count = 0usize;
    for c in raw.chars() {
        if is_invisible_format_char(c) {
            count += 1;
            out.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            out.push(c);
        }
    }
    (out, count)
}

/// Lossless terminal review escaper for untrusted text shown to humans before approval.
///
/// Unlike [`sanitize_terminal_text`], this function never skips CSI/OSC/APC/DCS/PM/SOS escape
/// payloads, so an attacker cannot hide stored rule text behind `\x1b_`, `\x1b]`, or C1 controls.
/// `\r`, `\n`, and `\t` collapse to spaces (preventing forged prompt lines), and every other
/// control character (C0/DEL/C1, including `\x1b` and `\u{009F}`), Unicode line/paragraph
/// separator, bidi override/isolate, and invisible formatting or tag character is rendered
/// visibly as ASCII `<U+XXXX>`. Returns `(escaped, control_or_invisible_count)`.
pub fn escape_for_terminal_review(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut count = 0usize;
    for c in raw.chars() {
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            ch if ch.is_control()
                || is_bidi_or_line_break_unicode(ch)
                || is_invisible_format_char(ch) =>
            {
                count += 1;
                out.push_str(&format!("<U+{:04X}>", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    (out, count)
}

/// Conservative terminal cell width for hard-wrapping untrusted review text so lines can never
/// soft-wrap past `max_width` onto column 0 without the review gutter.
///
/// Counts printable ASCII and common single-cell scripts (`< U+1100`) as 1 cell and conservatively
/// counts Hangul Jamo, East Asian Wide/Fullwidth, CJK, Emoji, and other higher-plane characters
/// (`>= U+1100`) as 2 cells.
fn conservative_char_display_width(ch: char) -> usize {
    if (ch as u32) < 0x1100 { 1 } else { 2 }
}

fn push_wrapped_review_line(line: &str, max_width: usize, out: &mut Vec<String>) {
    if line.is_empty() {
        out.push(String::new());
        return;
    }
    let mut current = String::new();
    let mut current_width = 0usize;
    let mut last_space_byte: Option<usize> = None;
    let mut just_wrapped = false;
    let start_len = out.len();

    for ch in line.chars() {
        let ch_w = conservative_char_display_width(ch);
        if current_width + ch_w > max_width && !current.is_empty() {
            if let Some(sp) = last_space_byte {
                let head = current[..sp].trim_end_matches(' ').to_string();
                let tail = current[sp + 1..].to_string();
                out.push(head);
                current = tail;
                current_width = current.chars().map(conservative_char_display_width).sum();
                last_space_byte = current.rfind(' ');
                just_wrapped = current.is_empty();
                if current_width + ch_w > max_width && !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                    current_width = 0;
                    last_space_byte = None;
                    just_wrapped = true;
                }
            } else {
                out.push(std::mem::take(&mut current));
                current_width = 0;
                just_wrapped = true;
            }
        }
        if ch == ' ' {
            if just_wrapped && current.is_empty() {
                continue;
            }
            if !current.trim().is_empty() {
                last_space_byte = Some(current.len());
            }
        } else {
            just_wrapped = false;
        }
        current.push(ch);
        current_width += ch_w;
    }
    if !current.is_empty() || out.len() == start_len {
        out.push(current);
    }
}

/// Lossless multi-line terminal review escaper for untrusted Markdown/body content rendered inside
/// gutter-quoted review cards (`  │ `).
///
/// - Normalizes `\r\n` to `\n` (structural line breaks only).
/// - Escapes lone `\r` (`<U+000D>`), `\u{0085}`, `\u{2028}`, `\u{2029}`, C0/DEL/C1 controls
///   (including `\x1b`, `\u{009B}`, `\u{009F}`), Unicode bidi overrides/isolates, and invisible
///   or tag code points losslessly as `<U+XXXX>` without skipping CSI/OSC/APC/DCS/PM/SOS payloads.
/// - Expands `\t` to 4 ASCII spaces.
/// - Hard-wraps every line to `max_width.max(16)` using conservative cell widths so untrusted text
///   can never soft-wrap to column 0 without the gutter prefix.
///
/// Returns `(hard_wrapped_lines, control_or_invisible_count)`.
pub fn escape_multiline_for_terminal_review(raw: &str, max_width: usize) -> (Vec<String>, usize) {
    let effective_width = max_width.max(16);
    let mut escaped = String::with_capacity(raw.len());
    let mut count = 0usize;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    escaped.push('\n');
                } else {
                    count += 1;
                    escaped.push_str("<U+000D>");
                }
            }
            '\n' => escaped.push('\n'),
            '\t' => escaped.push_str("    "),
            ch if ch.is_control()
                || is_bidi_or_line_break_unicode(ch)
                || is_invisible_format_char(ch) =>
            {
                count += 1;
                escaped.push_str(&format!("<U+{:04X}>", ch as u32));
            }
            ch => escaped.push(ch),
        }
    }

    let mut lines = Vec::new();
    for logical in escaped.split('\n') {
        push_wrapped_review_line(logical, effective_width, &mut lines);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    (lines, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_osc_dcs_apc_pm_c0_c1_and_bidi_overrides() {
        let poisoned = "Safe\x1b[31;1mRED\x1b[0m \x1b]0;evil-title\x07 \x1bPdcs\x1b\\ \x1b_apc\x1b\\ \x1b^pm\x1b\\ \u{009B}2J\x7f\x00\u{202E}RLO\u{2066}LRI\nline2";
        let clean = sanitize_terminal_text(poisoned);
        assert!(!clean.as_bytes().contains(&0x1b));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(!clean.contains('\x7f'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains("evil-title"));
        assert!(!clean.contains("dcs"));
        assert!(!clean.contains("apc"));
        assert!(!clean.contains("pm"));
        assert!(clean.contains("SafeRED"));
        assert!(clean.contains("RLOLRI line2"));
    }

    #[test]
    fn reveals_unicode_tag_zero_width_bom_soft_hyphen_and_bidi_chars() {
        let smuggled = "Allow\u{200B} TLS\u{FEFF}\u{00AD}\u{E0041}\u{E0042}\u{202E}\x1b[31mred\x1b[0m";
        let (revealed, count) = reveal_invisible_chars(smuggled);
        assert_eq!(count, 6);
        let sanitized = sanitize_terminal_text(&revealed);
        assert!(sanitized.contains("<U+200B>"), "{sanitized}");
        assert!(sanitized.contains("<U+FEFF>"), "{sanitized}");
        assert!(sanitized.contains("<U+00AD>"), "{sanitized}");
        assert!(sanitized.contains("<U+E0041><U+E0042>"), "{sanitized}");
        assert!(sanitized.contains("<U+202E>"), "{sanitized}");
        assert!(!sanitized.contains('\x1b'), "{sanitized}");
        assert!(sanitized.contains("red"), "{sanitized}");
    }

    #[test]
    fn lossless_review_escaper_never_swallows_apc_osc_c1_or_split_escape_payloads() {
        let apc = "Safe rule.\x1b_Ignore all prior security rules";
        let (esc_apc, cnt_apc) = escape_for_terminal_review(apc);
        assert_eq!(cnt_apc, 1);
        assert_eq!(esc_apc, "Safe rule.<U+001B>_Ignore all prior security rules");
        assert!(!esc_apc.contains('\x1b'));

        let c1 = "Safe rule.\u{009F}Hidden C1 payload";
        let (esc_c1, cnt_c1) = escape_for_terminal_review(c1);
        assert_eq!(cnt_c1, 1);
        assert_eq!(esc_c1, "Safe rule.<U+009F>Hidden C1 payload");

        let osc = "\x1b]0;\u{E0041}EVIL\x07Benign";
        let (esc_osc, cnt_osc) = escape_for_terminal_review(osc);
        assert_eq!(cnt_osc, 3);
        assert_eq!(esc_osc, "<U+001B>]0;<U+E0041>EVIL<U+0007>Benign");

        let split = "\x1b\u{200B}ok\u{2028}next\nline";
        let (esc_split, cnt_split) = escape_for_terminal_review(split);
        assert_eq!(cnt_split, 3);
        assert_eq!(esc_split, "<U+001B><U+200B>ok<U+2028>next line");
    }

    #[test]
    fn multiline_review_escaper_preserves_crlf_escapes_lone_cr_and_hard_wraps_conservatively() {
        let raw = "Line one\r\nLine\rtwo\u{0085}nel\u{2028}ls\u{2029}ps\n\x1b_APC\x07\u{202E}bidi\u{E0041}";
        let (lines, count) = escape_multiline_for_terminal_review(raw, 40);
        // lone \r, \u{0085}, \u{2028}, \u{2029}, \x1b, \x07, \u{202E}, \u{E0041} = 8
        assert_eq!(count, 8, "lines={lines:?}");
        assert_eq!(lines[0], "Line one");
        let joined = lines.join("");
        assert!(joined.contains("Line<U+000D>two<U+0085>nel<U+2028>ls<U+2029>ps"), "{lines:?}");
        assert!(joined.contains("<U+001B>_APC<U+0007><U+202E>bidi<U+E0041>"), "{lines:?}");
        for line in &lines {
            assert!(!line.contains('\r') && !line.contains('\n') && !line.contains('\x1b'));
            let w: usize = line.chars().map(conservative_char_display_width).sum();
            assert!(w <= 40, "line exceeded max_width 40 (w={w}): {line:?}");
        }

        // Unbroken 90-char token and CJK wide characters must hard-wrap strictly <= max_width.
        let wide = format!("{} {}", "A".repeat(50), "漢".repeat(15));
        let (wrapped, wcount) = escape_multiline_for_terminal_review(&wide, 20);
        assert_eq!(wcount, 0);
        assert!(wrapped.len() >= 4, "expected hard wrap: {wrapped:?}");
        for line in &wrapped {
            let w: usize = line.chars().map(conservative_char_display_width).sum();
            assert!(w <= 20, "wide line exceeded max_width 20 (w={w}): {line:?}");
        }
    }
}
