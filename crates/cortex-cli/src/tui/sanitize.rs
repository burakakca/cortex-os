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
}
