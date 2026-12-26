//! Shared terminal presentation, ANSI styling, and harness JSON formatting utilities.
//!
//! Presentation behavior adapts to `stdout.is_terminal()`, `NO_COLOR`, `TERM`, `CORTEX_UI_FORMAT`,
//! and `CLICOLOR_FORCE`. Visual-chrome settings never alter terminal control-character escaping,
//! warning banners, exit codes, `local_only` redaction, or ANSI-free `--json` serialization.

#![forbid(unsafe_code)]

pub mod json;
pub mod layout;
pub mod review_card;

pub use json::{
    build_cli_json_error_value, emit_cli_error, emit_cli_json_error,
    emit_cli_json_error_with_fields, format_json_for_mode, format_json_stdout, print_json,
};
pub use layout::{render_aligned_table, visible_len, wrap_prose};
pub use review_card::{
    REVIEW_CLOSING_FENCE, REVIEW_DEFAULT_TERMINAL_COLS, REVIEW_GUTTER, ReviewCard,
    build_simple_review_card, query_tty_review_width, review_content_width,
};

use std::io::{self, IsTerminal};

const DEFAULT_WIDTH: usize = 80;
const MIN_WIDTH: usize = 40;
const MAX_WIDTH: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiFormatOverride {
    Auto,
    Rich,
    Plain,
}

impl UiFormatOverride {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("plain") => Self::Plain,
            Some("rich") => Self::Rich,
            _ => Self::Auto,
        }
    }
}

/// Resolved terminal presentation capabilities for standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputMode {
    pub is_tty: bool,
    pub color: bool,
    pub rich: bool,
    pub width: usize,
}

/// Semantic status indicator rendered as a Unicode glyph in rich mode or ASCII tag in plain mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    Ok,
    Warn,
    Fail,
    Skipped,
}

impl OutputMode {
    /// Detect presentation mode from live `stdout` TTY state and process environment variables.
    pub fn detect_stdout() -> Self {
        let is_tty = io::stdout().is_terminal();
        let width = if is_tty {
            let (cols, _) = crate::tui::term::query_terminal_size(libc::STDOUT_FILENO);
            usize::from(cols)
        } else {
            DEFAULT_WIDTH
        };
        let no_color = std::env::var("NO_COLOR").ok();
        let term = std::env::var("TERM").ok();
        let ui_format = std::env::var("CORTEX_UI_FORMAT").ok();
        let clicolor_force = std::env::var("CLICOLOR_FORCE").ok();
        Self::detect_from(
            is_tty,
            width,
            no_color.as_deref(),
            term.as_deref(),
            ui_format.as_deref(),
            clicolor_force.as_deref(),
        )
    }

    /// Pure presentation resolver for deterministic testing.
    ///
    /// Precedence for ANSI color:
    /// `NO_COLOR` (non-empty) > `TERM=dumb` > `CORTEX_UI_FORMAT=plain` > `CORTEX_UI_FORMAT=rich`
    /// > `CLICOLOR_FORCE` (non-empty and `!= "0"`) > `is_tty`.
    pub fn detect_from(
        is_tty: bool,
        raw_width: usize,
        no_color: Option<&str>,
        term: Option<&str>,
        ui_format: Option<&str>,
        clicolor_force: Option<&str>,
    ) -> Self {
        let override_fmt = UiFormatOverride::parse(ui_format);
        let no_color_active = no_color.is_some_and(|v| !v.is_empty());
        let dumb_term = term.is_some_and(|v| v.trim().eq_ignore_ascii_case("dumb"));
        let force_color = clicolor_force
            .map(str::trim)
            .is_some_and(|v| !v.is_empty() && v != "0");
        let rich = match override_fmt {
            UiFormatOverride::Plain => false,
            UiFormatOverride::Rich => true,
            UiFormatOverride::Auto => is_tty && !dumb_term,
        };

        let color = if no_color_active || dumb_term || override_fmt == UiFormatOverride::Plain {
            false
        } else if override_fmt == UiFormatOverride::Rich || force_color {
            true
        } else {
            is_tty
        };

        let width = if raw_width == 0 {
            DEFAULT_WIDTH
        } else {
            raw_width.clamp(MIN_WIDTH, MAX_WIDTH)
        };

        Self {
            is_tty,
            color,
            rich,
            width,
        }
    }

    /// Plain non-TTY mode with ANSI colors disabled.
    pub const fn plain() -> Self {
        Self {
            is_tty: false,
            color: false,
            rich: false,
            width: DEFAULT_WIDTH,
        }
    }

    /// Pretty-print `--json` strictly on interactive terminals unless `CORTEX_UI_FORMAT=plain`.
    /// Piped/non-TTY streams always receive compact single-line JSON.
    pub const fn pretty_json(&self) -> bool {
        self.is_tty && self.rich
    }

    fn wrap_sgr(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.wrap_sgr("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.wrap_sgr("2", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.wrap_sgr("32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.wrap_sgr("33", text)
    }

    pub fn red(&self, text: &str) -> String {
        self.wrap_sgr("31", text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.wrap_sgr("36", text)
    }

    /// Render a status badge suited for TTY (`✓`, `!`, `✗`, `⊘`) or plain pipes (`[OK]`, etc.).
    pub fn badge(&self, badge: Badge) -> String {
        match (badge, self.rich) {
            (Badge::Ok, true) => self.green("✓"),
            (Badge::Ok, false) => self.green("[OK]"),
            (Badge::Warn, true) => self.yellow("!"),
            (Badge::Warn, false) => self.yellow("[WARN]"),
            (Badge::Fail, true) => self.red("✗"),
            (Badge::Fail, false) => self.red("[FAIL]"),
            (Badge::Skipped, true) => self.dim("⊘"),
            (Badge::Skipped, false) => self.dim("[SKIP]"),
        }
    }

    /// Render a section heading without emitting ANSI escapes when colors are disabled.
    pub fn section_header(&self, title: &str) -> String {
        self.wrap_sgr("1;36", title)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_mode_env_precedence_is_deterministic() {
        let pipe = OutputMode::detect_from(false, 120, None, None, None, None);
        assert!(!pipe.is_tty && !pipe.color && !pipe.rich && !pipe.pretty_json());

        let tty = OutputMode::detect_from(true, 100, None, Some("xterm-256color"), None, None);
        assert!(tty.is_tty && tty.color && tty.rich && tty.pretty_json());
        assert_eq!(tty.width, 100);

        let no_color = OutputMode::detect_from(true, 100, Some("1"), None, Some("rich"), Some("1"));
        assert!(!no_color.color, "non-empty NO_COLOR must disable ANSI color");
        assert!(no_color.rich);

        let empty_no_color = OutputMode::detect_from(true, 100, Some(""), None, None, None);
        assert!(empty_no_color.color, "empty NO_COLOR must not disable color");

        let dumb = OutputMode::detect_from(true, 100, None, Some("dumb"), Some("rich"), Some("1"));
        assert!(!dumb.color, "TERM=dumb must disable ANSI color");
        let dumb_auto = OutputMode::detect_from(true, 100, None, Some("dumb"), None, None);
        assert!(
            !dumb_auto.color && !dumb_auto.rich && !dumb_auto.pretty_json(),
            "TERM=dumb under auto format must disable color, rich glyphs, and pretty JSON"
        );

        let plain_override =
            OutputMode::detect_from(true, 100, None, None, Some("plain"), Some("1"));
        assert!(!plain_override.rich && !plain_override.color && !plain_override.pretty_json());

        let rich_on_pipe = OutputMode::detect_from(false, 100, None, None, Some("rich"), None);
        assert!(rich_on_pipe.rich && rich_on_pipe.color);
        assert!(
            !rich_on_pipe.pretty_json(),
            "piped JSON must remain compact even when CORTEX_UI_FORMAT=rich"
        );

        let forced_color = OutputMode::detect_from(false, 0, None, None, None, Some("1"));
        assert!(forced_color.color && !forced_color.rich && !forced_color.pretty_json());
        assert_eq!(forced_color.width, DEFAULT_WIDTH);

        let forced_zero = OutputMode::detect_from(false, 20, None, None, None, Some("0"));
        assert!(!forced_zero.color);
        assert_eq!(forced_zero.width, MIN_WIDTH);
    }

    #[test]
    fn badges_and_styles_respect_color_and_rich_flags() {
        let plain = OutputMode::plain();
        assert_eq!(plain.badge(Badge::Ok), "[OK]");
        assert_eq!(plain.badge(Badge::Warn), "[WARN]");
        assert_eq!(plain.badge(Badge::Fail), "[FAIL]");
        assert_eq!(plain.badge(Badge::Skipped), "[SKIP]");
        assert!(!plain.red("err").contains('\x1b'));

        let rich_no_color = OutputMode::detect_from(true, 80, Some("1"), None, None, None);
        assert_eq!(rich_no_color.badge(Badge::Ok), "✓");
        assert!(!rich_no_color.badge(Badge::Fail).contains('\x1b'));

        let rich_color = OutputMode::detect_from(true, 80, None, None, None, None);
        assert!(rich_color.badge(Badge::Ok).contains('\x1b'));
        assert!(rich_color.badge(Badge::Ok).contains('✓'));
        assert_eq!(rich_color.section_header("Title"), "\x1b[1;36mTitle\x1b[0m");
        assert_eq!(plain.section_header("Title"), "Title");
    }
}
