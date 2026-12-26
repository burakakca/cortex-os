//! Human `/dev/tty` 4-digit CSPRNG PIN presence challenge (`GAP-02`, `D2`, `SelfCorroborationForbidden`).
//!
//! Enforces physical controlling-terminal (`O_RDWR | O_NOFOLLOW` character device `/dev/tty`)
//! verification for all mutating local governance gates (`cortex approve`, `cortex decide`,
//! `cortex reject`, `cortex calibrate`, `cortex adr`), unconditionally failing closed (`EXIT 78`)
//! when `CORTEX_ORIGIN_TRACE_ID` is non-empty or `/dev/tty` is unavailable.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_cortex_db_path_no_create;
use crate::fmt::{ReviewCard, query_tty_review_width};
use crate::ipc::constant_time_eq;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

pub const TTY_PIN_VERIFIED_CHANNEL: &str = "tty_pin_verified";
const MAX_PIN_LINE_KEPT_BYTES: usize = 64;
const MAX_PIN_LINE_DRAIN_BYTES: usize = 64 * 1024;
const MAX_IN_PROCESS_FULL_VIEWS: usize = 3;
const MAX_PIN_RETRY_ATTEMPTS: usize = 2;

/// Outcome of reading a single bounded line from `/dev/tty`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoundedTtyLine {
    /// Complete line fitting within `max_kept_bytes` (excluding trailing `\r`/`\n`).
    Line(String),
    /// Input exceeded `max_kept_bytes` (or exceeded the 64 KiB drain cap without `\n`).
    /// Must NEVER match a PIN, `[f]` command, or verbatim target path via prefix truncation.
    Overlong { drained_to_nl: bool },
    /// End of stream (`0` bytes read).
    Eof,
}

/// Read a single line from `/dev/tty`, retaining up to `max_kept_bytes` and draining any
/// remaining bytes up to `\n` (bounded to 64 KiB) so oversized input cannot spill into a
/// subsequent prompt or match via prefix truncation.
pub(crate) fn read_bounded_tty_line<R: BufRead>(
    reader: &mut R,
    max_kept_bytes: usize,
) -> io::Result<BoundedTtyLine> {
    let mut kept = Vec::new();
    let mut saw_any = false;
    let mut saw_newline = false;
    let mut overflowed = false;
    let mut total_read = 0usize;

    while total_read < MAX_PIN_LINE_DRAIN_BYTES {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        saw_any = true;
        let nl_pos = buf.iter().position(|&b| b == b'\n');
        let (take_len, content_len) = match nl_pos {
            Some(pos) => (pos + 1, pos),
            None => {
                let n = buf.len().min(MAX_PIN_LINE_DRAIN_BYTES - total_read);
                (n, n)
            }
        };
        let payload = &buf[..content_len];
        if !overflowed {
            let remaining_cap = max_kept_bytes.saturating_sub(kept.len());
            if payload.len() <= remaining_cap {
                kept.extend_from_slice(payload);
            } else {
                overflowed = true;
            }
        }
        reader.consume(take_len);
        total_read += take_len;
        if nl_pos.is_some() {
            saw_newline = true;
            break;
        }
    }

    if !saw_any {
        return Ok(BoundedTtyLine::Eof);
    }
    if overflowed || (!saw_newline && total_read >= MAX_PIN_LINE_DRAIN_BYTES) {
        return Ok(BoundedTtyLine::Overlong {
            drained_to_nl: saw_newline,
        });
    }
    Ok(BoundedTtyLine::Line(
        String::from_utf8_lossy(&kept).into_owned(),
    ))
}

#[cfg(test)]
fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let p_comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let pre_comps: Vec<String> = prefix
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    !pre_comps.is_empty()
        && p_comps.len() >= pre_comps.len()
        && p_comps[..pre_comps.len()] == pre_comps[..]
}

/// Test-only helper returning `true` ONLY when `db_path` resolves inside `/tmp`, `/private/tmp`,
/// or `std::env::temp_dir()` AND never inside `$HOME/.cortex` (case-insensitive for APFS `NV-2`).
#[cfg(test)]
pub fn is_ephemeral_temp_db_path(db_path: &Path, home_dir_opt: Option<&Path>) -> bool {
    let Some(resolved) = crate::commands::common::resolve_canonical_preserving_tail(db_path) else {
        return false;
    };
    if let Some(home) = home_dir_opt.filter(|h| !h.as_os_str().is_empty()) {
        let raw_cortex = home.join(".cortex");
        if path_starts_with_ci(db_path, &raw_cortex) || path_starts_with_ci(&resolved, &raw_cortex) {
            return false;
        }
        if let Ok(canon_home) = fs::canonicalize(home) {
            let canon_cortex = canon_home.join(".cortex");
            if path_starts_with_ci(db_path, &canon_cortex)
                || path_starts_with_ci(&resolved, &canon_cortex)
            {
                return false;
            }
        }
    }
    let sys_tmp = std::env::temp_dir();
    let mut allowed = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/var/folders"),
        PathBuf::from("/private/var/folders"),
        sys_tmp.clone(),
    ];
    if let Ok(canon_tmp) = fs::canonicalize(&sys_tmp) {
        allowed.push(canon_tmp);
    }
    allowed
        .iter()
        .any(|r| !r.as_os_str().is_empty() && resolved.starts_with(r))
}

/// Generate an unbiased 4-digit CSPRNG PIN (`0000..=9999`) from `/dev/urandom`.
pub fn generate_csprng_4digit_pin() -> io::Result<String> {
    let mut urandom = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")?;
    const UNBIASED_LIMIT: u32 = u32::MAX - (u32::MAX % 10_000);
    let mut buf = [0u8; 4];
    loop {
        urandom.read_exact(&mut buf)?;
        let val = u32::from_le_bytes(buf);
        if val < UNBIASED_LIMIT {
            return Ok(format!("{:04}", val % 10_000));
        }
    }
}

pub fn verify_tty_pin_exchange<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    target_summary: &str,
    expected_pin: &str,
) -> Result<String, String> {
    verify_tty_pin_exchange_with_context(
        reader,
        writer,
        action_label,
        target_summary,
        &[],
        expected_pin,
    )
}

/// Same as [`verify_tty_pin_exchange`], first writing caller-supplied review `context_lines` to the
/// terminal so the human sees the evidence before confirming. Callers must pass lines already
/// sanitized for terminal display; each line is written verbatim followed by `\n`.
pub fn verify_tty_pin_exchange_with_context<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    target_summary: &str,
    context_lines: &[String],
    expected_pin: &str,
) -> Result<String, String> {
    verify_tty_pin_exchange_interactive(
        reader,
        writer,
        action_label,
        target_summary,
        context_lines,
        &[],
        expected_pin,
        false,
        || Ok(expected_pin.to_string()),
    )
}

/// Interactive `/dev/tty` 4-digit PIN exchange supporting:
/// - In-process `[f]` full-body expansion directly on `/dev/tty` (never spawning `$PAGER`/`less`),
///   generating a fresh CSPRNG PIN after viewing.
/// - Draining lines `> 64` bytes to `\n` so paste overflow never leaks into subsequent prompts.
/// - Immediate abort on empty Enter or EOF (zero retries).
/// - Optional single retry (`allow_retry = true`) with a fresh CSPRNG PIN on wrong PIN input.
#[allow(clippy::too_many_arguments)]
pub fn verify_tty_pin_exchange_interactive<R: BufRead, W: Write, F: FnMut() -> Result<String, String>>(
    reader: &mut R,
    writer: &mut W,
    action_label: &str,
    target_summary: &str,
    context_lines: &[String],
    full_body_lines: &[String],
    initial_pin: &str,
    allow_retry: bool,
    mut next_pin: F,
) -> Result<String, String> {
    for line in context_lines {
        writeln!(writer, "{line}")
            .map_err(|e| format!("failed writing review context to /dev/tty: {e}"))?;
    }
    if !full_body_lines.is_empty() {
        writeln!(
            writer,
            "  (Enter 'f' to view full untrusted content in-process, or enter the 4-digit PIN directly)"
        )
        .map_err(|e| format!("failed writing viewer hint to /dev/tty: {e}"))?;
    }

    let max_attempts = if allow_retry { MAX_PIN_RETRY_ATTEMPTS } else { 1 };
    let mut current_pin = initial_pin.to_string();
    let mut views_used = 0usize;
    let mut attempts = 0usize;

    loop {
        if attempts == 0 && views_used == 0 {
            write!(
                writer,
                "[CORTEX-OS HITL /dev/tty Gate] Action: {action_label}\nTarget: {target_summary}\nEnter 4-digit PIN [{current_pin}] to confirm human presence: "
            )
        } else {
            write!(
                writer,
                "Enter 4-digit PIN [{current_pin}] to confirm human presence: "
            )
        }
        .and_then(|()| writer.flush())
        .map_err(|e| format!("failed writing challenge to /dev/tty: {e}"))?;

        let line = match read_bounded_tty_line(reader, MAX_PIN_LINE_KEPT_BYTES)
            .map_err(|e| format!("failed reading PIN from /dev/tty: {e}"))?
        {
            BoundedTtyLine::Eof => {
                return Err(
                    "human `/dev/tty` 4-digit PIN verification failed (mismatch or aborted)"
                        .to_string(),
                );
            }
            BoundedTtyLine::Overlong {
                drained_to_nl: false,
            } => {
                return Err(
                    "human `/dev/tty` 4-digit PIN verification failed (oversized input aborted)"
                        .to_string(),
                );
            }
            BoundedTtyLine::Overlong {
                drained_to_nl: true,
            } => None,
            BoundedTtyLine::Line(s) => Some(s),
        };
        if let Some(ref raw_line) = line {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                return Err(
                    "human `/dev/tty` 4-digit PIN verification failed (mismatch or aborted)"
                        .to_string(),
                );
            }
            if trimmed.eq_ignore_ascii_case("f") && !full_body_lines.is_empty() {
                if views_used < MAX_IN_PROCESS_FULL_VIEWS {
                    views_used += 1;
                    for fline in full_body_lines {
                        writeln!(writer, "{fline}").map_err(|e| {
                            format!("failed writing full review body to /dev/tty: {e}")
                        })?;
                    }
                    current_pin = next_pin()?;
                } else {
                    writeln!(
                        writer,
                        "  In-process full view limit reached ({MAX_IN_PROCESS_FULL_VIEWS}); enter the 4-digit PIN or press Enter to abort."
                    )
                    .map_err(|e| format!("failed writing view-limit notice to /dev/tty: {e}"))?;
                }
                continue;
            }
            if constant_time_eq(trimmed.as_bytes(), current_pin.as_bytes()) {
                return Ok(TTY_PIN_VERIFIED_CHANNEL.to_string());
            }
        }
        attempts += 1;
        if attempts < max_attempts {
            writeln!(
                writer,
                "  PIN mismatch — try again with a fresh PIN (press Enter on an empty line to abort)."
            )
            .map_err(|e| format!("failed writing retry notice to /dev/tty: {e}"))?;
            current_pin = next_pin()?;
            continue;
        }
        return Err("human `/dev/tty` 4-digit PIN verification failed (mismatch or aborted)".to_string());
    }
}

/// Open the controlling terminal `/dev/tty` (`O_RDWR | O_NOFOLLOW`) and require a character device.
pub(crate) fn open_controlling_tty(action_label: &str) -> Result<File, String> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                "POLICY_TAMPER_DETECTED: `/dev/tty` is a symlink".to_string()
            } else {
                format!(
                    "controlling terminal `/dev/tty` unavailable ({e}); run `{action_label}` directly from an interactive human terminal"
                )
            }
        })?;
    if !tty
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    Ok(tty)
}

fn run_pin_exchange_on_tty(
    tty: &mut File,
    action_label: &str,
    target_summary: &str,
    context_lines: &[String],
    full_body_lines: &[String],
) -> Result<String, String> {
    let mut reader = BufReader::new(
        tty.try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    verify_tty_pin_exchange_interactive(
        &mut reader,
        tty,
        action_label,
        target_summary,
        context_lines,
        full_body_lines,
        &pin,
        true,
        || {
            generate_csprng_4digit_pin()
                .map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))
        },
    )
}

/// Verify interactive human presence strictly on controlling `/dev/tty` (`O_RDWR | O_NOFOLLOW`)
/// for stateless actions without touching any SQLite path, returning `"tty_pin_verified"`.
/// Always fails closed without any environment or temp-DB bypass.
pub fn verify_human_pin_for_action(
    action_label: &str,
    target_summary: &str,
) -> Result<String, String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
    let mut tty = open_controlling_tty(action_label)?;
    run_pin_exchange_on_tty(&mut tty, action_label, target_summary, &[], &[])
}

/// Same as [`verify_human_pin_for_action`], displaying a hardened [`ReviewCard`] before the PIN
/// prompt on `/dev/tty`.
pub fn verify_human_pin_for_action_with_card(
    action_label: &str,
    target_summary: &str,
    card: &ReviewCard,
) -> Result<String, String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
    let mut tty = open_controlling_tty(action_label)?;
    let lines = card.render_lines();
    let full_lines = card.full_content_lines();
    run_pin_exchange_on_tty(&mut tty, action_label, target_summary, &lines, &full_lines)
}

/// Fail-closed preflight shared by `/dev/tty`-gated DB actions: rejects subagent ancestry and
/// symlinked database targets before any database is opened. Does not prompt for a PIN.
fn preflight_human_for_db(action_label: &str, target_db_path: Option<&Path>) -> Result<(), String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;

    let resolved_db = resolve_cortex_db_path_no_create(target_db_path);
    if fs::symlink_metadata(&resolved_db).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked database target `{}`",
            resolved_db.display()
        ));
    }
    Ok(())
}

/// Verify interactive human presence strictly on controlling `/dev/tty` (`O_RDWR | O_NOFOLLOW`),
/// returning `"tty_pin_verified"`. Always fails closed without any environment or temp-DB bypass.
pub fn verify_human_tty_presence_for_db(
    action_label: &str,
    target_summary: &str,
    target_db_path: Option<&Path>,
    _non_interactive_test_bypass: bool,
) -> Result<String, String> {
    preflight_human_for_db(action_label, target_db_path)?;
    verify_human_pin_for_action(action_label, target_summary)
}

/// A verified-human controlling terminal acquired BEFORE any database is opened.
///
/// [`HumanTty::acquire_for_db`] runs the subagent-ancestry and symlinked-database checks and opens
/// `/dev/tty`, so headless or subagent callers fail closed without touching SQLite. The caller may
/// then read (never write) the data it needs to show the human, and finally call
/// [`HumanTty::confirm_with_context`] to render that evidence and request the PIN on the same
/// terminal handle. Evidence written here never reaches stdout or stderr.
pub struct HumanTty {
    tty: File,
}

impl HumanTty {
    pub fn acquire_for_db(action_label: &str, target_db_path: Option<&Path>) -> Result<Self, String> {
        preflight_human_for_db(action_label, target_db_path)?;
        Ok(Self {
            tty: open_controlling_tty(action_label)?,
        })
    }

    /// Query safe quoted-content width `(cols - gutter)` directly from this `/dev/tty` handle.
    pub fn review_content_width(&self) -> usize {
        query_tty_review_width(self.tty.as_raw_fd())
    }

    /// Write sanitized `context_lines` to the terminal, then run the PIN exchange. Process
    /// ancestry is re-verified first so a caller orphaned while evidence was loading still fails
    /// closed.
    pub fn confirm_with_context(
        mut self,
        action_label: &str,
        target_summary: &str,
        context_lines: &[String],
    ) -> Result<String, String> {
        crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
        run_pin_exchange_on_tty(&mut self.tty, action_label, target_summary, context_lines, &[])
    }

    /// Write a hardened [`ReviewCard`] (with optional in-process `[f]` full-body expansion) to
    /// `/dev/tty`, then run the PIN exchange after re-verifying process ancestry.
    pub fn confirm_with_card(
        mut self,
        action_label: &str,
        target_summary: &str,
        card: &ReviewCard,
    ) -> Result<String, String> {
        crate::ipc::peer_process::ensure_human_non_subagent_process(action_label)?;
        let lines = card.render_lines();
        let full_lines = card.full_content_lines();
        run_pin_exchange_on_tty(
            &mut self.tty,
            action_label,
            target_summary,
            &lines,
            &full_lines,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn tty_pin_exchange_and_apfs_case_insensitive_temp_db_guard_enforced() {
        let pin = generate_csprng_4digit_pin().expect("4-digit CSPRNG PIN");
        assert_eq!(pin.len(), 4);
        assert!(pin.bytes().all(|b| b.is_ascii_digit()));
        let mut out = Vec::new();
        assert_eq!(
            verify_tty_pin_exchange(
                &mut Cursor::new(format!("{pin}\n")),
                &mut out,
                "approve",
                "M1",
                &pin
            )
            .unwrap(),
            "tty_pin_verified"
        );
        assert!(
            verify_tty_pin_exchange(&mut Cursor::new("99999\n"), &mut out, "approve", "M1", &pin)
                .is_err()
        );

        let mut plain = Vec::new();
        verify_tty_pin_exchange(&mut Cursor::new(format!("{pin}\n")), &mut plain, "approve", "M1", &pin)
            .unwrap();
        let mut with_empty_ctx = Vec::new();
        verify_tty_pin_exchange_with_context(
            &mut Cursor::new(format!("{pin}\n")),
            &mut with_empty_ctx,
            "approve",
            "M1",
            &[],
            &pin,
        )
        .unwrap();
        assert_eq!(plain, with_empty_ctx, "empty context must not change the prompt bytes");

        let mut with_ctx = Vec::new();
        verify_tty_pin_exchange_with_context(
            &mut Cursor::new(format!("{pin}\n")),
            &mut with_ctx,
            "approve",
            "M1",
            &["Review evidence:".to_string(), "  body: Always bind SQL parameters.".to_string()],
            &pin,
        )
        .unwrap();
        let rendered = String::from_utf8(with_ctx).unwrap();
        let ctx_at = rendered.find("body: Always bind SQL parameters.").expect("context rendered");
        let prompt_at = rendered.find("Enter 4-digit PIN").expect("prompt rendered");
        assert!(ctx_at < prompt_at, "review context must precede the PIN prompt: {rendered}");

        let tmp = std::env::temp_dir().join(format!("cx-tty-test-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let _ = fs::create_dir_all(fake_home.join(".cortex"));
        assert!(is_ephemeral_temp_db_path(&tmp.join("test.sqlite"), Some(&fake_home)));
        assert!(!is_ephemeral_temp_db_path(
            &fake_home.join(".cortex/cortex.sqlite"),
            Some(&fake_home)
        ));
        // `NV-2` part 2: case-insensitive APFS `.Cortex` / `.CORTEX` under `$HOME` must never be treated as ephemeral.
        assert!(!is_ephemeral_temp_db_path(
            &fake_home.join(".Cortex/cortex.sqlite"),
            Some(&fake_home)
        ));
        assert!(!is_ephemeral_temp_db_path(
            &fake_home.join(".CORTEX/cortex.sqlite"),
            Some(&fake_home)
        ));
        assert!(!is_ephemeral_temp_db_path(
            Path::new("/etc/cortex.sqlite"),
            Some(&fake_home)
        ));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn interactive_tty_pin_supports_in_process_full_view_fresh_pin_retry_and_overlong_drain() {
        let ctx = vec!["---- Card ----".to_string(), "  │ preview".to_string()];
        let full = vec![
            "  │ line 1".to_string(),
            "  │ line 2".to_string(),
            crate::fmt::REVIEW_CLOSING_FENCE.to_string(),
        ];

        // 1. Typing `f` displays full body in-process and rotates to a fresh PIN.
        let mut out = Vec::new();
        let mut pins = vec!["5678".to_string()].into_iter();
        let res = verify_tty_pin_exchange_interactive(
            &mut Cursor::new("f\n5678\n"),
            &mut out,
            "cortex adr stamp",
            "ADR-1",
            &ctx,
            &full,
            "1234",
            true,
            || Ok(pins.next().unwrap_or_else(|| "9999".to_string())),
        );
        assert_eq!(res.unwrap(), TTY_PIN_VERIFIED_CHANNEL);
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Enter 'f' to view full untrusted content in-process"));
        assert!(rendered.contains("  │ line 2"));
        assert!(rendered.contains("Enter 4-digit PIN [1234]"));
        assert!(rendered.contains("Enter 4-digit PIN [5678]"));

        // 2. Empty Enter aborts immediately even when retry is allowed.
        let mut out_empty = Vec::new();
        let res_empty = verify_tty_pin_exchange_interactive(
            &mut Cursor::new("\n1234\n"),
            &mut out_empty,
            "approve",
            "M1",
            &ctx,
            &[],
            "1234",
            true,
            || Ok("5678".to_string()),
        );
        assert!(res_empty.is_err());

        // 3. Overlong (>64B) wrong first line is drained to '\n' and does not corrupt the retry PIN.
        let overlong_input = format!("{}\n5678\n", "x".repeat(200));
        let mut out_retry = Vec::new();
        let res_retry = verify_tty_pin_exchange_interactive(
            &mut Cursor::new(overlong_input),
            &mut out_retry,
            "approve",
            "M1",
            &ctx,
            &[],
            "1234",
            true,
            || Ok("5678".to_string()),
        );
        assert_eq!(res_retry.unwrap(), TTY_PIN_VERIFIED_CHANNEL);
        let retry_text = String::from_utf8(out_retry).unwrap();
        assert!(retry_text.contains("PIN mismatch — try again with a fresh PIN"));

        // 4. Overlong prefix-matching PIN (`"1234" + 80 spaces + "x\n"`) must NEVER pass!
        let prefix_spoof = format!("1234{}x\n", " ".repeat(80));
        let mut out_spoof = Vec::new();
        let res_spoof = verify_tty_pin_exchange_interactive(
            &mut Cursor::new(prefix_spoof),
            &mut out_spoof,
            "approve",
            "M1",
            &ctx,
            &[],
            "1234",
            false,
            || Ok("5678".to_string()),
        );
        assert!(
            res_spoof.is_err(),
            "overlong line with matching PIN prefix must never pass via truncation"
        );

        // 5. Overlong >64 KiB stream without newline aborts immediately (no retry on undrained tail).
        let huge_no_nl = format!("{}5678\n", "a".repeat(MAX_PIN_LINE_DRAIN_BYTES + 16));
        let mut out_huge = Vec::new();
        let res_huge = verify_tty_pin_exchange_interactive(
            &mut Cursor::new(huge_no_nl),
            &mut out_huge,
            "approve",
            "M1",
            &ctx,
            &[],
            "1234",
            true,
            || Ok("5678".to_string()),
        );
        assert!(res_huge.is_err(), "undrained >64 KiB input must abort immediately");
    }
}
