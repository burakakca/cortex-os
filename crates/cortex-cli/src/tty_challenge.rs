//! Human `/dev/tty` 4-digit CSPRNG PIN presence challenge (`GAP-02`, `D2`, `SelfCorroborationForbidden`).
//!
//! Enforces physical controlling-terminal (`O_RDWR | O_NOFOLLOW` character device `/dev/tty`)
//! verification for all mutating local governance gates (`cortex approve`, `cortex decide`,
//! `cortex reject`, `cortex calibrate`, `cortex adr`), unconditionally failing closed (`EXIT 78`)
//! when `CORTEX_ORIGIN_TRACE_ID` is non-empty or `/dev/tty` is unavailable.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_cortex_db_path_no_create;
use crate::ipc::constant_time_eq;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

pub const TTY_PIN_VERIFIED_CHANNEL: &str = "tty_pin_verified";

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
    for line in context_lines {
        writeln!(writer, "{line}")
            .map_err(|e| format!("failed writing review context to /dev/tty: {e}"))?;
    }
    write!(
        writer,
        "[CORTEX-OS HITL /dev/tty Gate] Action: {action_label}\nTarget: {target_summary}\nEnter 4-digit PIN [{expected_pin}] to confirm human presence: "
    )
    .and_then(|()| writer.flush())
    .map_err(|e| format!("failed writing challenge to /dev/tty: {e}"))?;

    let mut line = String::new();
    reader
        .take(64)
        .read_line(&mut line)
        .map_err(|e| format!("failed reading PIN from /dev/tty: {e}"))?;
    if constant_time_eq(line.trim().as_bytes(), expected_pin.as_bytes()) {
        Ok(TTY_PIN_VERIFIED_CHANNEL.to_string())
    } else {
        Err("human `/dev/tty` 4-digit PIN verification failed (mismatch or aborted)".to_string())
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
) -> Result<String, String> {
    let mut reader = BufReader::new(
        tty.try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    verify_tty_pin_exchange_with_context(
        &mut reader,
        tty,
        action_label,
        target_summary,
        context_lines,
        &pin,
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
    run_pin_exchange_on_tty(&mut tty, action_label, target_summary, &[])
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
        run_pin_exchange_on_tty(&mut self.tty, action_label, target_summary, context_lines)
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
}
