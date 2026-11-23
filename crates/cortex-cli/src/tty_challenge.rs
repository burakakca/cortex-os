//! Human `/dev/tty` 4-digit CSPRNG PIN presence challenge (`GAP-02`, `D2`, `SelfCorroborationForbidden`).
//!
//! Enforces physical controlling-terminal (`O_RDWR | O_NOFOLLOW` character device `/dev/tty`)
//! verification for all mutating local governance gates (`cortex approve`, `cortex decide`,
//! `cortex reject`, `cortex calibrate`, `cortex adr`), unconditionally failing closed (`EXIT 78`)
//! when `CORTEX_ORIGIN_TRACE_ID` is non-empty or `/dev/tty` is unavailable.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_cortex_db_path_no_create;
use crate::ipc::constant_time_eq;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

pub const TTY_PIN_VERIFIED_CHANNEL: &str = "tty_pin_verified";
pub const CORTEX_ORIGIN_TRACE_ENV: &str = "CORTEX_ORIGIN_TRACE_ID";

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

/// Verify interactive human presence strictly on controlling `/dev/tty` (`O_RDWR | O_NOFOLLOW`),
/// returning `"tty_pin_verified"`. Always fails closed without any environment or temp-DB bypass.
pub fn verify_human_tty_presence_for_db(
    action_label: &str,
    target_summary: &str,
    target_db_path: Option<&Path>,
    _non_interactive_test_bypass: bool,
) -> Result<String, String> {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        return Err(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is non-empty; agent/subagent sessions cannot self-approve human governance gates."
                .to_string(),
        );
    }

    let resolved_db = resolve_cortex_db_path_no_create(target_db_path);
    if fs::symlink_metadata(&resolved_db).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked database target `{}`",
            resolved_db.display()
        ));
    }

    let mut tty_writer = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| {
            format!(
                "controlling terminal `/dev/tty` unavailable ({e}); run `{action_label}` directly from an interactive human terminal"
            )
        })?;
    if !tty_writer
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    let mut reader = BufReader::new(
        tty_writer
            .try_clone()
            .map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?,
    );
    let pin =
        generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
    verify_tty_pin_exchange(&mut reader, &mut tty_writer, action_label, target_summary, &pin)
}

/// Verify interactive human `/dev/tty` presence (`GAP-02` canonical 3-arg entrypoint).
pub fn verify_human_tty_presence(
    action_label: &str,
    target_summary: &str,
    non_interactive_test_bypass: bool,
) -> Result<String, String> {
    verify_human_tty_presence_for_db(action_label, target_summary, None, non_interactive_test_bypass)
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
