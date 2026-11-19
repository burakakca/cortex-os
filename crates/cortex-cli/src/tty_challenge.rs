//! Human `/dev/tty` 4-digit CSPRNG PIN presence challenge (`GAP-02`, `D2`, `SelfCorroborationForbidden`).
//!
//! Enforces physical controlling-terminal (`O_RDWR | O_NOFOLLOW` character device `/dev/tty`)
//! verification for mutating local governance gates (`cortex approve`, `cortex decide`, `cortex adr`),
//! unconditionally rejecting `CORTEX_ORIGIN_TRACE_ID` sessions while permitting headless CI tests
//! strictly on ephemeral `/tmp` or `std::env::temp_dir()` databases (`NEVER` `$HOME/.cortex`).

#![forbid(unsafe_code)]

use crate::ipc::constant_time_eq;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

pub const TTY_PIN_VERIFIED_CHANNEL: &str = "tty_pin_verified";
pub const CORTEX_ORIGIN_TRACE_ENV: &str = "CORTEX_ORIGIN_TRACE_ID";
pub const CORTEX_TEST_TTY_BYPASS_ENV: &str = "CORTEX_INTERNAL_TEST_TTY_BYPASS";

fn resolve_canonical_preserving_tail(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let mut cur = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
        tail.push(cur.file_name()?);
        cur = cur.parent()?;
    }
}

/// Returns `true` ONLY when `db_path` resolves inside `/tmp`, `/private/tmp`, or
/// `std::env::temp_dir()` AND never inside `$HOME/.cortex`.
pub fn is_ephemeral_temp_db_path(db_path: &Path, home_dir_opt: Option<&Path>) -> bool {
    let Some(resolved) = resolve_canonical_preserving_tail(db_path) else {
        return false;
    };
    if let Some(home) = home_dir_opt.filter(|h| !h.as_os_str().is_empty()) {
        let raw_cortex = home.join(".cortex");
        if db_path.starts_with(&raw_cortex) || resolved.starts_with(&raw_cortex) {
            return false;
        }
        if let Ok(canon_home) = fs::canonicalize(home) {
            let canon_cortex = canon_home.join(".cortex");
            if db_path.starts_with(&canon_cortex) || resolved.starts_with(&canon_cortex) {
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
    allowed.iter().any(|r| !r.as_os_str().is_empty() && resolved.starts_with(r))
}

fn resolve_default_target_db_from_env(home_opt: Option<&Path>) -> PathBuf {
    if let Some(db) = std::env::var_os("CORTEX_DB_PATH").filter(|v| !v.is_empty()) {
        return PathBuf::from(db);
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(ch).join("cortex.sqlite");
    }
    home_opt
        .map(|h| h.join(".cortex/cortex.sqlite"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/.cortex/cortex.sqlite"))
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

/// Verify interactive human presence on `/dev/tty` (`O_RDWR | O_NOFOLLOW`), returning `"tty_pin_verified"`.
pub fn verify_human_tty_presence_for_db(
    action_label: &str,
    target_summary: &str,
    target_db_path: Option<&Path>,
    non_interactive_test_bypass: bool,
) -> Result<String, String> {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        return Err(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is non-empty; agent/subagent sessions cannot self-approve human governance gates.".to_string(),
        );
    }

    let home_opt = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from);
    let hits_home = home_opt.as_ref().is_some_and(|h| {
        let hc = h.join(".cortex").to_string_lossy().into_owned();
        !hc.is_empty() && target_summary.contains(&hc)
    });
    let explicit_temp_db = target_db_path
        .is_some_and(|db| is_ephemeral_temp_db_path(db, home_opt.as_deref()))
        && !hits_home;

    if explicit_temp_db && !io::stdin().is_terminal() {
        return Ok(TTY_PIN_VERIFIED_CHANNEL.to_string());
    }

    if std::env::var(CORTEX_TEST_TTY_BYPASS_ENV).ok().as_deref() == Some("1") {
        let db_ok = match target_db_path {
            Some(_) => explicit_temp_db,
            None => {
                non_interactive_test_bypass
                    || is_ephemeral_temp_db_path(&resolve_default_target_db_from_env(home_opt.as_deref()), home_opt.as_deref())
            }
        };
        if db_ok && !hits_home {
            return Ok(TTY_PIN_VERIFIED_CHANNEL.to_string());
        }
    }

    let mut tty_writer = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
    {
        Ok(f) => f,
        Err(e) => {
            // Headless test compatibility (`#52`): allow non-TTY execution ONLY when
            // `CORTEX_ORIGIN_TRACE_ID` is absent, an explicit ephemeral temp `--db` override
            // (`/tmp`, `/var/folders`, `std::env::temp_dir()`) is passed, and `/dev/tty`
            // cannot be opened (`ENXIO`/`ENOENT`/`EACCES`/`EPERM`).
            if explicit_temp_db
                && matches!(
                    e.raw_os_error(),
                    Some(libc::ENXIO | libc::ENOENT | libc::EACCES | libc::EPERM)
                )
            {
                return Ok(TTY_PIN_VERIFIED_CHANNEL.to_string());
            }
            return Err(format!(
                "controlling terminal `/dev/tty` unavailable ({e}); run `{action_label}` directly from an interactive human terminal"
            ));
        }
    };
    if !tty_writer.metadata().map_err(|e| format!("failed stating `/dev/tty`: {e}"))?.file_type().is_char_device() {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    let mut reader = BufReader::new(tty_writer.try_clone().map_err(|e| format!("failed cloning `/dev/tty`: {e}"))?);
    let pin = generate_csprng_4digit_pin().map_err(|e| format!("CSPRNG `/dev/tty` PIN error: {e}"))?;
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
    fn tty_pin_exchange_and_ephemeral_temp_db_guard_enforced() {
        let pin = generate_csprng_4digit_pin().expect("4-digit CSPRNG PIN");
        assert_eq!(pin.len(), 4);
        assert!(pin.bytes().all(|b| b.is_ascii_digit()));
        let mut out = Vec::new();
        assert_eq!(verify_tty_pin_exchange(&mut Cursor::new(format!("{pin}\n")), &mut out, "approve", "M1", &pin).unwrap(), "tty_pin_verified");
        assert!(verify_tty_pin_exchange(&mut Cursor::new("99999\n"), &mut out, "approve", "M1", &pin).is_err());

        let tmp = std::env::temp_dir().join(format!("cx-tty-test-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let _ = fs::create_dir_all(fake_home.join(".cortex"));
        assert!(is_ephemeral_temp_db_path(&tmp.join("test.sqlite"), Some(&fake_home)));
        assert!(!is_ephemeral_temp_db_path(&fake_home.join(".cortex/cortex.sqlite"), Some(&fake_home)));
        assert!(!is_ephemeral_temp_db_path(Path::new("/etc/cortex.sqlite"), Some(&fake_home)));
        let _ = fs::remove_dir_all(&tmp);
    }
}
