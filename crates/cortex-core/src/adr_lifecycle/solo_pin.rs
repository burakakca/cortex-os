//! Zero-lockfile-bump host-local keyed-MAC solo trust anchor (`<cortex_home>/lifecycle_pins/`)
//! for `_cortex/adr_lifecycle.json` (`ADR-20261222-9807F7` §1.3).

#![forbid(unsafe_code)]

use super::{AdrLifecycleLedger, is_valid_lowercase_hex};
use crate::fs_safe::{
    create_dir_0700_nofollow, verify_no_symlink_chain_full, write_atomic_nofollow_0600,
};
use crate::ipc_auth::{constant_time_eq, current_euid, fill_os_csprng_bytes};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const SOLO_PIN_DIR_NAME: &str = "lifecycle_pins";
const SOLO_PIN_KEY_FILE: &str = "lifecycle_pins.key";
const SOLO_PIN_SCHEMA_VERSION: &str = "1.0";
const SOLO_PIN_MAC_DOMAIN: &[u8] = b"cortex-solo-lifecycle-pin-v1";
const SOLO_PIN_PATH_DOMAIN: &[u8] = b"cortex-lifecycle-pin-path-v1:";
const MAX_SOLO_PIN_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SoloLifecyclePinFile {
    schema_version: String,
    canon_ws_root: String,
    ledger_blake3: String,
    revision: u64,
    mac: String,
}

/// Fail-closed verification verdict for solo host-local `_cortex/adr_lifecycle.json` pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoloPinOutcome {
    /// Neither a ledger nor a host pin exists for this worktree.
    NotApplicable,
    /// Host-local keyed-MAC pin verifies exact raw ledger bytes & revision.
    Verified {
        ledger_blake3: String,
        revision: u64,
    },
    /// Ledger exists on disk but no pin exists yet, or a valid-MAC pin points to a different revision/digest.
    Unpinned { reason: String },
    /// A valid-MAC host pin exists (`revision >= 1`), but `_cortex/adr_lifecycle.json` was deleted.
    LedgerDeleted { pinned_revision: u64 },
    /// OS sandbox prevented inspecting `<cortex_home>/lifecycle_pins/` (`EPERM`/`EACCES`).
    SandboxRestricted { detail: String },
    /// Symlink, foreign EUID, unsafe mode, missing key with existing pin, corrupt JSON, or invalid MAC.
    Tamper { reason: String },
}

fn is_sandbox_eperm(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
}

/// Deterministic pin path keyed by canonical workspace root hash (isolating linked Git worktrees).
pub fn solo_lifecycle_pin_path(cortex_home: &Path, canon_ws_root: &Path) -> PathBuf {
    let mut h = blake3::Hasher::new();
    h.update(SOLO_PIN_PATH_DOMAIN);
    h.update(canon_ws_root.to_string_lossy().as_bytes());
    let hex = h.finalize().to_hex();
    cortex_home
        .join(SOLO_PIN_DIR_NAME)
        .join(format!("{}.pin", &hex.as_str()[..24]))
}

fn compute_solo_pin_mac(
    key: &[u8; 32],
    canon_ws_root: &str,
    ledger_blake3_hex: &str,
    revision: u64,
) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(SOLO_PIN_MAC_DOMAIN);
    h.update(b"\0");
    h.update(canon_ws_root.as_bytes());
    h.update(b"\0");
    h.update(ledger_blake3_hex.as_bytes());
    h.update(b"\0");
    h.update(&revision.to_le_bytes());
    h.finalize().to_hex().to_string()
}

fn verify_private_dir_ro(dir: &Path, expected_euid: u32) -> Result<bool, SoloPinOutcome> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if is_sandbox_eperm(&e) => Err(SoloPinOutcome::SandboxRestricted {
            detail: format!("sandbox EPERM inspecting `{}`: {e}", dir.display()),
        }),
        Err(e) => Err(SoloPinOutcome::Tamper {
            reason: format!("failed inspecting `{}`: {e}", dir.display()),
        }),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!("`{}` must be a non-symlink directory", dir.display()),
                });
            }
            if meta.uid() != expected_euid {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!("`{}` EUID mismatch", dir.display()),
                });
            }
            if meta.mode() & 0o077 != 0 {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!(
                        "`{}` permissions {:o} are too broad (expected 0700)",
                        dir.display(),
                        meta.mode() & 0o777
                    ),
                });
            }
            Ok(true)
        }
    }
}

fn read_strict_0600_file_ro(
    path: &Path,
    expected_euid: u32,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, SoloPinOutcome> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_sandbox_eperm(&e) => {
            return Err(SoloPinOutcome::SandboxRestricted {
                detail: format!("sandbox EPERM inspecting `{}`: {e}", path.display()),
            });
        }
        Err(e) => {
            return Err(SoloPinOutcome::Tamper {
                reason: format!("failed inspecting `{}`: {e}", path.display()),
            });
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!("`{}` must be a regular non-symlink file", path.display()),
                });
            }
            if meta.uid() != expected_euid {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!("`{}` EUID mismatch", path.display()),
                });
            }
            if meta.mode() & 0o077 != 0 {
                return Err(SoloPinOutcome::Tamper {
                    reason: format!(
                        "`{}` permissions {:o} are too broad (expected 0600)",
                        path.display(),
                        meta.mode() & 0o777
                    ),
                });
            }
        }
    }

    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if is_sandbox_eperm(&e) {
                SoloPinOutcome::SandboxRestricted {
                    detail: format!("sandbox EPERM opening `{}`: {e}", path.display()),
                }
            } else {
                SoloPinOutcome::Tamper {
                    reason: format!("failed opening `{}`: {e}", path.display()),
                }
            }
        })?;
    let meta = f.metadata().map_err(|e| SoloPinOutcome::Tamper {
        reason: format!("fstat `{}` failed: {e}", path.display()),
    })?;
    if !meta.file_type().is_file()
        || meta.uid() != expected_euid
        || meta.mode() & 0o077 != 0
        || meta.len() > max_bytes as u64
    {
        return Err(SoloPinOutcome::Tamper {
            reason: format!("`{}` failed strict 0600/EUID/size check", path.display()),
        });
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| SoloPinOutcome::Tamper {
            reason: format!("read `{}` failed: {e}", path.display()),
        })?;
    if buf.len() > max_bytes {
        return Err(SoloPinOutcome::Tamper {
            reason: format!("`{}` exceeded {max_bytes}-byte cap", path.display()),
        });
    }
    Ok(Some(buf))
}

/// Verify the solo host-local keyed-MAC pin for `workspace_root`. Always inspects pin existence
/// before short-circuiting on absent `_cortex/adr_lifecycle.json` so ledger deletion returns
/// [`SoloPinOutcome::LedgerDeleted`].
pub fn verify_solo_lifecycle_pin(
    cortex_home: Option<&Path>,
    workspace_root: &Path,
    raw_ledger_bytes: Option<&[u8]>,
    parsed_ledger: Option<&AdrLifecycleLedger>,
) -> SoloPinOutcome {
    let Some(home) = cortex_home else {
        return if raw_ledger_bytes.is_some() {
            SoloPinOutcome::Unpinned {
                reason: "cortex_home unavailable for solo lifecycle pin verification".to_string(),
            }
        } else {
            SoloPinOutcome::NotApplicable
        };
    };

    let canon_ws = match fs::canonicalize(workspace_root) {
        Ok(c) => c,
        Err(e) => {
            return SoloPinOutcome::Tamper {
                reason: format!("failed canonicalizing workspace root: {e}"),
            };
        }
    };
    let expected_euid = current_euid();

    // Check `home` existence / sandbox EPERM before checking sub-paths.
    match fs::symlink_metadata(home) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return if raw_ledger_bytes.is_some() {
                SoloPinOutcome::Unpinned {
                    reason: "no solo lifecycle pin exists yet (run `cortex adr review --import-ledger` in /dev/tty)".to_string(),
                }
            } else {
                SoloPinOutcome::NotApplicable
            };
        }
        Err(e) if is_sandbox_eperm(&e) => {
            return SoloPinOutcome::SandboxRestricted {
                detail: format!("sandbox EPERM inspecting `{}`: {e}", home.display()),
            };
        }
        Err(e) => {
            return SoloPinOutcome::Tamper {
                reason: format!("failed inspecting cortex_home `{}`: {e}", home.display()),
            };
        }
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return SoloPinOutcome::Tamper {
                reason: format!("cortex_home `{}` must be a non-symlink directory", home.display()),
            };
        }
        Ok(_) => {}
    }

    let pin_dir = home.join(SOLO_PIN_DIR_NAME);
    let dir_present = match verify_private_dir_ro(&pin_dir, expected_euid) {
        Ok(p) => p,
        Err(outcome) => return outcome,
    };
    if !dir_present {
        return if raw_ledger_bytes.is_some() {
            SoloPinOutcome::Unpinned {
                reason: "no solo lifecycle pin exists yet (run `cortex adr review --import-ledger` in /dev/tty)".to_string(),
            }
        } else {
            SoloPinOutcome::NotApplicable
        };
    }

    let pin_path = solo_lifecycle_pin_path(home, &canon_ws);
    let pin_bytes_opt = match read_strict_0600_file_ro(&pin_path, expected_euid, MAX_SOLO_PIN_BYTES)
    {
        Ok(v) => v,
        Err(outcome) => return outcome,
    };
    let Some(pin_bytes) = pin_bytes_opt else {
        return if raw_ledger_bytes.is_some() {
            SoloPinOutcome::Unpinned {
                reason: "no solo lifecycle pin recorded for this workspace (run `cortex adr review --import-ledger` in /dev/tty)".to_string(),
            }
        } else {
            SoloPinOutcome::NotApplicable
        };
    };

    // Pin file exists -> key MUST exist, be 32 bytes, 0600, and authenticate the pin fail-closed!
    let key_path = home.join(SOLO_PIN_KEY_FILE);
    let key_bytes_opt = match read_strict_0600_file_ro(&key_path, expected_euid, 64) {
        Ok(v) => v,
        Err(outcome) => return outcome,
    };
    let Some(key_bytes) = key_bytes_opt else {
        return SoloPinOutcome::Tamper {
            reason: "solo lifecycle pin exists but `lifecycle_pins.key` is missing".to_string(),
        };
    };
    let Ok(key): Result<[u8; 32], _> = key_bytes.try_into() else {
        return SoloPinOutcome::Tamper {
            reason: "`lifecycle_pins.key` must be exactly 32 bytes".to_string(),
        };
    };

    let pin: SoloLifecyclePinFile = match serde_json::from_slice(&pin_bytes) {
        Ok(p) => p,
        Err(e) => {
            return SoloPinOutcome::Tamper {
                reason: format!("corrupt solo lifecycle pin JSON: {e}"),
            };
        }
    };
    if pin.schema_version != SOLO_PIN_SCHEMA_VERSION
        || pin.revision < 1
        || !is_valid_lowercase_hex(&pin.ledger_blake3, 64)
        || !is_valid_lowercase_hex(&pin.mac, 64)
    {
        return SoloPinOutcome::Tamper {
            reason: "solo lifecycle pin failed schema/field validation".to_string(),
        };
    }

    let canon_ws_str = canon_ws.to_string_lossy().to_string();
    let expected_mac = compute_solo_pin_mac(&key, &canon_ws_str, &pin.ledger_blake3, pin.revision);
    if pin.canon_ws_root != canon_ws_str
        || !constant_time_eq(pin.mac.as_bytes(), expected_mac.as_bytes())
    {
        return SoloPinOutcome::Tamper {
            reason: "solo lifecycle pin MAC or workspace binding verification failed".to_string(),
        };
    }

    // Valid authenticated pin exists! Now compare against current on-disk ledger.
    let (Some(raw_bytes), Some(ledger)) = (raw_ledger_bytes, parsed_ledger) else {
        return SoloPinOutcome::LedgerDeleted {
            pinned_revision: pin.revision,
        };
    };

    let current_hex = blake3::hash(raw_bytes).to_hex().to_string();
    if constant_time_eq(current_hex.as_bytes(), pin.ledger_blake3.as_bytes())
        && ledger.revision == pin.revision
    {
        SoloPinOutcome::Verified {
            ledger_blake3: current_hex,
            revision: pin.revision,
        }
    } else {
        SoloPinOutcome::Unpinned {
            reason: format!(
                "solo lifecycle ledger digest/revision differs from host pin (pinned rev {}, found rev {}); inspect and run `cortex adr review --import-ledger` in /dev/tty",
                pin.revision, ledger.revision
            ),
        }
    }
}

fn load_or_create_solo_pin_key(cortex_home: &Path) -> io::Result<[u8; 32]> {
    verify_no_symlink_chain_full(cortex_home)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    create_dir_0700_nofollow(cortex_home)?;
    let key_path = cortex_home.join(SOLO_PIN_KEY_FILE);
    let expected_euid = current_euid();

    match read_strict_0600_file_ro(&key_path, expected_euid, 64) {
        Ok(Some(bytes)) => {
            let key: [u8; 32] = bytes.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "lifecycle_pins.key must be 32 bytes",
                )
            })?;
            return Ok(key);
        }
        Ok(None) => {}
        Err(SoloPinOutcome::Tamper { reason }) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
        Err(SoloPinOutcome::SandboxRestricted { detail }) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, detail));
        }
        Err(_) => unreachable!(),
    }

    let mut key = [0u8; 32];
    fill_os_csprng_bytes(&mut key)?;
    let mut nonce = [0u8; 8];
    fill_os_csprng_bytes(&mut nonce)?;
    let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = cortex_home.join(format!(
        ".{SOLO_PIN_KEY_FILE}.tmp.{}.{nonce_hex}",
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    let write_res = f.write_all(&key).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    // Race-free creation: `hard_link` never overwrites an existing key created concurrently by
    // a sibling worktree; on `AlreadyExists`, discard our temp key and reload the winning key.
    let link_res = fs::hard_link(&tmp_path, &key_path);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(key),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            match read_strict_0600_file_ro(&key_path, expected_euid, 64) {
                Ok(Some(bytes)) => bytes.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "lifecycle_pins.key must be 32 bytes",
                    )
                }),
                Ok(None) => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "lifecycle_pins.key vanished after concurrent creation",
                )),
                Err(SoloPinOutcome::Tamper { reason }) => {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, reason))
                }
                Err(SoloPinOutcome::SandboxRestricted { detail }) => {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, detail))
                }
                Err(_) => unreachable!(),
            }
        }
        Err(e) => Err(e),
    }
}

/// Preflight-check that `<cortex_home>` and `<cortex_home>/lifecycle_pins/` are non-symlink,
/// EUID-owned, `0700` directories (creating them safely if absent) before committing SQLite.
pub fn preflight_solo_lifecycle_pin_dir(cortex_home: &Path) -> Result<(), String> {
    verify_no_symlink_chain_full(cortex_home)?;
    create_dir_0700_nofollow(cortex_home)
        .map_err(|e| format!("failed preparing cortex_home `{}`: {e}", cortex_home.display()))?;
    let pin_dir = cortex_home.join(SOLO_PIN_DIR_NAME);
    create_dir_0700_nofollow(&pin_dir)
        .map_err(|e| format!("failed preparing `{}`: {e}", pin_dir.display()))?;
    let expected_euid = current_euid();
    match verify_private_dir_ro(&pin_dir, expected_euid) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("`{}` vanished during preflight", pin_dir.display())),
        Err(SoloPinOutcome::Tamper { reason }) => Err(format!("POLICY_TAMPER_DETECTED: {reason}")),
        Err(SoloPinOutcome::SandboxRestricted { detail }) => Err(detail),
        Err(_) => unreachable!(),
    }
}

/// Write or update the `0600` keyed-MAC solo host pin over the exact raw `_cortex/adr_lifecycle.json` bytes.
pub fn write_solo_lifecycle_pin(
    cortex_home: &Path,
    workspace_root: &Path,
    raw_ledger_bytes: &[u8],
    revision: u64,
) -> io::Result<PathBuf> {
    if revision < 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "solo lifecycle pin requires revision >= 1",
        ));
    }
    let canon_ws = fs::canonicalize(workspace_root)?;
    let key = load_or_create_solo_pin_key(cortex_home)?;
    let pin_dir = cortex_home.join(SOLO_PIN_DIR_NAME);
    create_dir_0700_nofollow(&pin_dir)?;

    let canon_ws_str = canon_ws.to_string_lossy().to_string();
    let ledger_blake3 = blake3::hash(raw_ledger_bytes).to_hex().to_string();
    let mac = compute_solo_pin_mac(&key, &canon_ws_str, &ledger_blake3, revision);
    let pin = SoloLifecyclePinFile {
        schema_version: SOLO_PIN_SCHEMA_VERSION.to_string(),
        canon_ws_root: canon_ws_str,
        ledger_blake3,
        revision,
        mac,
    };
    let payload = serde_json::to_vec_pretty(&pin)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let pin_path = solo_lifecycle_pin_path(cortex_home, &canon_ws);
    write_atomic_nofollow_0600(&pin_path, &payload)?;
    Ok(pin_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr_lifecycle::{
        AdrContestStatus, AdrLifecycleEntry, AdrLifecycleStatus, serialize_adr_lifecycle_ledger,
    };
    use std::collections::BTreeMap;

    fn sample_ledger(rev: u64) -> (AdrLifecycleLedger, Vec<u8>) {
        let ledger = AdrLifecycleLedger {
            schema_version: "1.0".to_string(),
            ledger_id: "0123456789abcdef0123456789abcdef".to_string(),
            revision: rev,
            entries: BTreeMap::from([(
                "ADR-0001".to_string(),
                AdrLifecycleEntry {
                    revision: rev,
                    status: AdrLifecycleStatus::Active,
                    target_bound_digest: "a".repeat(64),
                    last_reviewed_at: Some("2026-12-22T10:00:00Z".to_string()),
                    contest_status: AdrContestStatus::None,
                    contest_reason: None,
                    revocation_kind: None,
                    superseded_by: None,
                    reason: None,
                    updated_at: "2026-12-22T10:00:00Z".to_string(),
                    signatures: Vec::new(),
                },
            )]),
        };
        let raw = serialize_adr_lifecycle_ledger(&ledger).unwrap();
        (ledger, raw)
    }

    #[test]
    fn solo_pin_verifies_detects_deletion_tamper_and_isolates_worktrees() {
        let tmp = std::env::temp_dir().join(format!("cx_solo_pin_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        let ws1 = tmp.join("ws1");
        let ws2 = tmp.join("ws2");
        fs::create_dir_all(&ws1).unwrap();
        fs::create_dir_all(&ws2).unwrap();

        let (ledger1, raw1) = sample_ledger(1);
        assert_eq!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, None, None),
            SoloPinOutcome::NotApplicable
        );
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, Some(&raw1), Some(&ledger1)),
            SoloPinOutcome::Unpinned { .. }
        ));

        let pin_path = write_solo_lifecycle_pin(&home, &ws1, &raw1, 1).unwrap();
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, Some(&raw1), Some(&ledger1)),
            SoloPinOutcome::Verified { revision: 1, .. }
        ));
        // Sibling worktree has an independent pin path (not verified by ws1's pin).
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&home), &ws2, Some(&raw1), Some(&ledger1)),
            SoloPinOutcome::Unpinned { .. }
        ));
        // Deleting the ledger while a valid pin exists returns LedgerDeleted!
        assert_eq!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, None, None),
            SoloPinOutcome::LedgerDeleted { pinned_revision: 1 }
        );
        // Modified ledger with intact valid pin returns Unpinned.
        let (ledger2, raw2) = sample_ledger(2);
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, Some(&raw2), Some(&ledger2)),
            SoloPinOutcome::Unpinned { .. }
        ));
        // Corrupting the pin MAC fails closed as Tamper!
        let mut tampered = fs::read_to_string(&pin_path).unwrap();
        tampered = tampered.replace("\"revision\": 1", "\"revision\": 9");
        fs::write(&pin_path, tampered).unwrap();
        assert!(matches!(
            verify_solo_lifecycle_pin(Some(&home), &ws1, Some(&raw1), Some(&ledger1)),
            SoloPinOutcome::Tamper { .. }
        ));

        let _ = fs::remove_dir_all(&tmp);
    }
}
