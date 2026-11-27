//! Hardened local hybrid grant store under `$CORTEX_HOME/grants/` (`ADR-0002`).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]` (uses Rust `std::fs::File::lock()` for OS `flock(LOCK_EX)`).
//! - Fail closed when `CORTEX_HOME` and `HOME` are unset — ZERO `/tmp/.cortex` fallback (`TM-29`).
//! - `0700` dirs, `0600` files, `O_NOFOLLOW | O_NONBLOCK`, EUID ownership & `(mode & 0o077) == 0`.
//! - Dedicated 256-bit CSPRNG `grants.key` (separate from `snapshot.key`).
//! - Per-workspace `<ws_blake3>.grants.json` (`<= 64 KiB`) + MAC'd monotonic `epoch.lock` (`TM-30`).
//! - Atomic `O_CREAT | O_EXCL` (`create_new(true)`) `consumed/<grant_id>.used` `--once` receipts (`TM-18`).
//! - Separate `<ws_blake3>.pending.json` queue capped at `16`/ws, `64`/global, `10m` TTL (`TM-27`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::grants::{
    ConsumedOnceReceipt, GRANT_MAC_DOMAIN, GRANT_STORE_SCHEMA_VERSION, GrantStoreSnapshot,
    GrantWriteReceipt, MAX_ACTIVE_GRANTS_PER_WS, MAX_GRANT_STORE_BYTES,
    MAX_PENDING_REQUESTS_GLOBAL, MAX_PENDING_REQUESTS_PER_WS, MAX_REVOKED_TOMBSTONES,
    PendingGrantRequest, compute_consumed_once_receipt_mac, compute_grant_mac,
    compute_snapshot_mac, compute_write_receipt_mac, verify_consumed_once_receipt_mac,
    verify_snapshot_mac, verify_write_receipt_mac,
};
use cortex_core::ipc_auth::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const GRANTS_KEY_FILENAME: &str = "grants.key";
pub const GRANTS_LOCK_FILENAME: &str = "grants.lock";
pub const GRANTS_EPOCH_FILENAME: &str = "epoch.lock";
pub const GRANTS_CONSUMED_DIRNAME: &str = "consumed";
const MAX_WRITE_RECEIPTS_PER_WS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantStoreError {
    MissingCortexHome(String),
    Tampered(String),
    RollbackDetected(String),
    AlreadyConsumed(String),
    ResourceLimit(String),
    Io(String),
}

impl std::fmt::Display for GrantStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCortexHome(m)
            | Self::Tampered(m)
            | Self::RollbackDetected(m)
            | Self::AlreadyConsumed(m)
            | Self::ResourceLimit(m)
            | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for GrantStoreError {}

/// RAII wrapper holding an exclusive OS `flock(LOCK_EX)` on `$CORTEX_HOME/grants/grants.lock`.
pub struct GrantsFileLock {
    file: File,
}

impl Drop for GrantsFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GrantEpochLock {
    schema_version: u32,
    workspaces: BTreeMap<String, u64>,
    mac_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingQueueFile {
    schema_version: u32,
    workspace_ns: String,
    requests: Vec<PendingGrantRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WriteReceiptsFile {
    schema_version: u32,
    workspace_ns: String,
    receipts: Vec<GrantWriteReceipt>,
}

fn compute_epoch_mac(key: &[u8; 32], epoch: &GrantEpochLock) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(GRANT_MAC_DOMAIN);
    h.update(b"epoch_lock\0");
    h.update(&epoch.schema_version.to_le_bytes());
    h.update(&(epoch.workspaces.len() as u64).to_le_bytes());
    for (ws, generation) in &epoch.workspaces {
        h.update(&(ws.len() as u64).to_le_bytes());
        h.update(ws.as_bytes());
        h.update(b"\0");
        h.update(&generation.to_le_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn verify_epoch_mac(key: &[u8; 32], epoch: &GrantEpochLock) -> bool {
    if epoch.schema_version != GRANT_STORE_SCHEMA_VERSION {
        return false;
    }
    let expected = compute_epoch_mac(key, epoch);
    constant_time_eq(epoch.mac_hex.as_bytes(), expected.as_bytes())
}

/// Fail-closed `$CORTEX_HOME` resolver with ZERO `/tmp/.cortex` fallback (`TM-29`).
pub fn resolve_strict_cortex_home_with_env(
    cortex_home_env: Option<&Path>,
    home_env: Option<&Path>,
) -> Result<PathBuf, GrantStoreError> {
    if let Some(ch) = cortex_home_env.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(ch.to_path_buf());
    }
    if let Some(h) = home_env.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(h.join(".cortex"));
    }
    Err(GrantStoreError::MissingCortexHome(
        "POLICY_TAMPER_DETECTED: both CORTEX_HOME and HOME are unset; refusing /tmp/.cortex fallback for grant store"
            .to_string(),
    ))
}

/// Resolve `$CORTEX_HOME/grants` from the current process environment (fail closed if unset).
pub fn resolve_strict_grants_dir() -> Result<PathBuf, GrantStoreError> {
    let ch = std::env::var_os("CORTEX_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let root = resolve_strict_cortex_home_with_env(ch.as_deref(), home.as_deref())?;
    Ok(root.join("grants"))
}

/// Resolve `$CORTEX_HOME/events.sqlite` strictly (fail closed if unset).
pub fn resolve_strict_events_db_path() -> Result<PathBuf, GrantStoreError> {
    let ch = std::env::var_os("CORTEX_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let root = resolve_strict_cortex_home_with_env(ch.as_deref(), home.as_deref())?;
    Ok(root.join("events.sqlite"))
}

/// Derive a safe lowercase hex filename stem from canonical `workspace_ns` (`ws:<blake3>`).
pub fn workspace_ns_file_stem(workspace_ns: &str) -> String {
    if let Some(hex) = workspace_ns.strip_prefix("ws:")
        && hex.len() >= 16
        && hex.len() <= 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return hex.to_ascii_lowercase();
    }
    let digest = blake3::hash(workspace_ns.as_bytes()).to_hex();
    digest.as_str()[..32].to_string()
}

pub fn workspace_snapshot_path(grants_dir: &Path, workspace_ns: &str) -> PathBuf {
    grants_dir.join(format!("{}.grants.json", workspace_ns_file_stem(workspace_ns)))
}

pub fn workspace_pending_path(grants_dir: &Path, workspace_ns: &str) -> PathBuf {
    grants_dir.join(format!("{}.pending.json", workspace_ns_file_stem(workspace_ns)))
}

pub fn workspace_receipts_path(grants_dir: &Path, workspace_ns: &str) -> PathBuf {
    grants_dir.join(format!("{}.receipts.json", workspace_ns_file_stem(workspace_ns)))
}

pub fn consumed_once_receipt_path(grants_dir: &Path, grant_id: &str) -> Result<PathBuf, GrantStoreError> {
    if grant_id.is_empty()
        || grant_id.len() > 64
        || !grant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: invalid grant_id `{grant_id}` for receipt path"
        )));
    }
    Ok(grants_dir
        .join(GRANTS_CONSUMED_DIRNAME)
        .join(format!("{grant_id}.used")))
}

/// Verify an existing private directory (`!symlink`, `is_dir`, `uid == euid`, `mode & 0o077 == 0`).
pub fn verify_private_dir_strict(dir: &Path) -> Result<bool, GrantStoreError> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(GrantStoreError::Io(format!(
                "failed stating `{}`: {e}",
                dir.display()
            )));
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` must be a real non-symlink directory",
            dir.display()
        )));
    }
    if meta.uid() != current_euid() {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` is owned by foreign UID {}",
            dir.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` has unsafe permissions {:04o} (expected 0700)",
            dir.display(),
            meta.mode() & 0o777
        )));
    }
    Ok(true)
}

/// Verify parent (`$CORTEX_HOME`) and `$CORTEX_HOME/grants` exist (or create them `0700`),
/// rejecting symlinks, foreign UID, or group/world permissions.
pub fn ensure_private_grants_dir(grants_dir: &Path) -> Result<(), GrantStoreError> {
    if let Some(parent) = grants_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(parent) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| {
                        GrantStoreError::Io(format!(
                            "failed creating `{}`: {e}",
                            parent.display()
                        ))
                    })?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    GrantStoreError::Io(format!("failed chmod 0700 `{}`: {e}", parent.display()))
                })?;
            }
            Err(e) => {
                return Err(GrantStoreError::Io(format!(
                    "failed stating `{}`: {e}",
                    parent.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(GrantStoreError::Tampered(format!(
                        "POLICY_TAMPER_DETECTED: `{}` must be a non-symlink directory",
                        parent.display()
                    )));
                }
                if meta.uid() != current_euid() {
                    return Err(GrantStoreError::Tampered(format!(
                        "POLICY_TAMPER_DETECTED: `{}` owned by foreign UID {}",
                        parent.display(),
                        meta.uid()
                    )));
                }
            }
        }
    }

    match verify_private_dir_strict(grants_dir)? {
        true => {}
        false => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(grants_dir)
                .map_err(|e| {
                    GrantStoreError::Io(format!(
                        "failed creating `{}`: {e}",
                        grants_dir.display()
                    ))
                })?;
            fs::set_permissions(grants_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                GrantStoreError::Io(format!(
                    "failed chmod 0700 `{}`: {e}",
                    grants_dir.display()
                ))
            })?;
            verify_private_dir_strict(grants_dir)?;
        }
    }

    let consumed_dir = grants_dir.join(GRANTS_CONSUMED_DIRNAME);
    match verify_private_dir_strict(&consumed_dir)? {
        true => {}
        false => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&consumed_dir)
                .map_err(|e| {
                    GrantStoreError::Io(format!(
                        "failed creating `{}`: {e}",
                        consumed_dir.display()
                    ))
                })?;
            fs::set_permissions(&consumed_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                GrantStoreError::Io(format!(
                    "failed chmod 0700 `{}`: {e}",
                    consumed_dir.display()
                ))
            })?;
            verify_private_dir_strict(&consumed_dir)?;
        }
    }

    Ok(())
}

/// Strictly verify an open `File` handle (`is_file`, `uid == euid`, `mode & 0o077 == 0`, `<= max_bytes`).
fn verify_private_file_meta(file: &File, path: &Path, max_bytes: u64) -> Result<(), GrantStoreError> {
    let meta = file.metadata().map_err(|e| {
        GrantStoreError::Io(format!("failed fstat `{}`: {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != current_euid() {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` owned by foreign UID {}",
            path.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` has unsafe mode {:04o} (expected 0600)",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if meta.len() > max_bytes {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` exceeds {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(())
}

fn read_private_file_nofollow(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, GrantStoreError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(GrantStoreError::Tampered(format!(
                "POLICY_TAMPER_DETECTED: `{}` is a symlink (ELOOP)",
                path.display()
            )));
        }
        Err(e) => {
            return Err(GrantStoreError::Io(format!(
                "failed opening `{}`: {e}",
                path.display()
            )));
        }
    };
    verify_private_file_meta(&file, path, max_bytes as u64)?;
    let mut buf = Vec::new();
    (&mut file)
        .take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| GrantStoreError::Io(format!("failed reading `{}`: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` exceeded {max_bytes}-byte cap",
            path.display()
        )));
    }
    Ok(Some(buf))
}

fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = OpenOptions::new()
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW)
        .open(dir)
    {
        let _ = d.sync_all();
    }
}

fn write_private_file_atomic(path: &Path, content: &[u8]) -> Result<(), GrantStoreError> {
    if content.len() > MAX_GRANT_STORE_BYTES {
        return Err(GrantStoreError::ResourceLimit(format!(
            "grant store file `{}` exceeds {MAX_GRANT_STORE_BYTES}-byte limit",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| GrantStoreError::Io("invalid grant file path without parent".to_string()))?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: refusing to replace non-regular `{}`",
            path.display()
        )));
    }

    let nonce = generate_csprng_nonce_128()
        .map_err(|e| GrantStoreError::Io(format!("CSPRNG nonce failed: {e}")))?;
    let tmp = parent.join(format!(".grants-tmp-{}-{}.tmp", std::process::id(), &nonce[..16]));
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    {
        let mut f = opts
            .open(&tmp)
            .map_err(|e| GrantStoreError::Io(format!("failed creating temp file: {e}")))?;
        if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(GrantStoreError::Io(format!(
                "failed writing temp grant file: {e}"
            )));
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(GrantStoreError::Io(format!(
            "failed atomic rename to `{}`: {e}",
            path.display()
        )));
    }
    sync_parent_dir(parent);
    Ok(())
}

/// Acquire an exclusive OS `flock(LOCK_EX)` on `$CORTEX_HOME/grants/grants.lock` (safe Rust `File::lock`).
pub fn acquire_grants_lock(grants_dir: &Path) -> Result<GrantsFileLock, GrantStoreError> {
    ensure_private_grants_dir(grants_dir)?;
    let lock_path = grants_dir.join(GRANTS_LOCK_FILENAME);
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW);
    let file = opts.open(&lock_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            GrantStoreError::Tampered(format!(
                "POLICY_TAMPER_DETECTED: `{}` is a symlink",
                lock_path.display()
            ))
        } else {
            GrantStoreError::Io(format!("failed opening `{}`: {e}", lock_path.display()))
        }
    })?;
    verify_private_file_meta(&file, &lock_path, 4096)?;
    file.lock()
        .map_err(|e| GrantStoreError::Io(format!("failed flock(LOCK_EX) on grants.lock: {e}")))?;
    Ok(GrantsFileLock { file })
}

/// Read-only load of dedicated 32-byte `$CORTEX_HOME/grants/grants.key` (`0600`, `O_NOFOLLOW`, EUID).
pub fn load_grants_key_readonly(grants_dir: &Path) -> Result<Option<[u8; 32]>, GrantStoreError> {
    let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
    let Some(bytes) = read_private_file_nofollow(&key_path, 64)? else {
        return Ok(None);
    };
    if bytes.len() != 32 {
        return Err(GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: `{}` must be exactly 32 bytes (got {})",
            key_path.display(),
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

/// Load or atomically create dedicated 256-bit CSPRNG `$CORTEX_HOME/grants/grants.key` (`0600`).
pub fn load_or_create_grants_key(grants_dir: &Path) -> Result<[u8; 32], GrantStoreError> {
    ensure_private_grants_dir(grants_dir)?;
    if let Some(existing) = load_grants_key_readonly(grants_dir)? {
        return Ok(existing);
    }

    let mut key = [0u8; 32];
    {
        let mut urandom = OpenOptions::new()
            .read(true)
            .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
            .open("/dev/urandom")
            .map_err(|e| GrantStoreError::Io(format!("failed opening /dev/urandom: {e}")))?;
        urandom
            .read_exact(&mut key)
            .map_err(|e| GrantStoreError::Io(format!("failed reading /dev/urandom: {e}")))?;
    }

    let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
    let nonce = generate_csprng_nonce_128()
        .map_err(|e| GrantStoreError::Io(format!("CSPRNG nonce failed: {e}")))?;
    let tmp = grants_dir.join(format!(".grants-key-{}-{}.tmp", std::process::id(), &nonce[..12]));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
            .open(&tmp)
            .map_err(|e| GrantStoreError::Io(format!("failed creating temp grants.key: {e}")))?;
        if let Err(e) = f.write_all(&key).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(GrantStoreError::Io(format!("failed writing grants.key: {e}")));
        }
    }

    // Use `hard_link` so two concurrent initializers never overwrite each other's key.
    match fs::hard_link(&tmp, &key_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            sync_parent_dir(grants_dir);
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            load_grants_key_readonly(grants_dir)?.ok_or_else(|| {
                GrantStoreError::Tampered("grants.key disappeared during init race".to_string())
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(GrantStoreError::Io(format!("failed linking grants.key: {e}")))
        }
    }
}

fn load_verified_epoch_lock(
    grants_dir: &Path,
    key: &[u8; 32],
) -> Result<Option<GrantEpochLock>, GrantStoreError> {
    let epoch_path = grants_dir.join(GRANTS_EPOCH_FILENAME);
    let Some(bytes) = read_private_file_nofollow(&epoch_path, MAX_GRANT_STORE_BYTES)? else {
        return Ok(None);
    };
    let parsed: GrantEpochLock = serde_json::from_slice(&bytes).map_err(|e| {
        GrantStoreError::Tampered(format!("POLICY_TAMPER_DETECTED: malformed epoch.lock: {e}"))
    })?;
    if !verify_epoch_mac(key, &parsed) {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: epoch.lock MAC verification failed".to_string(),
        ));
    }
    Ok(Some(parsed))
}

fn save_epoch_lock_locked(
    grants_dir: &Path,
    key: &[u8; 32],
    ws_stem: &str,
    new_gen: u64,
) -> Result<(), GrantStoreError> {
    let mut epoch = load_verified_epoch_lock(grants_dir, key)?.unwrap_or(GrantEpochLock {
        schema_version: GRANT_STORE_SCHEMA_VERSION,
        workspaces: BTreeMap::new(),
        mac_hex: String::new(),
    });
    let current = epoch.workspaces.get(ws_stem).copied().unwrap_or(0);
    if new_gen < current {
        return Err(GrantStoreError::RollbackDetected(format!(
            "POLICY_TAMPER_DETECTED: refusing store_generation rollback ({new_gen} < {current})"
        )));
    }
    epoch.workspaces.insert(ws_stem.to_string(), new_gen);
    epoch.mac_hex = compute_epoch_mac(key, &epoch);
    let bytes = serde_json::to_vec_pretty(&epoch)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing epoch.lock: {e}")))?;
    write_private_file_atomic(&grants_dir.join(GRANTS_EPOCH_FILENAME), &bytes)
}

/// Read-only, zero-SQLite verified load of `<ws_blake3>.grants.json` (`< 0.5 ms` hot path).
///
/// - Fast path: returns `Ok(None)` if `grants_dir` or `<ws_blake3>.grants.json` does not exist.
/// - Fail closed: returns `Err(Tampered | RollbackDetected)` on any symlink, unsafe permissions,
///   foreign UID, oversize, MAC mismatch, workspace mismatch, or `store_generation < epoch.lock`.
pub fn load_verified_workspace_grants(
    grants_dir: &Path,
    workspace_ns: &str,
) -> Result<Option<GrantStoreSnapshot>, GrantStoreError> {
    if !verify_private_dir_strict(grants_dir)? {
        return Ok(None);
    }
    let snap_path = workspace_snapshot_path(grants_dir, workspace_ns);
    let Some(bytes) = read_private_file_nofollow(&snap_path, MAX_GRANT_STORE_BYTES)? else {
        return Ok(None);
    };
    let Some(key) = load_grants_key_readonly(grants_dir)? else {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: grants snapshot present without grants.key".to_string(),
        ));
    };

    let snap: GrantStoreSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
        GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: malformed grants snapshot JSON: {e}"
        ))
    })?;
    if !constant_time_eq(snap.workspace_ns.as_bytes(), workspace_ns.as_bytes()) {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: grant snapshot workspace_ns mismatch (cross-workspace replay)"
                .to_string(),
        ));
    }
    if !verify_snapshot_mac(&key, &snap) {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: grant snapshot BLAKE3_keyed MAC verification failed"
                .to_string(),
        ));
    }

    // Anti-rollback check against MAC'd monotonic `epoch.lock` (`TM-30`).
    // Because `save_verified_workspace_grants_locked` ALWAYS writes `epoch.lock` before persisting
    // any workspace snapshot, a snapshot on disk without a matching verified `epoch.lock` entry
    // indicates `epoch.lock` deletion/rollback tampering and MUST fail closed.
    let ws_stem = workspace_ns_file_stem(workspace_ns);
    let Some(epoch) = load_verified_epoch_lock(grants_dir, &key)? else {
        return Err(GrantStoreError::RollbackDetected(
            "POLICY_TAMPER_DETECTED: epoch.lock missing while workspace grant snapshot exists (anti-rollback fail-closed)"
                .to_string(),
        ));
    };
    let Some(min_gen) = epoch.workspaces.get(&ws_stem).copied().filter(|&g| g > 0) else {
        return Err(GrantStoreError::RollbackDetected(format!(
            "POLICY_TAMPER_DETECTED: epoch.lock missing monotonic generation for workspace `{workspace_ns}`"
        )));
    };
    if snap.store_generation < min_gen {
        return Err(GrantStoreError::RollbackDetected(format!(
            "POLICY_TAMPER_DETECTED: grant store rollback detected (snapshot gen={} < epoch.lock gen={})",
            snap.store_generation, min_gen
        )));
    }

    Ok(Some(snap))
}

/// Strictly read-only integrity audit of `$CORTEX_HOME/grants/` (`DOC-12`, `TM-29`, `TM-30`).
///
/// Creates ZERO files or directories and opens ZERO SQLite databases.
/// - Returns `Ok(None)` when `grants_dir` does not exist yet (clean baseline).
/// - Returns `Ok(Some(opt_snap))` when directory/file permissions, non-symlink (`O_NOFOLLOW`),
///   EUID ownership, `grants.key`, `epoch.lock` MAC + monotonicity, and `<ws_blake3>.grants.json`
///   all verify cleanly.
/// - Returns `Err(GrantStoreError::Tampered | RollbackDetected | Io)` on any integrity failure.
pub fn audit_grants_store_readonly(
    grants_dir: &Path,
    workspace_ns: &str,
) -> Result<Option<Option<GrantStoreSnapshot>>, GrantStoreError> {
    if !verify_private_dir_strict(grants_dir)? {
        return Ok(None);
    }

    // 1. Check `consumed/` subdir if present.
    let consumed_dir = grants_dir.join(GRANTS_CONSUMED_DIRNAME);
    let _ = verify_private_dir_strict(&consumed_dir)?;

    // 2. Check `grants.lock` if present (non-symlink, 0600, EUID).
    let lock_path = grants_dir.join(GRANTS_LOCK_FILENAME);
    let _ = read_private_file_nofollow(&lock_path, 4096)?;

    // 3. Check `grants.key` (non-symlink, 0600, EUID, exact 32 bytes if present).
    let key_opt = load_grants_key_readonly(grants_dir)?;

    // 4. Check `epoch.lock` if present (requires valid `grants.key` and `BLAKE3_keyed` MAC).
    let epoch_path = grants_dir.join(GRANTS_EPOCH_FILENAME);
    let epoch_opt = match read_private_file_nofollow(&epoch_path, MAX_GRANT_STORE_BYTES)? {
        None => None,
        Some(_) => {
            let Some(ref key) = key_opt else {
                return Err(GrantStoreError::Tampered(
                    "POLICY_TAMPER_DETECTED: epoch.lock present without grants.key".to_string(),
                ));
            };
            load_verified_epoch_lock(grants_dir, key)?
        }
    };

    // 5. Scan directory entries so symlinked or loose-mode grant store files cannot hide.
    let entries = fs::read_dir(grants_dir).map_err(|e| {
        GrantStoreError::Io(format!(
            "failed reading `{}`: {e}",
            grants_dir.display()
        ))
    })?;
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.ends_with(".grants.json")
            || name.ends_with(".pending.json")
            || name.ends_with(".receipts.json")
        {
            let _ = read_private_file_nofollow(&p, MAX_GRANT_STORE_BYTES)?;
            if name.ends_with(".grants.json") && key_opt.is_none() {
                return Err(GrantStoreError::Tampered(format!(
                    "POLICY_TAMPER_DETECTED: snapshot `{name}` present without grants.key"
                )));
            }
        }
    }

    // 6. Verify workspace snapshot MAC + workspace_ns binding + `epoch.lock` monotonicity.
    let snap_opt = load_verified_workspace_grants(grants_dir, workspace_ns)?;
    let ws_stem = workspace_ns_file_stem(workspace_ns);
    if snap_opt.is_none()
        && let Some(ref epoch) = epoch_opt
        && epoch.workspaces.get(&ws_stem).copied().unwrap_or(0) > 0
    {
        return Err(GrantStoreError::RollbackDetected(format!(
            "POLICY_TAMPER_DETECTED: grant snapshot for `{workspace_ns}` missing while epoch.lock records generation {}",
            epoch.workspaces.get(&ws_stem).copied().unwrap_or(0)
        )));
    }

    // 7. Verify workspace pending & receipts files if present.
    let pending_path = workspace_pending_path(grants_dir, workspace_ns);
    if let Some(bytes) = read_private_file_nofollow(&pending_path, MAX_GRANT_STORE_BYTES)? {
        let parsed: PendingQueueFile = serde_json::from_slice(&bytes).map_err(|e| {
            GrantStoreError::Tampered(format!(
                "POLICY_TAMPER_DETECTED: malformed pending requests file: {e}"
            ))
        })?;
        if parsed.schema_version != GRANT_STORE_SCHEMA_VERSION
            || !constant_time_eq(parsed.workspace_ns.as_bytes(), workspace_ns.as_bytes())
        {
            return Err(GrantStoreError::Tampered(
                "POLICY_TAMPER_DETECTED: pending requests file workspace/schema mismatch"
                    .to_string(),
            ));
        }
    }
    let receipts_path = workspace_receipts_path(grants_dir, workspace_ns);
    if read_private_file_nofollow(&receipts_path, MAX_GRANT_STORE_BYTES)?.is_some() {
        let Some(ref key) = key_opt else {
            return Err(GrantStoreError::Tampered(
                "POLICY_TAMPER_DETECTED: receipts file present without grants.key".to_string(),
            ));
        };
        let _ = load_verified_write_receipts(grants_dir, key, workspace_ns)?;
    }

    Ok(Some(snap_opt))
}

/// Sign and atomically persist `snap` + advance `epoch.lock` (caller MUST hold [`GrantsFileLock`]).
pub fn save_verified_workspace_grants_locked(
    grants_dir: &Path,
    key: &[u8; 32],
    snap: &mut GrantStoreSnapshot,
) -> Result<(), GrantStoreError> {
    if snap.grants.len() > MAX_ACTIVE_GRANTS_PER_WS {
        return Err(GrantStoreError::ResourceLimit(format!(
            "workspace active grants cap ({MAX_ACTIVE_GRANTS_PER_WS}) exceeded; run `cortex grant prune`"
        )));
    }
    if snap.revoked_tombstones.len() > MAX_REVOKED_TOMBSTONES {
        let excess = snap.revoked_tombstones.len() - MAX_REVOKED_TOMBSTONES;
        snap.revoked_tombstones.drain(0..excess);
    }

    let ws_stem = workspace_ns_file_stem(&snap.workspace_ns);
    let epoch_floor = load_verified_epoch_lock(grants_dir, key)?
        .and_then(|e| e.workspaces.get(&ws_stem).copied())
        .unwrap_or(0);
    snap.schema_version = GRANT_STORE_SCHEMA_VERSION;
    snap.store_generation = snap.store_generation.max(epoch_floor).saturating_add(1);

    for g in &mut snap.grants {
        g.mac_hex = compute_grant_mac(key, g);
    }
    snap.store_mac_hex = compute_snapshot_mac(key, snap);

    let bytes = serde_json::to_vec_pretty(snap)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing grant snapshot: {e}")))?;
    if bytes.len() > MAX_GRANT_STORE_BYTES {
        return Err(GrantStoreError::ResourceLimit(format!(
            "grant snapshot exceeds {MAX_GRANT_STORE_BYTES}-byte cap; run `cortex grant prune`"
        )));
    }

    save_epoch_lock_locked(grants_dir, key, &ws_stem, snap.store_generation)?;
    write_private_file_atomic(&workspace_snapshot_path(grants_dir, &snap.workspace_ns), &bytes)
}

/// Atomically claim a `--once` grant via kernel `O_CREAT | O_EXCL` (`create_new(true)`) + `O_NOFOLLOW`.
/// Caller SHOULD also hold [`GrantsFileLock`]; even without it, kernel `O_EXCL` guarantees at most 1 winner (`TM-18`).
pub fn claim_once_receipt_atomic(
    grants_dir: &Path,
    key: &[u8; 32],
    receipt: &mut ConsumedOnceReceipt,
) -> Result<PathBuf, GrantStoreError> {
    ensure_private_grants_dir(grants_dir)?;
    let path = consumed_once_receipt_path(grants_dir, &receipt.grant_id)?;
    receipt.mac_hex = compute_consumed_once_receipt_mac(key, receipt);
    let bytes = serde_json::to_vec(receipt)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing consumed receipt: {e}")))?;

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let mut f = match opts.open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(GrantStoreError::AlreadyConsumed(format!(
                "once grant `{}` was already consumed",
                receipt.grant_id
            )));
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(GrantStoreError::Tampered(format!(
                "POLICY_TAMPER_DETECTED: `{}` is a symlink",
                path.display()
            )));
        }
        Err(e) => {
            return Err(GrantStoreError::Io(format!(
                "failed creating consumed receipt `{}`: {e}",
                path.display()
            )));
        }
    };
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| GrantStoreError::Io(format!("failed writing consumed receipt: {e}")))?;
    sync_parent_dir(&grants_dir.join(GRANTS_CONSUMED_DIRNAME));
    Ok(path)
}

/// Load and MAC-verify all consumed `--once` receipts belonging to `workspace_ns`.
pub fn load_verified_consumed_once_receipts(
    grants_dir: &Path,
    key: &[u8; 32],
    workspace_ns: &str,
) -> Result<Vec<ConsumedOnceReceipt>, GrantStoreError> {
    let consumed_dir = grants_dir.join(GRANTS_CONSUMED_DIRNAME);
    if !verify_private_dir_strict(&consumed_dir)? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries = fs::read_dir(&consumed_dir).map_err(|e| {
        GrantStoreError::Io(format!(
            "failed reading `{}`: {e}",
            consumed_dir.display()
        ))
    })?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("used") {
            continue;
        }
        let Ok(Some(bytes)) = read_private_file_nofollow(&p, 8192) else {
            continue;
        };
        let Ok(rec) = serde_json::from_slice::<ConsumedOnceReceipt>(&bytes) else {
            continue;
        };
        if constant_time_eq(rec.workspace_ns.as_bytes(), workspace_ns.as_bytes())
            && verify_consumed_once_receipt_mac(key, &rec)
        {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Remove a consumed `--once` receipt (called on `cortex grant revoke` to immediately invalidate `Stop` exemption).
pub fn remove_consumed_once_receipt(grants_dir: &Path, grant_id: &str) {
    if let Ok(path) = consumed_once_receipt_path(grants_dir, grant_id) {
        let _ = fs::remove_file(path);
    }
}

/// Record a MAC'd [`GrantWriteReceipt`] for `Stop` hook parity (caller MUST hold [`GrantsFileLock`]).
pub fn record_write_receipt_locked(
    grants_dir: &Path,
    key: &[u8; 32],
    receipt: &mut GrantWriteReceipt,
) -> Result<(), GrantStoreError> {
    receipt.mac_hex = compute_write_receipt_mac(key, receipt);
    let mut existing = load_verified_write_receipts(grants_dir, key, &receipt.workspace_ns)?;
    existing.retain(|r| {
        !(r.grant_id == receipt.grant_id
            && r.head_oid == receipt.head_oid
            && r.canonical_rel_path
                .eq_ignore_ascii_case(&receipt.canonical_rel_path))
    });
    existing.push(receipt.clone());
    if existing.len() > MAX_WRITE_RECEIPTS_PER_WS {
        let excess = existing.len() - MAX_WRITE_RECEIPTS_PER_WS;
        existing.drain(0..excess);
    }
    let file_obj = WriteReceiptsFile {
        schema_version: GRANT_STORE_SCHEMA_VERSION,
        workspace_ns: receipt.workspace_ns.clone(),
        receipts: existing,
    };
    let bytes = serde_json::to_vec(&file_obj)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing write receipts: {e}")))?;
    write_private_file_atomic(
        &workspace_receipts_path(grants_dir, &receipt.workspace_ns),
        &bytes,
    )
}

/// Load and MAC-verify all [`GrantWriteReceipt`]s for `workspace_ns`.
pub fn load_verified_write_receipts(
    grants_dir: &Path,
    key: &[u8; 32],
    workspace_ns: &str,
) -> Result<Vec<GrantWriteReceipt>, GrantStoreError> {
    if !verify_private_dir_strict(grants_dir)? {
        return Ok(Vec::new());
    }
    let path = workspace_receipts_path(grants_dir, workspace_ns);
    let Some(bytes) = read_private_file_nofollow(&path, MAX_GRANT_STORE_BYTES)? else {
        return Ok(Vec::new());
    };
    let parsed: WriteReceiptsFile = serde_json::from_slice(&bytes).map_err(|e| {
        GrantStoreError::Tampered(format!("POLICY_TAMPER_DETECTED: malformed receipts file: {e}"))
    })?;
    if parsed.schema_version != GRANT_STORE_SCHEMA_VERSION
        || !constant_time_eq(parsed.workspace_ns.as_bytes(), workspace_ns.as_bytes())
    {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: receipts file workspace/schema mismatch".to_string(),
        ));
    }
    let valid = parsed
        .receipts
        .into_iter()
        .filter(|r| {
            constant_time_eq(r.workspace_ns.as_bytes(), workspace_ns.as_bytes())
                && verify_write_receipt_mac(key, r)
        })
        .collect();
    Ok(valid)
}

/// Remove write receipts tied to `grant_id` (or all if `grant_id.is_none()`) on revoke/prune.
pub fn remove_write_receipts_locked(
    grants_dir: &Path,
    key: &[u8; 32],
    workspace_ns: &str,
    grant_id: Option<&str>,
) -> Result<(), GrantStoreError> {
    let path = workspace_receipts_path(grants_dir, workspace_ns);
    if !path.exists() {
        return Ok(());
    }
    let mut existing = load_verified_write_receipts(grants_dir, key, workspace_ns)?;
    match grant_id {
        Some(gid) => existing.retain(|r| r.grant_id != gid),
        None => existing.clear(),
    }
    let file_obj = WriteReceiptsFile {
        schema_version: GRANT_STORE_SCHEMA_VERSION,
        workspace_ns: workspace_ns.to_string(),
        receipts: existing,
    };
    let bytes = serde_json::to_vec(&file_obj)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing write receipts: {e}")))?;
    write_private_file_atomic(&path, &bytes)
}

// ============================================================================
// Pending Request Queue (`<ws_blake3>.pending.json`, <= 16/ws, <= 64/global, 10m TTL)
// ============================================================================

fn read_pending_file_pruned(
    path: &Path,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<Vec<PendingGrantRequest>, GrantStoreError> {
    let Some(bytes) = read_private_file_nofollow(path, MAX_GRANT_STORE_BYTES)? else {
        return Ok(Vec::new());
    };
    let parsed: PendingQueueFile = serde_json::from_slice(&bytes).map_err(|e| {
        GrantStoreError::Tampered(format!(
            "POLICY_TAMPER_DETECTED: malformed pending requests file: {e}"
        ))
    })?;
    if parsed.schema_version != GRANT_STORE_SCHEMA_VERSION
        || !constant_time_eq(parsed.workspace_ns.as_bytes(), workspace_ns.as_bytes())
    {
        return Err(GrantStoreError::Tampered(
            "POLICY_TAMPER_DETECTED: pending requests file workspace/schema mismatch".to_string(),
        ));
    }
    Ok(parsed
        .requests
        .into_iter()
        .filter(|r| r.expires_at_unix >= now_unix)
        .collect())
}

fn count_global_live_pending_requests(grants_dir: &Path, now_unix: u64) -> usize {
    let Ok(entries) = fs::read_dir(grants_dir) else {
        return 0;
    };
    let mut total = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.ends_with(".pending.json") {
            continue;
        }
        if let Ok(Some(bytes)) = read_private_file_nofollow(&p, MAX_GRANT_STORE_BYTES)
            && let Ok(parsed) = serde_json::from_slice::<PendingQueueFile>(&bytes)
        {
            total += parsed
                .requests
                .iter()
                .filter(|r| r.expires_at_unix >= now_unix)
                .count();
        }
    }
    total
}

/// Stage a `PROVISIONAL` pending request into `<ws_blake3>.pending.json` enforcing `16`/ws cap,
/// `64`/global cap, `10m` TTL auto-pruning, and `(workspace_ns, target, capability)` dedup (`TM-27`).
pub fn stage_pending_request(
    grants_dir: &Path,
    req: PendingGrantRequest,
    now_unix: u64,
) -> Result<PendingGrantRequest, GrantStoreError> {
    let _lock = acquire_grants_lock(grants_dir)?;
    let path = workspace_pending_path(grants_dir, &req.workspace_ns);
    let mut list = read_pending_file_pruned(&path, &req.workspace_ns, now_unix)?;

    // Deduplicate by (workspace_ns, target, capability): refresh TTL/reason on existing pending request.
    if let Some(existing) = list.iter_mut().find(|r| {
        r.workspace_ns == req.workspace_ns
            && r.capability == req.capability
            && r.target == req.target
    }) {
        existing.reason = req.reason;
        existing.suggested_duration = req.suggested_duration;
        existing.expires_at = req.expires_at;
        existing.expires_at_unix = req.expires_at_unix;
        let out = existing.clone();
        let file_obj = PendingQueueFile {
            schema_version: GRANT_STORE_SCHEMA_VERSION,
            workspace_ns: out.workspace_ns.clone(),
            requests: list,
        };
        let bytes = serde_json::to_vec_pretty(&file_obj)
            .map_err(|e| GrantStoreError::Io(format!("failed serializing pending queue: {e}")))?;
        write_private_file_atomic(&path, &bytes)?;
        return Ok(out);
    }

    if list.len() >= MAX_PENDING_REQUESTS_PER_WS {
        return Err(GrantStoreError::ResourceLimit(format!(
            "RESOURCE_LIMIT: workspace pending request queue reached max cap ({MAX_PENDING_REQUESTS_PER_WS}); wait for expiry (10m) or run `cortex grant prune`"
        )));
    }
    let global_live = count_global_live_pending_requests(grants_dir, now_unix);
    if global_live >= MAX_PENDING_REQUESTS_GLOBAL {
        return Err(GrantStoreError::ResourceLimit(format!(
            "RESOURCE_LIMIT: global pending request queue reached max cap ({MAX_PENDING_REQUESTS_GLOBAL})"
        )));
    }

    list.push(req.clone());
    let file_obj = PendingQueueFile {
        schema_version: GRANT_STORE_SCHEMA_VERSION,
        workspace_ns: req.workspace_ns.clone(),
        requests: list,
    };
    let bytes = serde_json::to_vec_pretty(&file_obj)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing pending queue: {e}")))?;
    write_private_file_atomic(&path, &bytes)?;
    Ok(req)
}

/// List non-expired pending requests for `workspace_ns`.
pub fn list_pending_requests(
    grants_dir: &Path,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<Vec<PendingGrantRequest>, GrantStoreError> {
    if !verify_private_dir_strict(grants_dir)? {
        return Ok(Vec::new());
    }
    let path = workspace_pending_path(grants_dir, workspace_ns);
    read_pending_file_pruned(&path, workspace_ns, now_unix)
}

/// Look up a single non-expired pending request by `request_id` without removing it.
pub fn find_pending_request(
    grants_dir: &Path,
    workspace_ns: &str,
    request_id: &str,
    now_unix: u64,
) -> Result<Option<PendingGrantRequest>, GrantStoreError> {
    let list = list_pending_requests(grants_dir, workspace_ns, now_unix)?;
    Ok(list
        .into_iter()
        .find(|r| r.request_id.eq_ignore_ascii_case(request_id.trim())))
}

/// Remove a pending request by `request_id` (caller MUST hold [`GrantsFileLock`]).
pub fn remove_pending_request_locked(
    grants_dir: &Path,
    workspace_ns: &str,
    request_id: &str,
    now_unix: u64,
) -> Result<bool, GrantStoreError> {
    let path = workspace_pending_path(grants_dir, workspace_ns);
    if !path.exists() {
        return Ok(false);
    }
    let mut list = read_pending_file_pruned(&path, workspace_ns, now_unix)?;
    let before = list.len();
    list.retain(|r| !r.request_id.eq_ignore_ascii_case(request_id.trim()));
    let removed = list.len() != before;
    let file_obj = PendingQueueFile {
        schema_version: GRANT_STORE_SCHEMA_VERSION,
        workspace_ns: workspace_ns.to_string(),
        requests: list,
    };
    let bytes = serde_json::to_vec_pretty(&file_obj)
        .map_err(|e| GrantStoreError::Io(format!("failed serializing pending queue: {e}")))?;
    write_private_file_atomic(&path, &bytes)?;
    Ok(removed)
}

/// Prune expired pending requests for `workspace_ns` and return the expired entries removed
/// (caller MUST hold [`GrantsFileLock`]).
pub fn prune_pending_requests_detailed_locked(
    grants_dir: &Path,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<Vec<PendingGrantRequest>, GrantStoreError> {
    let path = workspace_pending_path(grants_dir, workspace_ns);
    let Some(bytes) = read_private_file_nofollow(&path, MAX_GRANT_STORE_BYTES)? else {
        return Ok(Vec::new());
    };
    let parsed: PendingQueueFile = serde_json::from_slice(&bytes).map_err(|e| {
        GrantStoreError::Tampered(format!("POLICY_TAMPER_DETECTED: malformed pending file: {e}"))
    })?;
    let mut live: Vec<PendingGrantRequest> = Vec::with_capacity(parsed.requests.len());
    let mut expired: Vec<PendingGrantRequest> = Vec::new();
    for req in parsed.requests {
        if req.expires_at_unix >= now_unix {
            live.push(req);
        } else {
            expired.push(req);
        }
    }
    if !expired.is_empty() {
        let file_obj = PendingQueueFile {
            schema_version: GRANT_STORE_SCHEMA_VERSION,
            workspace_ns: workspace_ns.to_string(),
            requests: live,
        };
        let out = serde_json::to_vec_pretty(&file_obj)
            .map_err(|e| GrantStoreError::Io(format!("failed serializing pending queue: {e}")))?;
        write_private_file_atomic(&path, &out)?;
    }
    Ok(expired)
}

/// Prune expired pending requests for `workspace_ns` (caller MUST hold [`GrantsFileLock`]).
pub fn prune_pending_requests_locked(
    grants_dir: &Path,
    workspace_ns: &str,
    now_unix: u64,
) -> Result<usize, GrantStoreError> {
    prune_pending_requests_detailed_locked(grants_dir, workspace_ns, now_unix).map(|v| v.len())
}
