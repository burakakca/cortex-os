//! Content-addressed out-of-tree 3-way merge base cache
//! (`$CORTEX_HOME/upgrades/<ws_stem>/bases/<sha256>`) and backup-aware LRU GC (`ADR-0018` §4).

#![forbid(unsafe_code)]

pub use crate::upgrade::git_base::resolve_git_history_base_offline;

use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::catalog::{ExtraHistoricalBases, match_historical_template};
use crate::upgrade::manifest::{
    MANIFEST_REL_PATH, ManagedLockManifest, is_strict_lowercase_sha256,
};
use crate::upgrade::{
    UPGRADE_BACKUPS_SUBDIR, ensure_strict_private_dir, ensure_upgrade_state_dir_nofollow,
    read_regular_bytes_nofollow, resolve_upgrade_state_dir, verify_optional_private_dir_strict,
    write_file_nofollow_mode,
};
use cortex_core::sha256_hex;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

fn touch_base_mtime_best_effort(path: &Path) {
    if let Ok(file) = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// Subdirectory under `$CORTEX_HOME/upgrades/<ws_stem>/` storing content-addressed canonical bases.
pub const UPGRADE_BASES_SUBDIR: &str = "bases";
const MAX_BASE_BLOB_BYTES: u64 = 8 * 1024 * 1024;
/// Reversible LRU cap for extra unreferenced bases (protects linked worktrees sharing `<ws_stem>`).
const MAX_EXTRA_LRU_BASES: usize = 64;

/// Resolve `$CORTEX_HOME/upgrades/<ws_stem>/bases`.
pub fn resolve_upgrade_bases_dir(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    resolve_upgrade_state_dir(cortex_home, workspace_root).join(UPGRADE_BASES_SUBDIR)
}

/// Strictly audit `$CORTEX_HOME/upgrades/<ws_stem>/bases` (`0700`, EUID, non-symlink) when present.
pub fn verify_bases_dir_security(
    cortex_home: &Path,
    workspace_root: &Path,
    expected_euid: u32,
) -> Result<(), String> {
    let dir = resolve_upgrade_bases_dir(cortex_home, workspace_root);
    let _ = verify_optional_private_dir_strict(
        &dir,
        expected_euid,
        "$CORTEX_HOME/upgrades/<ws>/bases",
    )?;
    Ok(())
}

/// Persist canonical template bytes under `$CORTEX_HOME/upgrades/<ws_stem>/bases/<sha256>` (`0600`).
pub fn store_canonical_base_nofollow(
    cortex_home: &Path,
    workspace_root: &Path,
    content: &[u8],
) -> Result<String, String> {
    if content.len() as u64 > MAX_BASE_BLOB_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: canonical base exceeds {MAX_BASE_BLOB_BYTES}-byte limit"
        ));
    }
    let digest = sha256_hex(content);
    debug_assert!(is_strict_lowercase_sha256(&digest));
    let state_dir = ensure_upgrade_state_dir_nofollow(cortex_home, workspace_root)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed preparing upgrade state dir: {e}"))?;
    let bases_dir = state_dir.join(UPGRADE_BASES_SUBDIR);
    ensure_strict_private_dir(&bases_dir)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed preparing bases dir: {e}"))?;
    let dest = bases_dir.join(&digest);
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink/non-regular base cache entry `{}`",
                dest.display()
            ));
        }
        if let Ok(existing) = read_regular_bytes_nofollow(&dest, MAX_BASE_BLOB_BYTES)
            && constant_time_eq(sha256_hex(&existing).as_bytes(), digest.as_bytes())
        {
            touch_base_mtime_best_effort(&dest);
            return Ok(digest);
        }
    }
    write_file_nofollow_mode(&dest, content, 0o600)
        .map_err(|e| format!("failed writing base cache `{}`: {e}", dest.display()))?;
    Ok(digest)
}

/// Strictly verify and load `$CORTEX_HOME/upgrades/<ws_stem>/bases/<expected_hash>`.
///
/// Fails closed (`Err("POLICY_TAMPER_DETECTED: ...")`) on invalid digest syntax, tampered
/// directory permissions, symlinked base files, or content/digest mismatch (`ADR-0018` §4).
pub fn load_verified_base_nofollow(
    cortex_home: &Path,
    workspace_root: &Path,
    expected_hash: &str,
) -> Result<Option<String>, String> {
    if !is_strict_lowercase_sha256(expected_hash) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: invalid non-canonical base hash `{expected_hash}`"
        ));
    }
    verify_bases_dir_security(cortex_home, workspace_root, current_euid())?;
    let bases_dir = resolve_upgrade_bases_dir(cortex_home, workspace_root);
    let path = bases_dir.join(expected_hash);
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: failed stating base cache `{}`: {e}",
                path.display()
            ));
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: base cache entry `{}` must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.uid() != current_euid() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: base cache entry `{}` has unexpected owner uid {}",
            path.display(),
            meta.uid()
        ));
    }
    let bytes = read_regular_bytes_nofollow(&path, MAX_BASE_BLOB_BYTES).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed reading base cache `{}`: {e}",
            path.display()
        )
    })?;
    let actual = sha256_hex(&bytes);
    if !constant_time_eq(actual.as_bytes(), expected_hash.as_bytes()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: base cache digest mismatch for `{}` (expected={expected_hash}, actual={actual})",
            path.display()
        ));
    }
    touch_base_mtime_best_effort(&path);
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: base cache `{expected_hash}` is not UTF-8: {e}"))
}

/// Resolve the 3-way merge base text in strict priority order (`ADR-0018` §4):
/// 1. Out-of-tree verified `$CORTEX_HOME/upgrades/<ws_stem>/bases/<expected_hash>`
/// 2. Embedded historical template base renderer (`match_historical_template`, digest-verified)
/// 3. Strictly offline path-filtered Git `<oid>` fallback
/// 4. `None` (caller falls back to `format_no_base_conflict_preview`)
pub fn resolve_merge_base_offline(
    workspace_root: &Path,
    cortex_home: &Path,
    rel_path: &str,
    expected_hash: &str,
    extra_historical_bases: &ExtraHistoricalBases,
) -> Result<Option<String>, String> {
    if !is_strict_lowercase_sha256(expected_hash) {
        return Ok(None);
    }
    match load_verified_base_nofollow(cortex_home, workspace_root, expected_hash) {
        Ok(Some(cached)) => return Ok(Some(cached)),
        Ok(None) => {}
        Err(msg) if msg.contains("base cache digest mismatch") => {
            // Corrupted cache bytes while dir/symlink/uid security checks passed: fall through
            // cleanly to verified Tier-2/Tier-3 sources so retries are never permanently bricked.
        }
        Err(msg) => return Err(msg),
    }
    if let Some((_, Some(embedded))) =
        match_historical_template(rel_path, expected_hash, extra_historical_bases)
        && constant_time_eq(
            sha256_hex(embedded.as_bytes()).as_bytes(),
            expected_hash.as_bytes(),
        )
    {
        return Ok(Some(embedded));
    }
    Ok(resolve_git_history_base_offline(
        workspace_root,
        rel_path,
        expected_hash,
    ))
}

/// Bounded LRU garbage-collection for `$CORTEX_HOME/upgrades/<ws_stem>/bases/` that ALWAYS
/// protects every `template_hash` in `current_manifest` AND every `files/.cortex/managed.lock.json`
/// inside retained backups, while keeping up to `MAX_EXTRA_LRU_BASES` recent extra hashes so
/// linked Git worktrees sharing `<ws_stem>` never lose active bases (`ADR-0018` §4).
pub fn gc_base_cache_safe(
    workspace_root: &Path,
    cortex_home: &Path,
    current_manifest: &ManagedLockManifest,
) {
    let bases_dir = resolve_upgrade_bases_dir(cortex_home, workspace_root);
    let euid = current_euid();
    if verify_bases_dir_security(cortex_home, workspace_root, euid).is_err() || !bases_dir.is_dir()
    {
        return;
    }
    let mut protected: HashSet<String> = current_manifest
        .entries
        .values()
        .map(|e| e.template_hash.clone())
        .collect();

    // Protect all `template_hash` digests recorded inside every retained backup's `managed.lock.json`.
    // Fail-safe: if backups dir security fails or any present backup manifest is unreadable/corrupt,
    // abort GC without deleting any base cache files.
    let backups_dir =
        resolve_upgrade_state_dir(cortex_home, workspace_root).join(UPGRADE_BACKUPS_SUBDIR);
    match verify_optional_private_dir_strict(
        &backups_dir,
        euid,
        "$CORTEX_HOME/upgrades/<ws>/backups",
    ) {
        Err(_) => return,
        Ok(false) => {}
        Ok(true) => {
            let Ok(rd) = fs::read_dir(&backups_dir) else {
                return;
            };
            for entry_res in rd {
                let Ok(entry) = entry_res else {
                    return;
                };
                let b_manifest_path = entry.path().join("files").join(MANIFEST_REL_PATH);
                match fs::symlink_metadata(&b_manifest_path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(_) => return,
                    Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return,
                    Ok(_) => {}
                }
                let Ok(bytes) = read_regular_bytes_nofollow(&b_manifest_path, 1024 * 1024) else {
                    return;
                };
                let Ok(raw) = std::str::from_utf8(&bytes) else {
                    return;
                };
                let Ok(bm) = serde_json::from_str::<ManagedLockManifest>(raw) else {
                    return;
                };
                for e in bm.entries.values() {
                    protected.insert(e.template_hash.clone());
                }
            }
        }
    }

    let Ok(rd) = fs::read_dir(&bases_dir) else {
        return;
    };
    let mut extra: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_strict_lowercase_sha256(&name) || protected.contains(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        extra.push((mtime, path));
    }

    if extra.len() <= MAX_EXTRA_LRU_BASES {
        return;
    }
    // Sort newest first; unlink only oldest beyond `MAX_EXTRA_LRU_BASES`.
    extra.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, stale) in extra.into_iter().skip(MAX_EXTRA_LRU_BASES) {
        if fs::symlink_metadata(&stale)
            .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        {
            let _ = fs::remove_file(&stale);
        }
    }
}
