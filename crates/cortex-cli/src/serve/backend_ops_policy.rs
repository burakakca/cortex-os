//! No-follow stat-fingerprint helpers for the `CortexCoreBackend` workspace policy cache
//! (`DF-02a`, `ADR-0003`), extracted from `backend_ops.rs`.

#![forbid(unsafe_code)]

use super::{FileStatFingerprint, WorkspacePolicyFingerprint};
use cortex_core::POLICY_LOCK_FILENAME;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const MAX_STAT_WALK_ENTRIES: usize = 512;

fn stat_fingerprint_from_meta(meta: &fs::Metadata) -> FileStatFingerprint {
    FileStatFingerprint {
        ino: meta.ino(),
        mtime_secs: meta.mtime(),
        mtime_nanos: meta.mtime_nsec(),
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
        len: meta.len(),
    }
}

/// Stat a single regular file without following symlinks.
/// Returns `None` (forcing fail-closed full verification) on symlinks, non-regular files, or I/O errors.
fn stat_regular_nofollow(path: &Path) -> Option<Option<FileStatFingerprint>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                None
            } else {
                Some(Some(stat_fingerprint_from_meta(&meta)))
            }
        }
    }
}

struct DirStatSnapshot {
    dir: Option<FileStatFingerprint>,
    entries: Vec<(String, FileStatFingerprint)>,
}

/// Stat a directory and its entries without following symlinks.
/// Any symlink (directory or entry) returns `None` to trigger immediate fail-closed verification.
fn stat_dir_entries_nofollow(dir: &Path, recursive: bool) -> Option<DirStatSnapshot> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some(DirStatSnapshot {
                dir: None,
                entries: Vec::new(),
            });
        }
        Err(_) => return None,
        Ok(m) => m,
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let dir_fp = stat_fingerprint_from_meta(&dir_meta);
    let mut entries = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let rd = fs::read_dir(&cur).ok()?;
        for ent_res in rd {
            let ent = ent_res.ok()?;
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_dir() {
                if recursive {
                    stack.push(p);
                }
                continue;
            }
            if !meta.file_type().is_file() {
                return None;
            }
            let rel = p
                .strip_prefix(dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            entries.push((rel, stat_fingerprint_from_meta(&meta)));
            if entries.len() > MAX_STAT_WALK_ENTRIES {
                return None;
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Some(DirStatSnapshot {
        dir: Some(dir_fp),
        entries,
    })
}

fn stat_optional_dir_nofollow(path: &Path) -> Option<Option<FileStatFingerprint>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                None
            } else {
                Some(Some(stat_fingerprint_from_meta(&m)))
            }
        }
    }
}

pub(super) fn compute_workspace_policy_fingerprint(
    workspace_root: &Path,
    cortex_home: &Path,
) -> Option<WorkspacePolicyFingerprint> {
    let ws_meta = fs::symlink_metadata(workspace_root).ok()?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return None;
    }
    let workspace_dir = stat_fingerprint_from_meta(&ws_meta);
    let genesis_dir = stat_optional_dir_nofollow(&workspace_root.join("_genesis"))?;
    let cortex_dir = stat_optional_dir_nofollow(&workspace_root.join(".cortex"))?;
    let cortex_home_dir = stat_optional_dir_nofollow(cortex_home)?;
    let policy_lock = stat_regular_nofollow(&workspace_root.join(POLICY_LOCK_FILENAME))?;
    let constitution =
        stat_regular_nofollow(&workspace_root.join("_genesis").join("constitution.yaml"))?;
    let maintainers =
        stat_regular_nofollow(&workspace_root.join("_genesis").join("maintainers.toml"))?;
    let personal_profile = stat_regular_nofollow(&cortex_home.join("profile.yaml"))?;
    let rules_snap =
        stat_dir_entries_nofollow(&workspace_root.join(".cortex").join("rules"), true)?;
    let packs_snap = stat_dir_entries_nofollow(&workspace_root.join(".cortex-pack"), false)?;

    Some(WorkspacePolicyFingerprint {
        workspace_dir,
        genesis_dir,
        cortex_dir,
        cortex_home_dir,
        policy_lock,
        constitution,
        maintainers,
        personal_profile,
        rules_dir: rules_snap.dir,
        rules_entries: rules_snap.entries,
        packs_dir: packs_snap.dir,
        packs_entries: packs_snap.entries,
    })
}
