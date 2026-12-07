//! No-follow stat-fingerprint helpers for the `CortexCoreBackend` workspace policy cache
//! (`DF-02a`, `ADR-0003`), extracted from `backend_ops.rs`.

#![forbid(unsafe_code)]

use super::{FileStatFingerprint, WorkspacePolicyFingerprint};
use cortex_core::{MAX_PACK_DIR_DEPTH, MAX_PACK_FILES_CAP, POLICY_LOCK_FILENAME};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const MAX_STAT_WALK_ENTRIES: usize = 512;
const MAX_RULES_DIR_DEPTH: usize = 8;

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

/// Stat a directory and its entries without following symlinks, enforcing bounded depth and
/// entry-count caps matching `cortex_core::collect_pack_files_recursive_nofollow` (`ADR-0025` §4.5).
/// Any symlink (at any depth, regardless of extension), depth breach, non-regular non-dir entry,
/// or cap breach returns `None` to trigger immediate fail-closed uncached verification.
fn stat_dir_entries_nofollow(
    dir: &Path,
    recursive: bool,
    max_depth: usize,
    max_entries: usize,
) -> Option<DirStatSnapshot> {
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
    let mut file_count = 0usize;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let rd = fs::read_dir(&cur).ok()?;
        for ent_res in rd {
            let ent = ent_res.ok()?;
            let path = ent.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_dir() {
                if recursive {
                    if depth >= max_depth {
                        return None;
                    }
                    let rel_dir = format!(
                        "{}/",
                        path.strip_prefix(dir)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/")
                    );
                    entries.push((rel_dir, stat_fingerprint_from_meta(&meta)));
                    if entries.len() > max_entries.saturating_mul(2) {
                        return None;
                    }
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !meta.file_type().is_file() {
                return None;
            }
            file_count += 1;
            if file_count > max_entries {
                return None;
            }
            let rel = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            entries.push((rel, stat_fingerprint_from_meta(&meta)));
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
    let rules_snap = stat_dir_entries_nofollow(
        &workspace_root.join(".cortex").join("rules"),
        true,
        MAX_RULES_DIR_DEPTH,
        MAX_STAT_WALK_ENTRIES,
    )?;
    let packs_snap = stat_dir_entries_nofollow(
        &workspace_root.join(".cortex-pack"),
        true,
        MAX_PACK_DIR_DEPTH,
        MAX_PACK_FILES_CAP,
    )?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn adr0025_policy_fingerprint_tracks_nested_packs_and_rejects_symlinks_and_depth_breach() {
        let base = std::env::temp_dir().join(format!(
            "cx-policy-fp-nested-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let ws = base.join("ws");
        let home = base.join("home");
        fs::create_dir_all(ws.join(".cortex-pack/nested/sub")).expect("mkdir packs");
        fs::create_dir_all(&home).expect("mkdir home");

        let pack_file = ws.join(".cortex-pack/nested/sub/demo.pack");
        fs::write(&pack_file, "{\"pack_id\":\"demo\"}\n").expect("write v1");
        let fp1 = compute_workspace_policy_fingerprint(&ws, &home).expect("fp1");

        // Mutating nested `.cortex-pack/nested/sub/demo.pack` MUST invalidate fingerprint.
        fs::write(&pack_file, "{\"pack_id\":\"demo\",\"tampered\":true}\n").expect("write v2");
        let fp2 = compute_workspace_policy_fingerprint(&ws, &home).expect("fp2");
        assert_ne!(
            fp1, fp2,
            "nested `.cortex-pack` mutation must change WorkspacePolicyFingerprint"
        );

        // Non-`.pack` symlink inside nested `.cortex-pack` MUST return `None` (fail closed).
        let target = base.join("outside.txt");
        fs::write(&target, "outside").expect("write outside");
        let sym = ws.join(".cortex-pack/nested/README.txt");
        symlink(&target, &sym).expect("symlink");
        assert!(
            compute_workspace_policy_fingerprint(&ws, &home).is_none(),
            "nested symlink in `.cortex-pack` must force uncached fail-closed verification"
        );
        fs::remove_file(&sym).expect("rm sym");
        assert!(compute_workspace_policy_fingerprint(&ws, &home).is_some());

        // Directory depth > `MAX_PACK_DIR_DEPTH` MUST return `None`.
        let mut deep = ws.join(".cortex-pack");
        for idx in 0..=MAX_PACK_DIR_DEPTH {
            deep = deep.join(format!("d{idx}"));
        }
        fs::create_dir_all(&deep).expect("mkdir deep");
        assert!(
            compute_workspace_policy_fingerprint(&ws, &home).is_none(),
            "depth breach beyond MAX_PACK_DIR_DEPTH must force uncached verification"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
